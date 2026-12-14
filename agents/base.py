"""Base abstractions, read-only file helpers, and optional LLM client for audit agents."""

from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from schemas.findings_schema import AuditUnit, FileEntry, Finding, FindingStatus, Severity


@dataclass(frozen=True)
class LLMConfig:
    """Environment-driven optional LLM provider configuration.

    Defaults to disabled (offline deterministic AST/heuristic backend) when no API key is set
    or when force_offline=True.
    """

    provider: str = ""
    model: str = ""
    api_key: str = ""
    base_url: str = ""
    timeout_seconds: int = 30
    force_offline: bool = False

    @property
    def enabled(self) -> bool:
        return not self.force_offline and bool(self.provider and self.api_key and self.model)

    @classmethod
    def from_env(cls, force_offline: bool = False) -> "LLMConfig":
        if force_offline or os.getenv("AUDIT_OFFLINE", "").strip().lower() in {"1", "true", "yes"}:
            return cls(force_offline=True)

        provider = os.getenv("AUDIT_LLM_PROVIDER", "").strip().lower()
        api_key = os.getenv("AUDIT_LLM_API_KEY", "").strip()
        model = os.getenv("AUDIT_LLM_MODEL", "").strip()
        base_url = os.getenv("AUDIT_LLM_BASE_URL", "").strip()

        if not provider:
            if os.getenv("OPENAI_API_KEY"):
                provider = "openai"
                api_key = api_key or os.getenv("OPENAI_API_KEY", "").strip()
                model = model or "gpt-4o-mini"
            elif os.getenv("ANTHROPIC_API_KEY"):
                provider = "anthropic"
                api_key = api_key or os.getenv("ANTHROPIC_API_KEY", "").strip()
                model = model or "claude-3-5-sonnet-latest"
            elif os.getenv("GEMINI_API_KEY"):
                provider = "gemini"
                api_key = api_key or os.getenv("GEMINI_API_KEY", "").strip()
                model = model or "gemini-2.5-flash"

        return cls(
            provider=provider,
            model=model,
            api_key=api_key,
            base_url=base_url,
            force_offline=force_offline,
        )


@dataclass
class AgentContext:
    """Shared read-only context passed across pipeline agents."""

    target_root: Path
    file_hashes: dict[str, str] = field(default_factory=dict)
    llm_config: LLMConfig = field(default_factory=lambda: LLMConfig.from_env(force_offline=False))

    def resolve_safe_path(self, rel_path: str) -> Optional[Path]:
        """Resolve rel_path strictly inside target_root; return None if outside."""
        root = self.target_root.resolve()
        candidate = (root / rel_path).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            return None
        return candidate if candidate.is_file() else None

    def read_text(self, rel_path: str) -> Optional[str]:
        """Read-only UTF-8 file reader confined to target_root."""
        safe = self.resolve_safe_path(rel_path)
        if safe is None:
            return None
        try:
            return safe.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None


class ReadOnlyAuditAgent:
    """Base class for all narrow, read-only security audit agents."""

    role_name: str = "base_agent"
    system_prompt: str = "You are a narrow, read-only security audit agent emitting strict JSON."

    def analyze_unit(self, unit: AuditUnit, ctx: AgentContext) -> list[Finding]:
        """Analyze a bounded AuditUnit and return validated candidate Finding objects."""
        raise NotImplementedError

    @staticmethod
    def extract_snippet(text: str, line_start: int, line_end: int, padding: int = 1) -> str:
        """Return bounded source lines around [line_start, line_end]."""
        lines = text.splitlines()
        if not lines:
            return ""
        start_idx = max(0, line_start - 1 - padding)
        end_idx = min(len(lines), line_end + padding)
        numbered = [f"{idx + 1}: {lines[idx]}" for idx in range(start_idx, end_idx)]
        return "\n".join(numbered)

    def make_finding(
        self,
        *,
        entry: FileEntry,
        line_start: int,
        line_end: int,
        severity: Severity,
        category: str,
        title: str,
        attack_path_summary: str,
        remediation: str,
        status: FindingStatus = FindingStatus.NEEDS_VALIDATION,
        disproof_notes: str = "",
        is_primitive: bool = False,
        chained_from: Optional[list[str]] = None,
        evidence_snippet: str = "",
    ) -> Finding:
        """Construct and validate a Finding with a deterministic ID."""
        raw_key = f"{self.role_name}:{entry.file_path}:{line_start}:{category}:{title}"
        short_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:10].upper()
        return Finding(
            id=f"AUD-{short_hash}",
            status=status,
            severity=severity,
            category=category,
            file_path=entry.file_path,
            line_start=max(1, line_start),
            line_end=max(max(1, line_start), line_end),
            title=title,
            attack_path_summary=attack_path_summary,
            remediation=remediation,
            disproof_notes=disproof_notes,
            file_hash=entry.sha256,
            agent_role=self.role_name,
            is_primitive=is_primitive,
            chained_from=chained_from or [],
            evidence_snippet=evidence_snippet,
        )

    def maybe_run_llm_review(
        self,
        unit: AuditUnit,
        ctx: AgentContext,
        heuristic_findings: list[Finding],
    ) -> list[Finding]:
        """Use configured LLM provider to enrich/verify unit findings, falling back cleanly if unavailable."""
        if not ctx.llm_config.enabled:
            return heuristic_findings

        bundle_parts: list[str] = []
        for entry in unit.files:
            content = ctx.read_text(entry.file_path)
            if content is None:
                continue
            numbered = "\n".join(f"{i + 1}: {ln}" for i, ln in enumerate(content.splitlines()[:300]))
            bundle_parts.append(f"### FILE: {entry.file_path} (sha256={entry.sha256})\n{numbered}")

        if not bundle_parts:
            return heuristic_findings

        prompt = (
            f"{self.system_prompt}\n"
            "Return ONLY a JSON object: {\"findings\": [...]} matching the Finding schema.\n"
            "Fields per finding: severity, category, file_path, line_start, line_end, title, "
            "attack_path_summary, remediation, is_primitive.\n\n"
            + "\n\n".join(bundle_parts)
        )
        try:
            raw_items = self._call_llm_json(ctx.llm_config, prompt)
        except Exception:
            return heuristic_findings

        file_map = {f.file_path: f for f in unit.files}
        parsed: list[Finding] = []
        for item in raw_items:
            fpath = item.get("file_path")
            if fpath not in file_map:
                continue
            entry = file_map[fpath]
            try:
                sev = Severity(str(item.get("severity", "medium")).lower())
                line_start = int(item.get("line_start", 1))
                line_end = int(item.get("line_end", line_start))
                text = ctx.read_text(fpath) or ""
                parsed.append(
                    self.make_finding(
                        entry=entry,
                        line_start=line_start,
                        line_end=line_end,
                        severity=sev,
                        category=str(item.get("category", "security_issue")),
                        title=str(item.get("title", "Potential security issue")),
                        attack_path_summary=str(item.get("attack_path_summary", "")),
                        remediation=str(item.get("remediation", "")),
                        is_primitive=bool(item.get("is_primitive", False)),
                        evidence_snippet=self.extract_snippet(text, line_start, line_end),
                    )
                )
            except Exception:
                continue

        return [*heuristic_findings, *parsed]

    @staticmethod
    def _call_llm_json(config: LLMConfig, prompt: str) -> list[dict[str, Any]]:
        """Minimal zero-dependency HTTP JSON client supporting OpenAI, Anthropic, and Gemini."""
        if config.provider in {"openai", "openai_compatible"}:
            url = (config.base_url.rstrip("/") if config.base_url else "https://api.openai.com/v1") + "/chat/completions"
            payload = {
                "model": config.model,
                "temperature": 0,
                "response_format": {"type": "json_object"},
                "messages": [{"role": "user", "content": prompt}],
            }
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {config.api_key}",
            }
            raw_resp = _post_json(url, payload, headers, config.timeout_seconds)
            content = raw_resp["choices"][0]["message"]["content"]
            return json.loads(content).get("findings", [])

        if config.provider == "anthropic":
            url = (config.base_url.rstrip("/") if config.base_url else "https://api.anthropic.com") + "/v1/messages"
            payload = {
                "model": config.model,
                "max_tokens": 2048,
                "temperature": 0,
                "messages": [{"role": "user", "content": prompt}],
            }
            headers = {
                "Content-Type": "application/json",
                "x-api-key": config.api_key,
                "anthropic-version": "2023-06-01",
            }
            raw_resp = _post_json(url, payload, headers, config.timeout_seconds)
            text = "".join(block.get("text", "") for block in raw_resp.get("content", []))
            return _extract_json_findings(text)

        if config.provider == "gemini":
            base = config.base_url.rstrip("/") if config.base_url else "https://generativelanguage.googleapis.com/v1beta"
            url = f"{base}/models/{config.model}:generateContent?key={config.api_key}"
            payload = {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0, "responseMimeType": "application/json"},
            }
            headers = {"Content-Type": "application/json"}
            raw_resp = _post_json(url, payload, headers, config.timeout_seconds)
            text = raw_resp["candidates"][0]["content"]["parts"][0]["text"]
            return _extract_json_findings(text)

        return []


def _post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: int) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _extract_json_findings(raw_text: str) -> list[dict[str, Any]]:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`")
        if cleaned.startswith("json"):
            cleaned = cleaned[4:].strip()
    parsed = json.loads(cleaned)
    if isinstance(parsed, dict):
        return list(parsed.get("findings", []))
    if isinstance(parsed, list):
        return parsed
    return []
