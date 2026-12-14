"""Agent 3: Hardcoded secrets, insecure defaults, permissive CORS, and debug settings."""

from __future__ import annotations

import re

from agents.base import AgentContext, ReadOnlyAuditAgent
from schemas.findings_schema import AuditUnit, FileEntry, Finding, Severity

SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET_KEY|AUTH_TOKEN|ACCESS_TOKEN|PRIVATE_KEY|PASSWORD|JWT_SECRET)[A-Z0-9_]*)\b\s*[:=]\s*['"]([^'"]{8,})['"]"""
)

TOKEN_PREFIX_RE = re.compile(
    r"""\b(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z\-_]{20,})\b"""
)

DEBUG_RE = re.compile(r"""(?i)\b(?:DEBUG|debug)(?:['"]\s*\])?\s*=\s*True\b""")
CORS_WILDCARD_RE = re.compile(
    r"""(?i)(?:origins\s*=\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]|CORS\s*\(\s*app\s*\))"""
)
TLS_VERIFY_FALSE_RE = re.compile(r"""(?i)\bverify\s*=\s*False\b""")
COOKIE_INSECURE_RE = re.compile(
    r"""(?i)\b(SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY)\s*=\s*False\b"""
)


class SecretsConfigAgent(ReadOnlyAuditAgent):
    """Detects hardcoded credentials/tokens, permissive CORS, insecure TLS, and debug flags."""

    role_name = "secrets_config_agent"
    system_prompt = (
        "You are secrets_config_agent. Inspect source and config files for hardcoded API keys/secrets, "
        "exposed debug settings, permissive CORS, disabled TLS verification, and insecure cookie flags."
    )

    def analyze_unit(self, unit: AuditUnit, ctx: AgentContext) -> list[Finding]:
        findings: list[Finding] = []
        for entry in unit.files:
            text = ctx.read_text(entry.file_path)
            if not text:
                continue
            findings.extend(self._scan_text(entry, text))
        return self.maybe_run_llm_review(unit, ctx, findings)

    def _scan_text(self, entry: FileEntry, text: str) -> list[Finding]:
        findings: list[Finding] = []
        lines = text.splitlines()

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue

            secret_match = SECRET_ASSIGN_RE.search(line)
            token_match = TOKEN_PREFIX_RE.search(line)
            if secret_match or token_match:
                var_name = secret_match.group(1) if secret_match else "embedded_token"
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.HIGH,
                        category="hardcoded_secret",
                        title=f"Hardcoded credential or API key ({var_name})",
                        attack_path_summary=(
                            f"A static credential/key for '{var_name}' is embedded directly in source/config, "
                            "allowing anyone with repository or artifact access to extract and abuse it."
                        ),
                        remediation="Move secrets to environment variables or a managed secrets vault and rotate the exposed key.",
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )

            if DEBUG_RE.search(line):
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.LOW,
                        category="debug_enabled",
                        title="Debug mode enabled in application code/config",
                        attack_path_summary=(
                            "Debug mode exposes detailed stack traces, configuration context, or interactive "
                            "reload/debugger endpoints when enabled outside local development."
                        ),
                        remediation="Disable debug mode by default and control it via an explicit environment flag.",
                        is_primitive=True,
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )

            if CORS_WILDCARD_RE.search(line):
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.LOW,
                        category="permissive_cors",
                        title="Permissive CORS configuration (wildcard origin)",
                        attack_path_summary=(
                            "Wildcard CORS allows arbitrary third-party origins to read responses from "
                            "unauthenticated or credentialed endpoints."
                        ),
                        remediation="Restrict CORS origins to an explicit allowlist of trusted domains.",
                        is_primitive=True,
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )

            if TLS_VERIFY_FALSE_RE.search(line):
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.MEDIUM,
                        category="insecure_tls",
                        title="TLS certificate verification disabled (verify=False)",
                        attack_path_summary=(
                            "Disabling TLS certificate verification exposes outbound HTTPS traffic to "
                            "man-in-the-middle interception and tampering."
                        ),
                        remediation="Remove verify=False and supply a valid CA bundle if needed.",
                        is_primitive=True,
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )

            cookie_match = COOKIE_INSECURE_RE.search(line)
            if cookie_match:
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.LOW,
                        category="insecure_cookie_config",
                        title=f"Insecure session cookie setting ({cookie_match.group(1)}=False)",
                        attack_path_summary=(
                            "Setting Secure or HttpOnly cookie attributes to False weakens session protection "
                            "against network sniffing or script access."
                        ),
                        remediation="Set SESSION_COOKIE_SECURE = True and SESSION_COOKIE_HTTPONLY = True.",
                        is_primitive=True,
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )

        return findings
