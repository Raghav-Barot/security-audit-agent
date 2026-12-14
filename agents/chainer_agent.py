"""Agent 5: Synthesizes low-severity primitives across units into higher-impact chained risks."""

from __future__ import annotations

import hashlib

from agents.base import AgentContext, ReadOnlyAuditAgent
from schemas.findings_schema import AuditUnit, Finding, FindingStatus, Severity


class ChainerAgent(ReadOnlyAuditAgent):
    """Reviews low-severity primitive findings across units to identify combined impact."""

    role_name = "chainer_agent"
    system_prompt = (
        "You are chainer_agent. Combine multiple low-severity primitive findings across files/units "
        "into higher-impact security chains when their combination meaningfully elevates risk."
    )

    def analyze_unit(self, unit: AuditUnit, ctx: AgentContext) -> list[Finding]:
        # ChainerAgent operates cross-unit via synthesize()
        return []

    def synthesize(self, candidates: list[Finding], ctx: AgentContext) -> list[Finding]:
        """Combine cross-unit primitive findings into chained Finding records."""
        primitives = [
            f
            for f in candidates
            if f.status != FindingStatus.REJECTED and (f.is_primitive or f.severity in {Severity.LOW, Severity.INFO})
        ]
        if not primitives:
            return []

        by_cat: dict[str, list[Finding]] = {}
        for item in primitives:
            by_cat.setdefault(item.category, []).append(item)

        all_active = [f for f in candidates if f.status != FindingStatus.REJECTED]
        chained: list[Finding] = []

        # Chain 1: Debug mode + permissive CORS -> cross-origin diagnostic/secret disclosure
        if "debug_enabled" in by_cat and "permissive_cors" in by_cat:
            p1 = by_cat["debug_enabled"][0]
            p2 = by_cat["permissive_cors"][0]
            chained.append(
                self._build_chained_finding(
                    anchor=p1,
                    partner=p2,
                    severity=Severity.HIGH,
                    category="chained_debug_cors_exposure",
                    title="Chained risk: Debug mode combined with wildcard CORS",
                    attack_path_summary=(
                        f"Combining '{p1.title}' ({p1.file_path}:{p1.line_start}) with "
                        f"'{p2.title}' ({p2.file_path}:{p2.line_start}) allows third-party browser origins "
                        "to read verbose stack traces, environment metadata, or diagnostic endpoints."
                    ),
                    remediation=(
                        "Disable debug mode in deployed configurations and restrict CORS origins to an explicit allowlist."
                    ),
                )
            )

        # Chain 2: Container runs as root + (unpinned/vulnerable dependency or execution flaw)
        if "container_runs_as_root" in by_cat:
            root_prim = by_cat["container_runs_as_root"][0]
            partner_candidates = [
                f
                for f in all_active
                if f.category
                in {
                    "unpinned_dependency",
                    "vulnerable_dependency",
                    "command_injection",
                    "path_traversal",
                    "debug_enabled",
                }
            ]
            if partner_candidates:
                partner = partner_candidates[0]
                sev = (
                    Severity.HIGH
                    if partner.severity in {Severity.HIGH, Severity.CRITICAL}
                    else Severity.MEDIUM
                )
                chained.append(
                    self._build_chained_finding(
                        anchor=root_prim,
                        partner=partner,
                        severity=sev,
                        category="chained_root_blast_radius",
                        title=f"Chained risk: Root container amplifies '{partner.category}'",
                        attack_path_summary=(
                            f"Container lacks a non-root USER ({root_prim.file_path}:{root_prim.line_start}), "
                            f"amplifying '{partner.title}' ({partner.file_path}:{partner.line_start}) "
                            "with full root privileges inside the container runtime."
                        ),
                        remediation=(
                            "Drop privileges to a dedicated non-root USER in the Dockerfile and remediate "
                            f"the underlying '{partner.category}' weakness."
                        ),
                    )
                )

        # Chain 3: Unpinned dependencies + insecure TLS or HTTP package index
        if "unpinned_dependency" in by_cat and ("insecure_tls" in by_cat or "insecure_cookie_config" in by_cat):
            p1 = by_cat["unpinned_dependency"][0]
            p2 = by_cat.get("insecure_tls", by_cat.get("insecure_cookie_config", []))[0]
            chained.append(
                self._build_chained_finding(
                    anchor=p1,
                    partner=p2,
                    severity=Severity.MEDIUM,
                    category="chained_transport_supply_weakness",
                    title="Chained risk: Unpinned dependencies alongside transport/session weakness",
                    attack_path_summary=(
                        f"Unpinned dependencies ({p1.file_path}:{p1.line_start}) combined with "
                        f"'{p2.title}' ({p2.file_path}:{p2.line_start}) degrade build integrity and runtime "
                        "transport/session guarantees."
                    ),
                    remediation="Pin exact dependency versions with hashes and enforce strict TLS/cookie settings.",
                )
            )

        return chained

    def _build_chained_finding(
        self,
        *,
        anchor: Finding,
        partner: Finding,
        severity: Severity,
        category: str,
        title: str,
        attack_path_summary: str,
        remediation: str,
    ) -> Finding:
        raw_key = f"{self.role_name}:{anchor.id}:{partner.id}:{category}"
        short_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:10].upper()
        return Finding(
            id=f"AUD-{short_hash}",
            status=FindingStatus.NEEDS_VALIDATION,
            severity=severity,
            category=category,
            file_path=anchor.file_path,
            line_start=anchor.line_start,
            line_end=anchor.line_end,
            title=title,
            attack_path_summary=attack_path_summary,
            remediation=remediation,
            disproof_notes="",
            file_hash=anchor.file_hash,
            agent_role=self.role_name,
            is_primitive=False,
            chained_from=[anchor.id, partner.id],
            evidence_snippet=anchor.evidence_snippet,
        )
