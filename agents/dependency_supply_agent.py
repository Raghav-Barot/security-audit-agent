"""Agent 4: Audits dependency manifests, lockfiles, Dockerfiles, and CI configs."""

from __future__ import annotations

import json
import re

from agents.base import AgentContext, ReadOnlyAuditAgent
from schemas.findings_schema import AuditUnit, FileEntry, Finding, Severity

RISKY_PYTHON_PACKAGES: dict[str, tuple[tuple[int, ...], str]] = {
    "pyyaml": ((6, 0, 0), "PyYAML < 6.0 has known unsafe loader risks; upgrade to >=6.0.1."),
    "flask": ((2, 3, 2), "Older Flask releases lack security fixes; upgrade to >=2.3.2."),
    "urllib3": ((1, 26, 18), "urllib3 < 1.26.18 has known header/redirect vulnerabilities."),
    "requests": ((2, 31, 0), "requests < 2.31.0 has known credential leak risks across redirects."),
    "jinja2": ((3, 1, 3), "Jinja2 < 3.1.3 has known XSS/sandbox issues."),
    "werkzeug": ((3, 0, 1), "Werkzeug < 3.0.1 has known DoS/security advisories."),
    "cryptography": ((41, 0, 0), "Upgrade cryptography to >=41.0.0."),
    "django": ((4, 2, 0), "Upgrade Django to a supported >=4.2 LTS release."),
}

REQ_LINE_RE = re.compile(r"""^\s*([A-Za-z0-9_.\-]+)\s*(==|>=|<=|~=|!=|<|>)?\s*([0-9][A-Za-z0-9_.\-]*)?""")


def _parse_version_tuple(raw: str) -> tuple[int, ...]:
    parts: list[int] = []
    for piece in raw.split(".")[:3]:
        digits = re.match(r"^(\d+)", piece)
        if not digits:
            break
        parts.append(int(digits.group(1)))
    return tuple(parts)


class DependencySupplyAgent(ReadOnlyAuditAgent):
    """Audits package.json, requirements.txt, lockfiles, Dockerfiles, and CI workflows."""

    role_name = "dependency_supply_agent"
    system_prompt = (
        "You are dependency_supply_agent. Audit package manifests, lockfiles, Dockerfiles, and CI configs "
        "for outdated/unpinned dependencies, insecure registries, root containers, and unsafe CI triggers."
    )

    def analyze_unit(self, unit: AuditUnit, ctx: AgentContext) -> list[Finding]:
        findings: list[Finding] = []
        for entry in unit.files:
            text = ctx.read_text(entry.file_path)
            if not text:
                continue
            fname = entry.file_path.lower().split("/")[-1]
            if fname.startswith("requirements") and fname.endswith(".txt"):
                findings.extend(self._audit_requirements(entry, text))
            elif fname == "package.json":
                findings.extend(self._audit_package_json(entry, text))
            elif fname == "dockerfile" or fname.startswith("dockerfile."):
                findings.extend(self._audit_dockerfile(entry, text))
            elif ".github/workflows/" in entry.file_path.lower() and fname.endswith((".yml", ".yaml")):
                findings.extend(self._audit_ci_workflow(entry, text))
        return self.maybe_run_llm_review(unit, ctx, findings)

    def _audit_requirements(self, entry: FileEntry, text: str) -> list[Finding]:
        findings: list[Finding] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if "--index-url http://" in stripped or "--extra-index-url http://" in stripped or "--trusted-host" in stripped:
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.HIGH,
                        category="insecure_package_index",
                        title="Insecure HTTP package index or trusted-host override",
                        attack_path_summary=(
                            "Using plaintext HTTP or --trusted-host disables TLS authenticity checks during "
                            "package installation, risking supply-chain tampering."
                        ),
                        remediation="Use HTTPS package indices with verified certificates and hashes.",
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )
                continue

            match = REQ_LINE_RE.match(stripped)
            if not match:
                continue
            pkg = match.group(1).lower()
            op = match.group(2)
            ver = match.group(3)

            if pkg in RISKY_PYTHON_PACKAGES and ver and op in {"==", "<=", "<"}:
                min_ver, advice = RISKY_PYTHON_PACKAGES[pkg]
                if _parse_version_tuple(ver) < min_ver:
                    findings.append(
                        self.make_finding(
                            entry=entry,
                            line_start=idx,
                            line_end=idx,
                            severity=Severity.HIGH,
                            category="vulnerable_dependency",
                            title=f"Outdated/vulnerable dependency pin: {pkg}{op}{ver}",
                            attack_path_summary=(
                                f"Pinned package '{pkg}{op}{ver}' falls below known security baseline "
                                f"{'.'.join(map(str, min_ver))}."
                            ),
                            remediation=advice,
                            evidence_snippet=self.extract_snippet(text, idx, idx),
                        )
                    )
            elif op is None:
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.LOW,
                        category="unpinned_dependency",
                        title=f"Unpinned Python dependency '{pkg}'",
                        attack_path_summary=(
                            f"Dependency '{pkg}' has no version constraint, making builds non-reproducible "
                            "and exposed to unexpected upstream releases."
                        ),
                        remediation=f"Pin '{pkg}' to an audited version (e.g., {pkg}==<version>) or use a lockfile.",
                        is_primitive=True,
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )
        return findings

    def _audit_package_json(self, entry: FileEntry, text: str) -> list[Finding]:
        findings: list[Finding] = []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return findings

        lines = text.splitlines()
        for section in ("dependencies", "devDependencies"):
            deps = data.get(section, {})
            if not isinstance(deps, dict):
                continue
            for pkg, ver in deps.items():
                if ver in {"*", "latest"} or (isinstance(ver, str) and ver.startswith("http://")):
                    lineno = _find_line(lines, f'"{pkg}"')
                    findings.append(
                        self.make_finding(
                            entry=entry,
                            line_start=lineno,
                            line_end=lineno,
                            severity=Severity.MEDIUM if str(ver).startswith("http://") else Severity.LOW,
                            category="unpinned_dependency",
                            title=f"Risky npm dependency specifier for '{pkg}': {ver}",
                            attack_path_summary=(
                                f"Package '{pkg}' uses '{ver}' in {section}, bypassing reproducible version pinning."
                            ),
                            remediation="Pin exact semver versions and commit a lockfile (package-lock.json).",
                            is_primitive=not str(ver).startswith("http://"),
                            evidence_snippet=self.extract_snippet(text, lineno, lineno),
                        )
                    )
        return findings

    def _audit_dockerfile(self, entry: FileEntry, text: str) -> list[Finding]:
        findings: list[Finding] = []
        lines = text.splitlines()
        has_non_root_user = False

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            upper = stripped.upper()
            if upper.startswith("FROM ") and ":latest" in stripped.lower():
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.LOW,
                        category="container_unpinned_base",
                        title="Dockerfile uses mutable ':latest' base image tag",
                        attack_path_summary="Using ':latest' makes container builds non-deterministic across rebuilds.",
                        remediation="Pin base images to an explicit version tag and SHA-256 digest.",
                        is_primitive=True,
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )
            if upper.startswith("USER "):
                user_val = stripped[5:].strip().lower()
                if user_val not in {"root", "0"}:
                    has_non_root_user = True
            if re.search(r"(curl|wget)\s+.*\|\s*(sh|bash)", stripped, re.IGNORECASE):
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.HIGH,
                        category="supply_chain_pipe_shell",
                        title="Dockerfile pipes remote script directly into shell",
                        attack_path_summary="Executing unverified remote scripts via curl|sh risks supply-chain compromise.",
                        remediation="Download artifacts over HTTPS, verify SHA-256 checksums, then execute.",
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )

        if not has_non_root_user and lines:
            first_from = next((i for i, ln in enumerate(lines, start=1) if ln.strip().upper().startswith("FROM ")), 1)
            findings.append(
                self.make_finding(
                    entry=entry,
                    line_start=first_from,
                    line_end=first_from,
                    severity=Severity.LOW,
                    category="container_runs_as_root",
                    title="Dockerfile does not drop privileges to a non-root USER",
                    attack_path_summary=(
                        "Container runs as UID 0 (root) by default, expanding blast radius if an application "
                        "vulnerability is triggered."
                    ),
                    remediation="Create and switch to an unprivileged USER (e.g., USER appuser) in the Dockerfile.",
                    is_primitive=True,
                    evidence_snippet=self.extract_snippet(text, first_from, first_from),
                )
            )
        return findings

    def _audit_ci_workflow(self, entry: FileEntry, text: str) -> list[Finding]:
        findings: list[Finding] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            if "pull_request_target" in line:
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.HIGH,
                        category="ci_workflow_risk",
                        title="GitHub Actions workflow uses pull_request_target",
                        attack_path_summary=(
                            "pull_request_target runs in the base repository context with write tokens/secrets; "
                            "checking out fork code in the same workflow can expose secrets."
                        ),
                        remediation="Prefer pull_request or strictly isolate untrusted PR checkouts.",
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )
        return findings


def _find_line(lines: list[str], needle: str) -> int:
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return 1
