"""Agent 1: Authentication, session validation, RBAC, and IDOR checks."""

from __future__ import annotations

import ast
import re

from agents.base import AgentContext, ReadOnlyAuditAgent
from schemas.findings_schema import AuditUnit, FileEntry, Finding, Severity

SENSITIVE_ROUTE_KEYWORDS = (
    "admin",
    "user",
    "users",
    "account",
    "profile",
    "order",
    "orders",
    "billing",
    "payment",
    "export",
    "delete",
    "settings",
    "config",
    "secret",
    "token",
    "internal",
    "audit",
)

AUTH_DECORATOR_KEYWORDS = (
    "login_required",
    "auth_required",
    "requires_auth",
    "jwt_required",
    "roles_required",
    "permission_required",
    "admin_required",
    "authenticated",
    "require_auth",
    "protect",
)

AUTH_BODY_PATTERNS = re.compile(
    r"(current_user|get_current_user|session\.get\(['\"](user|user_id|auth|uid)['\"]\)|"
    r"verify_token|jwt\.decode|check_permission|authorize|Depends\(|abort\(401\)|abort\(403\)|401|403)"
)

OWNERSHIP_PATTERNS = re.compile(
    r"(current_user\.id|session\[['\"]user_id['\"]\]|session\.get\(['\"]user_id['\"]\)|"
    r"owner_id\s*==|user_id\s*==\s*current_user|is_admin|has_role)"
)

ROUTE_DECORATOR_NAMES = {"route", "get", "post", "put", "patch", "delete"}

JS_ROUTE_RE = re.compile(
    r"""\b(?:app|router)\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]\s*,(.*)""",
    re.IGNORECASE,
)


class AuthAccessAgent(ReadOnlyAuditAgent):
    """Checks authentication, session validation, role checks, and IDOR gaps."""

    role_name = "auth_access_agent"
    system_prompt = (
        "You are auth_access_agent. Audit routes, handlers, and access-control logic for "
        "missing authentication, weak session/JWT validation, missing RBAC, and IDOR."
    )

    def analyze_unit(self, unit: AuditUnit, ctx: AgentContext) -> list[Finding]:
        findings: list[Finding] = []
        for entry in unit.files:
            text = ctx.read_text(entry.file_path)
            if not text:
                continue
            if entry.language == "python":
                findings.extend(self._analyze_python(entry, text))
            elif entry.language in {"javascript", "typescript"}:
                findings.extend(self._analyze_js(entry, text))
        return self.maybe_run_llm_review(unit, ctx, findings)

    def _analyze_python(self, entry: FileEntry, text: str) -> list[Finding]:
        findings: list[Finding] = []
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return findings

        lines = text.splitlines()
        # Check weak JWT verification flags across file
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                call_name = _get_call_name(node.func)
                if call_name.endswith("jwt.decode"):
                    for kw in node.keywords:
                        if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                            findings.append(
                                self.make_finding(
                                    entry=entry,
                                    line_start=node.lineno,
                                    line_end=getattr(node, "end_lineno", node.lineno),
                                    severity=Severity.CRITICAL,
                                    category="broken_authentication",
                                    title="JWT signature verification disabled",
                                    attack_path_summary=(
                                        "jwt.decode is called with verify=False, allowing forged tokens to pass "
                                        "authentication checks without signature validation."
                                    ),
                                    remediation="Remove verify=False and enforce explicit signature algorithms.",
                                    evidence_snippet=self.extract_snippet(text, node.lineno, node.lineno),
                                )
                            )

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue

            route_paths: list[str] = []
            has_auth_decorator = False
            for dec in node.decorator_list:
                dec_src = ast.get_source_segment(text, dec) or ""
                dec_lower = dec_src.lower()
                if any(kw in dec_lower for kw in AUTH_DECORATOR_KEYWORDS):
                    has_auth_decorator = True
                if isinstance(dec, ast.Call):
                    attr = dec.func.attr if isinstance(dec.func, ast.Attribute) else ""
                    if attr in ROUTE_DECORATOR_NAMES and dec.args:
                        arg0 = dec.args[0]
                        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                            route_paths.append(arg0.value)

            if not route_paths:
                continue

            end_line = getattr(node, "end_lineno", node.lineno)
            func_src = "\n".join(lines[node.lineno - 1 : end_line])
            has_auth_in_body = bool(AUTH_BODY_PATTERNS.search(func_src))
            has_ownership_check = bool(OWNERSHIP_PATTERNS.search(func_src))

            for rpath in route_paths:
                rpath_lower = rpath.lower()
                is_sensitive = any(kw in rpath_lower for kw in SENSITIVE_ROUTE_KEYWORDS)
                has_id_param = bool(re.search(r"(<[^>]*(id|user|account|order)[^>]*>|\{[^}]*(id|user|account)[^}]*\})", rpath_lower))

                if is_sensitive and not (has_auth_decorator or has_auth_in_body):
                    sev = Severity.HIGH if any(k in rpath_lower for k in ("admin", "user", "account", "delete", "export", "billing")) else Severity.MEDIUM
                    findings.append(
                        self.make_finding(
                            entry=entry,
                            line_start=node.lineno,
                            line_end=end_line,
                            severity=sev,
                            category="missing_authentication",
                            title=f"Unauthenticated sensitive endpoint '{rpath}'",
                            attack_path_summary=(
                                f"Route handler '{node.name}' exposes '{rpath}' without an authentication "
                                "decorator, dependency, or session/token validation check, allowing anonymous callers "
                                "to invoke privileged or sensitive functionality."
                            ),
                            remediation=(
                                f"Enforce authentication and role/permission checks on '{node.name}' "
                                "(e.g., @login_required or FastAPI Depends(get_current_user))."
                            ),
                            evidence_snippet=self.extract_snippet(text, node.lineno, min(end_line, node.lineno + 6)),
                        )
                    )
                elif has_id_param and (has_auth_decorator or has_auth_in_body) and not has_ownership_check:
                    findings.append(
                        self.make_finding(
                            entry=entry,
                            line_start=node.lineno,
                            line_end=end_line,
                            severity=Severity.HIGH,
                            category="idor",
                            title=f"Potential IDOR on parameterized route '{rpath}'",
                            attack_path_summary=(
                                f"Route '{rpath}' accepts an object identifier parameter and checks authentication "
                                "without verifying resource ownership or administrative role."
                            ),
                            remediation=(
                                "Verify that the authenticated principal owns the requested resource ID or holds "
                                "an authorized administrative role before returning or mutating data."
                            ),
                            evidence_snippet=self.extract_snippet(text, node.lineno, min(end_line, node.lineno + 6)),
                        )
                    )

        return findings

    def _analyze_js(self, entry: FileEntry, text: str) -> list[Finding]:
        findings: list[Finding] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            match = JS_ROUTE_RE.search(line)
            if not match:
                continue
            route_path = match.group(2).lower()
            rest = match.group(3).lower()
            if any(k in route_path for k in SENSITIVE_ROUTE_KEYWORDS) and not any(
                m in rest for m in ("auth", "verify", "jwt", "session", "require")
            ):
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.HIGH,
                        category="missing_authentication",
                        title=f"Unauthenticated JS/TS route '{match.group(2)}'",
                        attack_path_summary=(
                            f"Express/router handler for '{match.group(2)}' does not reference authentication "
                            "middleware before executing the route callback."
                        ),
                        remediation="Attach authentication and authorization middleware to the route definition.",
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )
        return findings


def _get_call_name(node: ast.AST) -> str:
    parts: list[str] = []
    curr: Optional[ast.AST] = node
    while isinstance(curr, ast.Attribute):
        parts.append(curr.attr)
        curr = curr.value
    if isinstance(curr, ast.Name):
        parts.append(curr.id)
    return ".".join(reversed(parts))
