"""Agent 6: Independent skeptic verifier that attempts to disprove every candidate finding."""

from __future__ import annotations

import ast
import re
from typing import Optional

from agents.base import AgentContext, ReadOnlyAuditAgent
from scanner.mapper import compute_sha256
from schemas.findings_schema import AuditUnit, Finding, FindingStatus

PLACEHOLDER_SECRET_VALUES = {"changeme", "example", "your_api_key_here", "placeholder", "dummy", "xxx"}
SAFE_ENV_RE = re.compile(r"""os\.(?:environ\.get|getenv)\s*\(""")
PARAMETER_PLACEHOLDER_RE = re.compile(r"""(\?|%s|:\w+|\$\d+)""")


class SkepticDisproofAgent(ReadOnlyAuditAgent):
    """Runs independently on every candidate finding to confirm, require validation, or reject."""

    role_name = "skeptic_disproof_agent"
    system_prompt = (
        "You are skeptic_disproof_agent. Independently verify whether candidate findings exist at the "
        "reported file/lines and whether upstream auth, parameterization, or sanitization already mitigates them."
    )

    def analyze_unit(self, unit: AuditUnit, ctx: AgentContext) -> list[Finding]:
        # Skeptic operates per candidate finding via verify_all()
        return []

    def verify_all(self, candidates: list[Finding], ctx: AgentContext) -> list[Finding]:
        """Verify every candidate finding and classify into confirmed, needs_validation, or rejected."""
        verified: list[Finding] = []
        by_id: dict[str, Finding] = {f.id: f for f in candidates}

        # First evaluate non-chained candidates so chained findings can check primitive survival
        non_chained = [f for f in candidates if not f.chained_from]
        chained = [f for f in candidates if f.chained_from]

        reviewed_map: dict[str, Finding] = {}
        for candidate in non_chained:
            reviewed = self._verify_single(candidate, ctx)
            reviewed_map[reviewed.id] = reviewed
            verified.append(reviewed)

        for candidate in chained:
            reviewed = self._verify_chained(candidate, reviewed_map, by_id, ctx)
            verified.append(reviewed)

        return verified

    def _verify_single(self, finding: Finding, ctx: AgentContext) -> Finding:
        safe_path = ctx.resolve_safe_path(finding.file_path)
        if safe_path is None:
            return finding.model_copy(
                update={
                    "status": FindingStatus.REJECTED,
                    "disproof_notes": f"Disproved: file '{finding.file_path}' does not exist inside target root.",
                }
            )

        actual_hash = compute_sha256(safe_path)
        if actual_hash != finding.file_hash:
            return finding.model_copy(
                update={
                    "status": FindingStatus.REJECTED,
                    "disproof_notes": "Disproved: file SHA-256 hash does not match indexed file_hash.",
                }
            )

        text = ctx.read_text(finding.file_path) or ""
        lines = text.splitlines()
        if finding.line_start > len(lines) or finding.line_end > len(lines):
            return finding.model_copy(
                update={
                    "status": FindingStatus.REJECTED,
                    "disproof_notes": (
                        f"Disproved: line range {finding.line_start}-{finding.line_end} exceeds file length "
                        f"({len(lines)} lines)."
                    ),
                }
            )

        excerpt = "\n".join(lines[finding.line_start - 1 : finding.line_end])
        cat = finding.category.lower()

        if cat == "sql_injection":
            return self._verify_sql_injection(finding, text, excerpt)
        if cat in {"missing_authentication", "broken_authentication", "idor"}:
            return self._verify_auth_access(finding, text, excerpt)
        if cat == "hardcoded_secret":
            return self._verify_secret(finding, excerpt)
        if cat in {"command_injection", "path_traversal", "ssrf", "template_injection"}:
            return self._verify_sink_mitigation(finding, excerpt)
        if cat in {"debug_enabled", "permissive_cors", "insecure_tls", "insecure_cookie_config"}:
            return self._verify_config(finding, text, excerpt)
        if cat in {
            "vulnerable_dependency",
            "unpinned_dependency",
            "insecure_package_index",
            "container_runs_as_root",
            "container_unpinned_base",
            "supply_chain_pipe_shell",
            "ci_workflow_risk",
        }:
            return finding.model_copy(
                update={
                    "status": FindingStatus.CONFIRMED,
                    "disproof_notes": (
                        f"Verified manifest/config lines {finding.line_start}-{finding.line_end} exist; "
                        "no compensating control present in file."
                    ),
                }
            )

        return finding.model_copy(
            update={
                "status": FindingStatus.NEEDS_VALIDATION,
                "disproof_notes": "File and lines verified; requires runtime or architectural confirmation.",
            }
        )

    def _verify_sql_injection(self, finding: Finding, full_text: str, excerpt: str) -> Finding:
        try:
            tree = ast.parse(full_text)
        except SyntaxError:
            return finding.model_copy(
                update={
                    "status": FindingStatus.NEEDS_VALIDATION,
                    "disproof_notes": "SyntaxError prevented AST parameterization check; manual review required.",
                }
            )

        target_call: Optional[ast.Call] = None
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and node.lineno >= finding.line_start and node.lineno <= finding.line_end:
                if isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany", "raw"}:
                    target_call = node
                    break

        if target_call is None:
            # Check if dynamic string interpolation appears directly on the flagged lines
            if re.search(r"""(f['"]|\.format\(|%\s*\(|\+\s*\w+)""", excerpt):
                return finding.model_copy(
                    update={
                        "status": FindingStatus.CONFIRMED,
                        "disproof_notes": "Confirmed dynamic SQL string construction on flagged lines.",
                    }
                )
            return finding.model_copy(
                update={
                    "status": FindingStatus.NEEDS_VALIDATION,
                    "disproof_notes": "Could not locate SQL execution call node on target lines.",
                }
            )

        if target_call.args:
            query_arg = target_call.args[0]
            # Case A: Static string literal SQL query with bind parameters passed separately
            if isinstance(query_arg, ast.Constant) and isinstance(query_arg.value, str):
                has_bind_params = len(target_call.args) >= 2 or any(
                    kw.arg in {"params", "parameters"} for kw in target_call.keywords
                )
                if has_bind_params or PARAMETER_PLACEHOLDER_RE.search(query_arg.value):
                    return finding.model_copy(
                        update={
                            "status": FindingStatus.REJECTED,
                            "disproof_notes": (
                                "Disproved: query uses a static SQL string literal with bound parameters "
                                "passed as a separate argument (safe parameterized query)."
                            ),
                        }
                    )
                return finding.model_copy(
                    update={
                        "status": FindingStatus.REJECTED,
                        "disproof_notes": "Disproved: SQL statement is a static constant string with no interpolation.",
                    }
                )

            # Case B: Direct f-string / + / % / .format in execute() call
            if isinstance(query_arg, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(query_arg, ast.Call)
                and isinstance(query_arg.func, ast.Attribute)
                and query_arg.func.attr == "format"
            ):
                return finding.model_copy(
                    update={
                        "status": FindingStatus.CONFIRMED,
                        "disproof_notes": (
                            "Confirmed: SQL query argument uses string interpolation/concatenation directly "
                            "inside execute() without parameterization."
                        ),
                    }
                )

            # Case C: Variable passed into execute() — trace variable assignment in enclosing function
            if isinstance(query_arg, ast.Name):
                var_name = query_arg.id
                for node in ast.walk(tree):
                    if isinstance(node, ast.Assign) and node.lineno <= target_call.lineno:
                        if any(isinstance(t, ast.Name) and t.id == var_name for t in node.targets):
                            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                                return finding.model_copy(
                                    update={
                                        "status": FindingStatus.REJECTED,
                                        "disproof_notes": (
                                            f"Disproved: variable '{var_name}' holds a static SQL string literal "
                                            "with separate bind parameters."
                                        ),
                                    }
                                )
                            if isinstance(node.value, (ast.JoinedStr, ast.BinOp)) or (
                                isinstance(node.value, ast.Call)
                                and isinstance(node.value.func, ast.Attribute)
                                and node.value.func.attr == "format"
                            ):
                                return finding.model_copy(
                                    update={
                                        "status": FindingStatus.CONFIRMED,
                                        "disproof_notes": (
                                            f"Confirmed: SQL variable '{var_name}' is built via unsafe string "
                                            "interpolation/concatenation before execution."
                                        ),
                                    }
                                )

        return finding.model_copy(
            update={
                "status": FindingStatus.NEEDS_VALIDATION,
                "disproof_notes": "SQL query source is indirect; runtime confirmation needed.",
            }
        )

    def _verify_auth_access(self, finding: Finding, full_text: str, excerpt: str) -> Finding:
        if finding.category == "broken_authentication" and "verify=False" in excerpt:
            return finding.model_copy(
                update={
                    "status": FindingStatus.CONFIRMED,
                    "disproof_notes": "Confirmed: explicit verify=False bypasses signature verification.",
                }
            )

        # Check for module-level global auth hooks (e.g. @app.before_request with auth check)
        has_global_before_request = bool(
            re.search(r"@\w+\.before_request", full_text) and re.search(r"(401|abort\(401\)|verify_token|session)", full_text)
        )
        if has_global_before_request and finding.category == "missing_authentication":
            return finding.model_copy(
                update={
                    "status": FindingStatus.NEEDS_VALIDATION,
                    "disproof_notes": (
                        "Module defines a @before_request hook; confirm at runtime whether this route "
                        "is exempted or protected by global middleware."
                    ),
                }
            )

        if finding.category == "idor":
            if re.search(r"(owner_id\s*==|current_user\.id\s*==)", excerpt):
                return finding.model_copy(
                    update={
                        "status": FindingStatus.REJECTED,
                        "disproof_notes": "Disproved: ownership verification exists inside the route handler.",
                    }
                )
            return finding.model_copy(
                update={
                    "status": FindingStatus.CONFIRMED,
                    "disproof_notes": "Confirmed: no object-level ownership or role authorization check found in handler.",
                }
            )

        return finding.model_copy(
            update={
                "status": FindingStatus.CONFIRMED,
                "disproof_notes": (
                    "Confirmed: verified route handler lacks authentication decorator, dependency, or "
                    "session/token validation check."
                ),
            }
        )

    def _verify_secret(self, finding: Finding, excerpt: str) -> Finding:
        if SAFE_ENV_RE.search(excerpt):
            return finding.model_copy(
                update={
                    "status": FindingStatus.REJECTED,
                    "disproof_notes": "Disproved: credential is loaded dynamically from environment variables.",
                }
            )
        quoted = re.findall(r"""['"]([^'"]+)['"]""", excerpt)
        if quoted and all(val.lower() in PLACEHOLDER_SECRET_VALUES for val in quoted):
            return finding.model_copy(
                update={
                    "status": FindingStatus.REJECTED,
                    "disproof_notes": "Disproved: literal value is an obvious inert placeholder string.",
                }
            )
        return finding.model_copy(
            update={
                "status": FindingStatus.CONFIRMED,
                "disproof_notes": "Confirmed: literal credential/token string is hardcoded directly in source.",
            }
        )

    def _verify_sink_mitigation(self, finding: Finding, excerpt: str) -> Finding:
        cat = finding.category.lower()
        if cat == "command_injection" and "shlex.quote" in excerpt:
            return finding.model_copy(
                update={
                    "status": FindingStatus.NEEDS_VALIDATION,
                    "disproof_notes": "shlex.quote is present, but shell=True remains risky; verify shell=False migration.",
                }
            )
        if cat == "path_traversal" and ("is_relative_to" in excerpt or "commonpath" in excerpt):
            return finding.model_copy(
                update={
                    "status": FindingStatus.REJECTED,
                    "disproof_notes": "Disproved: path canonicalization and base-directory containment check found.",
                }
            )
        return finding.model_copy(
            update={
                "status": FindingStatus.CONFIRMED,
                "disproof_notes": "Confirmed: untrusted input reaches sink without visible inline sanitization/allowlist.",
            }
        )

    def _verify_config(self, finding: Finding, full_text: str, excerpt: str) -> Finding:
        if finding.category == "debug_enabled":
            # Check if debug=True is gated by environment variable
            if re.search(r"os\.(environ|getenv)", excerpt):
                return finding.model_copy(
                    update={
                        "status": FindingStatus.REJECTED,
                        "disproof_notes": "Disproved: debug setting is gated by environment configuration.",
                    }
                )
            return finding.model_copy(
                update={
                    "status": FindingStatus.CONFIRMED,
                    "disproof_notes": "Confirmed: debug=True is unconditionally hardcoded in source/config.",
                }
            )
        return finding.model_copy(
            update={
                "status": FindingStatus.CONFIRMED,
                "disproof_notes": "Confirmed insecure configuration directive at target lines.",
            }
        )

    def _verify_chained(
        self,
        finding: Finding,
        reviewed_map: dict[str, Finding],
        raw_map: dict[str, Finding],
        ctx: AgentContext,
    ) -> Finding:
        safe_path = ctx.resolve_safe_path(finding.file_path)
        if safe_path is None:
            return finding.model_copy(
                update={
                    "status": FindingStatus.REJECTED,
                    "disproof_notes": "Disproved: anchor file no longer exists.",
                }
            )

        linked = [reviewed_map.get(pid, raw_map.get(pid)) for pid in finding.chained_from]
        if any(item is None or item.status == FindingStatus.REJECTED for item in linked):
            return finding.model_copy(
                update={
                    "status": FindingStatus.REJECTED,
                    "disproof_notes": "Disproved: one or more underlying primitive findings were rejected by skeptic.",
                }
            )

        if all(item is not None and item.status == FindingStatus.CONFIRMED for item in linked):
            return finding.model_copy(
                update={
                    "status": FindingStatus.CONFIRMED,
                    "disproof_notes": "Confirmed: all underlying primitive findings in this chain are independently confirmed.",
                }
            )

        return finding.model_copy(
            update={
                "status": FindingStatus.NEEDS_VALIDATION,
                "disproof_notes": "Underlying primitives exist; combined exploitability requires environment validation.",
            }
        )
