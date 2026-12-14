"""Agent 2: Untrusted input flow tracing into SQL, shell, templates, paths, and SSRF sinks."""

from __future__ import annotations

import ast
import re
from typing import Optional

from agents.base import AgentContext, ReadOnlyAuditAgent
from schemas.findings_schema import AuditUnit, FileEntry, Finding, Severity

TAINT_SOURCE_PATTERNS = (
    "request.args",
    "request.form",
    "request.json",
    "request.values",
    "request.data",
    "request.get_json",
    "request.headers",
    "request.cookies",
    "request.files",
    "req.query",
    "req.body",
    "req.params",
    "sys.argv",
    "input(",
)

SQL_SINKS = {"execute", "executemany", "executescript", "raw"}
SHELL_SINKS = {"os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "eval", "exec"}
TEMPLATE_SINKS = {"render_template_string", "Template", "flask.render_template_string"}
PATH_SINKS = {"open", "send_file", "send_from_directory", "os.path.join", "Path"}
SSRF_SINKS = {
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "urllib.request.urlopen",
    "urlopen",
}


class InputFlowAgent(ReadOnlyAuditAgent):
    """Traces untrusted user inputs into SQL, shell, templates, paths, and SSRF sinks."""

    role_name = "input_flow_agent"
    system_prompt = (
        "You are input_flow_agent. Trace untrusted HTTP/CLI inputs to dangerous sinks "
        "(SQL execution, shell commands, template rendering, filesystem paths, outbound HTTP requests)."
    )

    def analyze_unit(self, unit: AuditUnit, ctx: AgentContext) -> list[Finding]:
        findings: list[Finding] = []
        for entry in unit.files:
            text = ctx.read_text(entry.file_path)
            if not text:
                continue
            if entry.language == "python":
                findings.extend(self._analyze_python_ast(entry, text))
            elif entry.language in {"javascript", "typescript"}:
                findings.extend(self._analyze_js_patterns(entry, text))
        return self.maybe_run_llm_review(unit, ctx, findings)

    def _analyze_python_ast(self, entry: FileEntry, text: str) -> list[Finding]:
        findings: list[Finding] = []
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return findings

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            findings.extend(self._scan_function(entry, text, node))
        return findings

    def _scan_function(
        self,
        entry: FileEntry,
        text: str,
        func: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> list[Finding]:
        findings: list[Finding] = []
        tainted_vars: set[str] = set()
        interpolated_sql_vars: set[str] = set()

        # Route handler parameters (Flask/FastAPI path or query params) are untrusted sources
        is_route = any(
            isinstance(d, ast.Call)
            and isinstance(d.func, ast.Attribute)
            and d.func.attr in {"route", "get", "post", "put", "patch", "delete"}
            for d in func.decorator_list
        )
        if is_route:
            for arg in func.args.args:
                if arg.arg not in {"self", "cls", "db", "conn", "session", "current_user"}:
                    tainted_vars.add(arg.arg)

        # Walk statements in source order inside the function for intra-procedural taint tracking
        for stmt in ast.walk(func):
            if isinstance(stmt, ast.Assign):
                rhs_src = ast.get_source_segment(text, stmt.value) or ""
                rhs_names = _collect_names(stmt.value)
                is_rhs_tainted = _contains_source(rhs_src) or bool(rhs_names & tainted_vars)
                is_rhs_interpolated = _is_dynamic_string_expr(stmt.value)

                if is_rhs_tainted:
                    for target in stmt.targets:
                        for name in _collect_names(target):
                            tainted_vars.add(name)
                            if is_rhs_interpolated:
                                interpolated_sql_vars.add(name)

            elif isinstance(stmt, ast.Call):
                call_name = _get_call_name(stmt.func)
                short_name = call_name.split(".")[-1]
                line_start = stmt.lineno
                line_end = getattr(stmt, "end_lineno", line_start)

                # 1. SQL sink
                if short_name in SQL_SINKS and stmt.args:
                    query_arg = stmt.args[0]
                    query_names = _collect_names(query_arg)
                    all_arg_names: set[str] = set()
                    for a in stmt.args:
                        all_arg_names.update(_collect_names(a))
                    arg_srcs = " ".join(ast.get_source_segment(text, a) or "" for a in stmt.args)

                    uses_interpolation = _is_dynamic_string_expr(query_arg) or bool(
                        query_names & interpolated_sql_vars
                    )
                    taint_reaches_sql = (
                        uses_interpolation
                        or bool(all_arg_names & tainted_vars)
                        or _contains_source(arg_srcs)
                    )
                    if taint_reaches_sql:
                        if uses_interpolation:
                            title = f"SQL injection via dynamic query construction in '{call_name}'"
                            summary = (
                                f"Untrusted input flows into '{call_name}' through string interpolation or "
                                "concatenation, enabling arbitrary SQL syntax manipulation."
                            )
                            sev = Severity.CRITICAL
                        else:
                            title = f"User-controlled input reaches SQL sink '{call_name}'"
                            summary = (
                                f"Untrusted input reaches '{call_name}'. Skeptic/verification must confirm "
                                "whether query parameterization strictly separates SQL code from user data."
                            )
                            sev = Severity.MEDIUM
                        findings.append(
                            self.make_finding(
                                entry=entry,
                                line_start=line_start,
                                line_end=line_end,
                                severity=sev,
                                category="sql_injection",
                                title=title,
                                attack_path_summary=summary,
                                remediation=(
                                    "Use parameterized queries with bound placeholders (e.g., cursor.execute("
                                    "'SELECT ... WHERE id = ?', (user_id,))) and never interpolate input into SQL."
                                ),
                                evidence_snippet=self.extract_snippet(text, line_start, line_end),
                            )
                        )

                # 2. Shell / code execution sink
                elif call_name in SHELL_SINKS or short_name in {"system", "popen", "eval", "exec"}:
                    shell_true = any(
                        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                        for kw in stmt.keywords
                    )
                    arg_names = _collect_all_arg_names(stmt)
                    arg_srcs = ast.get_source_segment(text, stmt) or ""
                    if (arg_names & tainted_vars or _contains_source(arg_srcs)) and (
                        shell_true or call_name in {"os.system", "os.popen", "eval", "exec"} or short_name in {"system", "popen", "eval", "exec"}
                    ):
                        findings.append(
                            self.make_finding(
                                entry=entry,
                                line_start=line_start,
                                line_end=line_end,
                                severity=Severity.CRITICAL,
                                category="command_injection",
                                title=f"Command/code injection risk at '{call_name}'",
                                attack_path_summary=(
                                    f"Untrusted input reaches '{call_name}' with shell interpretation or dynamic "
                                    "evaluation enabled, allowing arbitrary command execution."
                                ),
                                remediation="Pass an explicit argument list with shell=False and avoid eval/exec.",
                                evidence_snippet=self.extract_snippet(text, line_start, line_end),
                            )
                        )

                # 3. Template injection sink
                elif call_name in TEMPLATE_SINKS or short_name in {"render_template_string"}:
                    arg_names = _collect_all_arg_names(stmt)
                    arg_srcs = ast.get_source_segment(text, stmt) or ""
                    if arg_names & tainted_vars or _contains_source(arg_srcs):
                        findings.append(
                            self.make_finding(
                                entry=entry,
                                line_start=line_start,
                                line_end=line_end,
                                severity=Severity.HIGH,
                                category="template_injection",
                                title=f"Server-side template injection risk in '{call_name}'",
                                attack_path_summary=(
                                    f"User-controlled input flows into '{call_name}', allowing attacker-supplied "
                                    "template directives to be evaluated server-side."
                                ),
                                remediation="Render static template files via render_template() with escaped context variables.",
                                evidence_snippet=self.extract_snippet(text, line_start, line_end),
                            )
                        )

                # 4. Path traversal sink
                elif call_name in PATH_SINKS or short_name in {"open", "send_file", "send_from_directory"}:
                    arg_names = _collect_all_arg_names(stmt)
                    arg_srcs = ast.get_source_segment(text, stmt) or ""
                    if arg_names & tainted_vars or _contains_source(arg_srcs):
                        findings.append(
                            self.make_finding(
                                entry=entry,
                                line_start=line_start,
                                line_end=line_end,
                                severity=Severity.HIGH,
                                category="path_traversal",
                                title=f"Potential path traversal at '{call_name}'",
                                attack_path_summary=(
                                    f"Untrusted path input flows into '{call_name}' without clear base-directory "
                                    "canonicalization, risking arbitrary file read/write."
                                ),
                                remediation=(
                                    "Canonicalize with Path.resolve() and verify path.is_relative_to(base_dir) "
                                    "before accessing the filesystem."
                                ),
                                evidence_snippet=self.extract_snippet(text, line_start, line_end),
                            )
                        )

                # 5. SSRF sink
                elif call_name in SSRF_SINKS or short_name == "urlopen":
                    arg_names = _collect_all_arg_names(stmt)
                    arg_srcs = ast.get_source_segment(text, stmt) or ""
                    if arg_names & tainted_vars or _contains_source(arg_srcs):
                        findings.append(
                            self.make_finding(
                                entry=entry,
                                line_start=line_start,
                                line_end=line_end,
                                severity=Severity.HIGH,
                                category="ssrf",
                                title=f"Potential SSRF via outbound request '{call_name}'",
                                attack_path_summary=(
                                    f"User-controlled URL or host input reaches '{call_name}', potentially enabling "
                                    "requests to internal metadata or private network services."
                                ),
                                remediation="Enforce strict scheme/hostname allowlists and block private/link-local IPs.",
                                evidence_snippet=self.extract_snippet(text, line_start, line_end),
                            )
                        )

        return findings

    def _analyze_js_patterns(self, entry: FileEntry, text: str) -> list[Finding]:
        findings: list[Finding] = []
        js_sql_re = re.compile(r"(query|execute)\s*\(\s*`[^`]*\$\{.*req\.(query|body|params)")
        js_exec_re = re.compile(r"(exec|execSync|spawn)\s*\([^)]*req\.(query|body|params)")
        for idx, line in enumerate(text.splitlines(), start=1):
            if js_sql_re.search(line):
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.CRITICAL,
                        category="sql_injection",
                        title="Template-literal SQL interpolation with request input",
                        attack_path_summary="Request parameters are interpolated into a SQL query string.",
                        remediation="Use parameterized placeholders ($1, ?) instead of template literals.",
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )
            if js_exec_re.search(line):
                findings.append(
                    self.make_finding(
                        entry=entry,
                        line_start=idx,
                        line_end=idx,
                        severity=Severity.CRITICAL,
                        category="command_injection",
                        title="Command execution using untrusted request input",
                        attack_path_summary="Request input flows directly into child_process execution.",
                        remediation="Avoid shell execution and validate inputs against an allowlist.",
                        evidence_snippet=self.extract_snippet(text, idx, idx),
                    )
                )
        return findings


def _contains_source(source_text: str) -> bool:
    return any(pattern in source_text for pattern in TAINT_SOURCE_PATTERNS)


def _collect_names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _collect_all_arg_names(call: ast.Call) -> set[str]:
    names: set[str] = set()
    for arg in call.args:
        names.update(_collect_names(arg))
    for kw in call.keywords:
        names.update(_collect_names(kw.value))
    return names


def _is_dynamic_string_expr(node: ast.AST) -> bool:
    """Return True for f-strings, +, %, or .format(...) string building."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _get_call_name(node: ast.AST) -> str:
    parts: list[str] = []
    curr: Optional[ast.AST] = node
    while isinstance(curr, ast.Attribute):
        parts.append(curr.attr)
        curr = curr.value
    if isinstance(curr, ast.Name):
        parts.append(curr.id)
    return ".".join(reversed(parts))
