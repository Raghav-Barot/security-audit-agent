"""Finding deduplication, JSON serialization, and Markdown report rendering."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from schemas.findings_schema import (
    SEVERITY_RANK,
    STATUS_RANK,
    AuditReport,
    CoverageLedger,
    Finding,
    FindingStatus,
    RetestDiff,
    Severity,
)


def _merge_pair(existing: Finding, incoming: Finding) -> Finding:
    """Merge two findings sharing the same (file_path, line_start, category) key."""
    # Prefer the finding with higher status authority, then higher severity
    existing_score = (STATUS_RANK[existing.status], SEVERITY_RANK[existing.severity])
    incoming_score = (STATUS_RANK[incoming.status], SEVERITY_RANK[incoming.severity])
    primary, secondary = (incoming, existing) if incoming_score > existing_score else (existing, incoming)

    roles = [r.strip() for r in f"{primary.agent_role},{secondary.agent_role}".split(",") if r.strip()]
    dedup_roles = ", ".join(dict.fromkeys(roles))

    notes_parts = [n.strip() for n in (primary.disproof_notes, secondary.disproof_notes) if n.strip()]
    merged_notes = " | ".join(dict.fromkeys(notes_parts))

    chained = list(dict.fromkeys([*primary.chained_from, *secondary.chained_from]))
    attack_summary = (
        primary.attack_path_summary
        if len(primary.attack_path_summary) >= len(secondary.attack_path_summary)
        else secondary.attack_path_summary
    )
    remediation = (
        primary.remediation if len(primary.remediation) >= len(secondary.remediation) else secondary.remediation
    )

    return primary.model_copy(
        update={
            "line_end": max(primary.line_end, secondary.line_end),
            "severity": primary.severity
            if SEVERITY_RANK[primary.severity] >= SEVERITY_RANK[secondary.severity]
            else secondary.severity,
            "agent_role": dedup_roles or primary.agent_role,
            "disproof_notes": merged_notes,
            "attack_path_summary": attack_summary,
            "remediation": remediation,
            "chained_from": chained,
            "evidence_snippet": primary.evidence_snippet or secondary.evidence_snippet,
        }
    )


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate findings by (file_path, line_start, category) and sort deterministically."""
    merged_by_key: dict[tuple[str, int, str], Finding] = {}
    for finding in findings:
        key = finding.dedup_key()
        if key in merged_by_key:
            merged_by_key[key] = _merge_pair(merged_by_key[key], finding)
        else:
            merged_by_key[key] = finding

    result = list(merged_by_key.values())
    result.sort(
        key=lambda f: (
            -STATUS_RANK[f.status],
            -SEVERITY_RANK[f.severity],
            f.file_path,
            f.line_start,
            f.id,
        )
    )
    return result


def _render_finding_block(finding: Finding) -> list[str]:
    lines = [
        f"#### [{finding.severity.value.upper()}] {finding.title} (`{finding.id}`)",
        f"- **Status:** `{finding.status.value}`",
        f"- **Category:** `{finding.category}`",
        f"- **Location:** `{finding.file_path}:{finding.line_start}-{finding.line_end}`",
        f"- **File Hash:** `{finding.file_hash[:12]}...`",
        f"- **Agent Role:** `{finding.agent_role}`",
        f"- **Attack Path Summary:** {finding.attack_path_summary}",
        f"- **Remediation:** {finding.remediation}",
    ]
    if finding.chained_from:
        lines.append(f"- **Chained Primitives:** `{', '.join(finding.chained_from)}`")
    if finding.disproof_notes:
        lines.append(f"- **Skeptic Notes:** {finding.disproof_notes}")
    if finding.evidence_snippet:
        lines.extend(["", "```", finding.evidence_snippet.rstrip(), "```"])
    lines.append("")
    return lines


def render_markdown_report(
    report: AuditReport,
    ledger: Optional[CoverageLedger] = None,
) -> str:
    """Render AuditReport into a structured Markdown security audit report."""
    lines: list[str] = [
        "# Security Audit Report",
        "",
        f"- **Target Path:** `{report.target_path}`",
        f"- **Generated At:** `{report.generated_at}`",
        f"- **Schema Version:** `{report.schema_version}`",
    ]
    if ledger is not None:
        lines.append(
            f"- **Coverage:** `{ledger.total_files}` files across `{len(ledger.units)}` audit unit(s) "
            f"(`{ledger.skipped_files_count}` skipped)"
        )

    lines.extend(
        [
            "",
            "## Summary",
            "",
            "| Metric | Count |",
            "| --- | ---: |",
            f"| Total Deduplicated Candidates | {report.summary.get('total', 0)} |",
            f"| Confirmed | {report.summary.get('confirmed', 0)} |",
            f"| Needs Validation | {report.summary.get('needs_validation', 0)} |",
            f"| Rejected (Disproved) | {report.summary.get('rejected', 0)} |",
            "",
            "### Active Findings by Severity (Confirmed + Needs Validation)",
            "",
            "| Severity | Count |",
            "| --- | ---: |",
        ]
    )
    for sev in Severity:
        lines.append(f"| {sev.value.capitalize()} | {report.by_severity.get(sev.value, 0)} |")
    lines.append("")

    if report.retest_diff is not None:
        diff = report.retest_diff
        lines.extend(
            [
                "## Targeted Re-Test Diff",
                "",
                f"- **Modified Files:** {len(diff.modified_files)} ({', '.join(diff.modified_files) or 'none'})",
                f"- **New Files:** {len(diff.new_files)} ({', '.join(diff.new_files) or 'none'})",
                f"- **Deleted Files:** {len(diff.deleted_files)} ({', '.join(diff.deleted_files) or 'none'})",
                f"- **Re-Audited Files:** {len(diff.re_audited_files)}",
                f"- **Resolved:** {len(diff.resolved)}",
                f"- **Persisting:** {len(diff.persisting)}",
                f"- **New Regressions:** {len(diff.new_regressions)}",
                "",
            ]
        )

    grouped = {
        FindingStatus.CONFIRMED: [f for f in report.findings if f.status == FindingStatus.CONFIRMED],
        FindingStatus.NEEDS_VALIDATION: [
            f for f in report.findings if f.status == FindingStatus.NEEDS_VALIDATION
        ],
        FindingStatus.REJECTED: [f for f in report.findings if f.status == FindingStatus.REJECTED],
    }

    sections = [
        ("## Confirmed Findings", grouped[FindingStatus.CONFIRMED], "No confirmed findings."),
        (
            "## Needs Validation",
            grouped[FindingStatus.NEEDS_VALIDATION],
            "No findings pending runtime/environment validation.",
        ),
        (
            "## Rejected Findings (Disproved by Skeptic)",
            grouped[FindingStatus.REJECTED],
            "No candidate findings were rejected.",
        ),
    ]

    for heading, items, empty_msg in sections:
        lines.extend([heading, ""])
        if not items:
            lines.extend([empty_msg, ""])
        else:
            for item in items:
                lines.extend(_render_finding_block(item))

    return "\n".join(lines).rstrip() + "\n"


def merge_and_render(
    findings: list[Finding],
    target_path: str,
    output_dir: str | Path = "artifacts",
    ledger: Optional[CoverageLedger] = None,
    retest_diff: Optional[RetestDiff] = None,
) -> AuditReport:
    """Deduplicate findings and write artifacts/findings.json and artifacts/FINAL-REPORT.md."""
    deduped = deduplicate_findings(findings)
    active = [f for f in deduped if f.status != FindingStatus.REJECTED]

    summary = {
        "total": len(deduped),
        "confirmed": sum(1 for f in deduped if f.status == FindingStatus.CONFIRMED),
        "needs_validation": sum(1 for f in deduped if f.status == FindingStatus.NEEDS_VALIDATION),
        "rejected": sum(1 for f in deduped if f.status == FindingStatus.REJECTED),
    }
    by_severity = {sev.value: sum(1 for f in active if f.severity == sev) for sev in Severity}

    report = AuditReport(
        generated_at=datetime.now(timezone.utc).isoformat(),
        target_path=str(Path(target_path).resolve()),
        summary=summary,
        by_severity=by_severity,
        findings=deduped,
        retest_diff=retest_diff,
    )

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "findings.json").write_text(report.model_dump_json(indent=2), encoding="utf-8")
    (out_dir / "FINAL-REPORT.md").write_text(
        render_markdown_report(report, ledger=ledger),
        encoding="utf-8",
    )
    return report
