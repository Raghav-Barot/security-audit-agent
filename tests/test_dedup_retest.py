"""Tests for deduplication, Markdown/JSON output, and targeted retest diff loop."""

from __future__ import annotations

import shutil
from pathlib import Path

from agents.orchestrator import run_audit_pipeline
from scanner.dedup_merge import deduplicate_findings, merge_and_render
from scanner.mapper import build_coverage_ledger
from scanner.retest import compute_retest_diff, compute_retest_plan, load_baseline, save_baseline
from schemas.findings_schema import AuditReport, Finding, FindingStatus, Severity


def test_dedup_merges_same_key() -> None:
    h = "a" * 64
    f1 = Finding(
        id="AUD-1",
        status=FindingStatus.NEEDS_VALIDATION,
        severity=Severity.MEDIUM,
        category="sql_injection",
        file_path="app.py",
        line_start=10,
        line_end=10,
        title="SQL risk",
        attack_path_summary="Short summary",
        remediation="Parameterize query",
        disproof_notes="",
        file_hash=h,
        agent_role="input_flow_agent",
    )
    f2 = Finding(
        id="AUD-2",
        status=FindingStatus.CONFIRMED,
        severity=Severity.CRITICAL,
        category="sql_injection",
        file_path="app.py",
        line_start=10,
        line_end=12,
        title="SQL injection",
        attack_path_summary="Detailed attack path summary via interpolation",
        remediation="Use bound parameters",
        disproof_notes="Confirmed f-string",
        file_hash=h,
        agent_role="skeptic_disproof_agent",
    )
    deduped = deduplicate_findings([f1, f2])
    assert len(deduped) == 1
    assert deduped[0].status == FindingStatus.CONFIRMED
    assert deduped[0].severity == Severity.CRITICAL
    assert deduped[0].line_end == 12
    assert "input_flow_agent" in deduped[0].agent_role


def test_targeted_retest_diff_detects_resolved_persisting_and_regressions(tmp_path: Path) -> None:
    repo = tmp_path / "sample_app"
    shutil.copytree(
        Path(__file__).resolve().parent.parent / "fixtures" / "sample_vuln_app",
        repo,
    )
    out_dir = tmp_path / "artifacts"

    # Initial audit
    ledger1 = build_coverage_ledger(repo, output_dir=out_dir)
    res1 = run_audit_pipeline(target_path=repo, ledger=ledger1, force_offline=True)
    report1 = merge_and_render(res1.verified_findings, target_path=str(repo), output_dir=out_dir, ledger=ledger1)
    save_baseline(report1.findings, ledger1.file_hashes, target_path=repo, baseline_path=out_dir / "baseline.json")

    assert (out_dir / "findings.json").exists()
    assert (out_dir / "FINAL-REPORT.md").exists()
    AuditReport.model_validate_json((out_dir / "findings.json").read_text(encoding="utf-8"))

    # Fix SQL injection in app.py and introduce a new regression in a new file
    app_file = repo / "app.py"
    app_text = app_file.read_text(encoding="utf-8")
    fixed_text = app_text.replace(
        'cursor.execute(f"SELECT id, name FROM items WHERE name LIKE \'%{term}%\'")',
        'cursor.execute("SELECT id, name FROM items WHERE name LIKE ?", (f"%{term}%",))',
    )
    assert fixed_text != app_text
    app_file.write_text(fixed_text, encoding="utf-8")

    (repo / "new_admin.py").write_text(
        'from flask import Flask\napp = Flask(__name__)\n@app.post("/api/admin/purge")\ndef purge():\n    return "ok"\n',
        encoding="utf-8",
    )

    baseline = load_baseline(out_dir / "baseline.json")
    assert baseline is not None
    ledger2 = build_coverage_ledger(repo, output_dir=out_dir)
    plan = compute_retest_plan(ledger2, baseline)

    assert "app.py" in plan.modified_files
    assert "new_admin.py" in plan.new_files

    res2 = run_audit_pipeline(target_path=repo, ledger=ledger2, units=plan.target_units, force_offline=True)
    diff = compute_retest_diff(
        baseline=baseline,
        current_findings=res2.verified_findings,
        plan=plan,
        target_path=repo,
        output_path=out_dir / "retest-diff.json",
    )

    assert any(f.category == "sql_injection" for f in diff.resolved)
    assert any(f.category == "hardcoded_secret" for f in diff.persisting)
    assert any(f.file_path == "new_admin.py" and f.category == "missing_authentication" for f in diff.new_regressions)
