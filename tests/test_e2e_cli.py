"""End-to-end CLI tests for `audit` and `retest` commands."""

from __future__ import annotations

import shutil
from pathlib import Path

from main import main
from schemas.findings_schema import AuditReport, RetestDiff


def test_cli_audit_and_retest_e2e(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    shutil.copytree(
        Path(__file__).resolve().parent.parent / "fixtures" / "sample_vuln_app",
        repo,
    )
    out_dir = tmp_path / "artifacts"

    exit_code = main(["audit", str(repo), "--output-dir", str(out_dir), "--offline"])
    assert exit_code == 0

    findings_path = out_dir / "findings.json"
    report_path = out_dir / "FINAL-REPORT.md"
    baseline_path = out_dir / "baseline.json"
    ledger_path = out_dir / "coverage-ledger.json"

    assert findings_path.exists()
    assert report_path.exists()
    assert baseline_path.exists()
    assert ledger_path.exists()

    report = AuditReport.model_validate_json(findings_path.read_text(encoding="utf-8"))
    assert report.summary["confirmed"] >= 4
    assert report.summary["rejected"] >= 1

    # Run targeted retest with no changes -> 0 resolved, 0 new_regressions
    exit_retest = main(["retest", str(repo), "--output-dir", str(out_dir), "--offline"])
    assert exit_retest == 0

    diff = RetestDiff.model_validate_json((out_dir / "retest-diff.json").read_text(encoding="utf-8"))
    assert diff.resolved == []
    assert diff.new_regressions == []
    assert len(diff.persisting) == report.summary["confirmed"] + report.summary["needs_validation"]
