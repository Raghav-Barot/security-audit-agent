"""Tests for specialized audit agents, chainer synthesis, and skeptic disproof."""

from __future__ import annotations

from pathlib import Path

from agents.orchestrator import run_audit_pipeline
from scanner.mapper import build_coverage_ledger
from schemas.findings_schema import FindingStatus

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "sample_vuln_app"


def test_pipeline_confirms_real_vulns_and_rejects_parameterized_query(tmp_path: Path) -> None:
    ledger = build_coverage_ledger(FIXTURE_DIR, output_dir=tmp_path / "artifacts", write_ledger=False)
    result = run_audit_pipeline(
        target_path=FIXTURE_DIR,
        ledger=ledger,
        force_offline=True,
    )

    findings = result.verified_findings
    confirmed = [f for f in findings if f.status == FindingStatus.CONFIRMED]
    rejected = [f for f in findings if f.status == FindingStatus.REJECTED]

    confirmed_categories = {f.category for f in confirmed}
    assert "missing_authentication" in confirmed_categories
    assert "sql_injection" in confirmed_categories
    assert "hardcoded_secret" in confirmed_categories
    assert "vulnerable_dependency" in confirmed_categories

    # Chainer should synthesize at least one chained finding from primitives
    assert any(f.chained_from for f in findings), "Expected chainer_agent to produce at least one chained finding"

    # Safe parameterized query on /api/items must be rejected by skeptic_disproof_agent
    rejected_sql = [f for f in rejected if f.category == "sql_injection"]
    assert len(rejected_sql) == 1
    assert "parameterized" in rejected_sql[0].disproof_notes.lower()
