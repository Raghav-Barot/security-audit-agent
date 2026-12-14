"""Baseline persistence and hash-based targeted re-test diff engine."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from schemas.findings_schema import (
    AuditUnit,
    BaselineRecord,
    CoverageLedger,
    Finding,
    FindingStatus,
    RetestDiff,
)


@dataclass
class RetestPlan:
    """Computed scope of files and units requiring re-audit."""

    modified_files: list[str]
    new_files: list[str]
    deleted_files: list[str]
    previously_flagged_files: list[str]
    re_audited_files: list[str]
    target_units: list[AuditUnit]
    preserved_baseline_findings: list[Finding]


def save_baseline(
    findings: list[Finding],
    file_hashes: dict[str, str],
    target_path: str | Path,
    baseline_path: str | Path = Path("artifacts") / "baseline.json",
) -> BaselineRecord:
    """Persist run findings mapped against per-file SHA-256 hashes to baseline.json."""
    record = BaselineRecord(
        generated_at=datetime.now(timezone.utc).isoformat(),
        target_path=str(Path(target_path).resolve()),
        file_hashes=dict(sorted(file_hashes.items())),
        findings=findings,
    )
    dest = Path(baseline_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(record.model_dump_json(indent=2), encoding="utf-8")
    return record


def load_baseline(baseline_path: str | Path = Path("artifacts") / "baseline.json") -> Optional[BaselineRecord]:
    """Load baseline.json if present; return None if no baseline exists."""
    path = Path(baseline_path)
    if not path.exists():
        return None
    return BaselineRecord.model_validate_json(path.read_text(encoding="utf-8"))


def compute_retest_plan(ledger: CoverageLedger, baseline: BaselineRecord) -> RetestPlan:
    """Determine modified/new units and previously flagged files needing re-audit."""
    current_hashes = ledger.file_hashes
    old_hashes = baseline.file_hashes

    modified_files = sorted(
        f for f, digest in current_hashes.items() if f in old_hashes and old_hashes[f] != digest
    )
    new_files = sorted(f for f in current_hashes if f not in old_hashes)
    deleted_files = sorted(f for f in old_hashes if f not in current_hashes)

    flagged_files_all = sorted(
        {
            finding.file_path
            for finding in baseline.findings
            if finding.status != FindingStatus.REJECTED and finding.file_path in current_hashes
        }
    )

    changed_set = set(modified_files) | set(new_files)
    flagged_set = set(flagged_files_all)

    target_units: list[AuditUnit] = []
    re_audited_file_set: set[str] = set()

    for unit in ledger.units:
        unit_paths = {entry.file_path for entry in unit.files}
        if unit_paths & changed_set:
            # Re-audit entire unit when any file in that unit changed or was added
            target_units.append(unit)
            re_audited_file_set.update(unit_paths)
        elif unit_paths & flagged_set:
            # For unchanged units, re-audit only the previously flagged files
            flagged_entries = [entry for entry in unit.files if entry.file_path in flagged_set]
            target_units.append(
                AuditUnit(
                    unit_id=unit.unit_id,
                    files=flagged_entries,
                    total_bytes=sum(entry.size_bytes for entry in flagged_entries),
                )
            )
            re_audited_file_set.update(entry.file_path for entry in flagged_entries)

    deleted_set = set(deleted_files)
    preserved_baseline_findings = [
        finding
        for finding in baseline.findings
        if finding.file_path not in re_audited_file_set and finding.file_path not in deleted_set
    ]

    return RetestPlan(
        modified_files=modified_files,
        new_files=new_files,
        deleted_files=deleted_files,
        previously_flagged_files=flagged_files_all,
        re_audited_files=sorted(re_audited_file_set),
        target_units=target_units,
        preserved_baseline_findings=preserved_baseline_findings,
    )


def _active_findings(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.status != FindingStatus.REJECTED]


def _match_finding_key(finding: Finding) -> tuple[str, str, str]:
    return finding.match_fingerprint()


def compute_retest_diff(
    baseline: BaselineRecord,
    current_findings: list[Finding],
    plan: RetestPlan,
    target_path: str | Path,
    output_path: Optional[str | Path] = None,
) -> RetestDiff:
    """Compare active baseline findings against current findings (resolved, persisting, new_regressions)."""
    prev_active = _active_findings(baseline.findings)
    curr_active = _active_findings(current_findings)

    # Match primarily by exact dedup_key(), falling back to line-tolerant match_fingerprint()
    curr_by_exact: dict[tuple[str, int, str], Finding] = {f.dedup_key(): f for f in curr_active}
    prev_by_exact: dict[tuple[str, int, str], Finding] = {f.dedup_key(): f for f in prev_active}

    matched_prev_ids: set[str] = set()
    matched_curr_ids: set[str] = set()
    persisting: list[Finding] = []

    for prev in prev_active:
        exact_match = curr_by_exact.get(prev.dedup_key())
        if exact_match is not None and exact_match.id not in matched_curr_ids:
            matched_prev_ids.add(prev.id)
            matched_curr_ids.add(exact_match.id)
            persisting.append(exact_match)

    # Second pass: line-tolerant match for findings whose line_start shifted after edits
    remaining_curr = [f for f in curr_active if f.id not in matched_curr_ids]
    curr_by_fp: dict[tuple[str, str, str], list[Finding]] = {}
    for item in remaining_curr:
        curr_by_fp.setdefault(_match_finding_key(item), []).append(item)

    for prev in prev_active:
        if prev.id in matched_prev_ids:
            continue
        candidates = curr_by_fp.get(_match_finding_key(prev), [])
        if candidates:
            match = candidates.pop(0)
            matched_prev_ids.add(prev.id)
            matched_curr_ids.add(match.id)
            persisting.append(match)

    resolved = [f for f in prev_active if f.id not in matched_prev_ids]
    new_regressions = [f for f in curr_active if f.id not in matched_curr_ids and f.dedup_key() not in prev_by_exact]

    diff = RetestDiff(
        generated_at=datetime.now(timezone.utc).isoformat(),
        target_path=str(Path(target_path).resolve()),
        modified_files=plan.modified_files,
        new_files=plan.new_files,
        deleted_files=plan.deleted_files,
        previously_flagged_files=plan.previously_flagged_files,
        re_audited_files=plan.re_audited_files,
        resolved=resolved,
        persisting=persisting,
        new_regressions=new_regressions,
    )

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(diff.model_dump_json(indent=2), encoding="utf-8")

    return diff
