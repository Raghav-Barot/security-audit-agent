"""Unit tests for deterministic repository mapping, hashing, and exclusions."""

from __future__ import annotations

from pathlib import Path

from scanner.mapper import build_coverage_ledger, compute_sha256
from schemas.findings_schema import CoverageLedger


def test_mapper_ignores_excluded_dirs_and_binaries(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hello')\n", encoding="utf-8")
    (repo / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    (repo / "raw.bin").write_bytes(b"\x00\x01\x02\xff\xfe")

    for ignored in (".git", "node_modules", ".venv", "build", "dist"):
        d = repo / ignored
        d.mkdir()
        (d / "ignored.py").write_text("SECRET = '123456789'\n", encoding="utf-8")

    out_dir = tmp_path / "artifacts"
    ledger = build_coverage_ledger(repo, output_dir=out_dir, unit_size=12)

    assert ledger.total_files == 1
    assert ledger.units[0].files[0].file_path == "app.py"
    assert ledger.file_hashes["app.py"] == compute_sha256(repo / "app.py")
    assert (out_dir / "coverage-ledger.json").exists()

    reloaded = CoverageLedger.model_validate_json((out_dir / "coverage-ledger.json").read_text(encoding="utf-8"))
    assert reloaded.total_files == 1


def test_mapper_batches_files_into_bounded_units(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    for i in range(25):
        (repo / f"mod_{i:02d}.py").write_text(f"VAL = {i}\n", encoding="utf-8")

    ledger = build_coverage_ledger(repo, output_dir=tmp_path / "artifacts", unit_size=12, write_ledger=False)
    assert ledger.total_files == 25
    assert [len(u.files) for u in ledger.units] == [12, 12, 1]
    assert [u.unit_id for u in ledger.units] == ["unit-001", "unit-002", "unit-003"]
