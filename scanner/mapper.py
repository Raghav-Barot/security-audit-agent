"""Deterministic repository mapper, SHA-256 hasher, and audit-unit batcher."""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from schemas.findings_schema import AuditUnit, CoverageLedger, FileEntry

DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        "build",
        "dist",
        ".next",
        ".nuxt",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".eggs",
        "coverage",
        "target",
        "out",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".webp",
        ".ico",
        ".svgz",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".lib",
        ".a",
        ".o",
        ".obj",
        ".pyc",
        ".pyo",
        ".pyd",
        ".class",
        ".jar",
        ".war",
        ".wasm",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".wav",
        ".avi",
        ".mov",
        ".mkv",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".bin",
        ".dat",
        ".lockb",
    }
)

EXTENSION_LANGUAGES: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".ini": "ini",
    ".cfg": "config",
    ".conf": "config",
    ".env": "dotenv",
    ".sh": "shell",
    ".bash": "shell",
    ".ps1": "powershell",
    ".sql": "sql",
    ".html": "html",
    ".htm": "html",
    ".xml": "xml",
    ".md": "markdown",
    ".txt": "text",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".rb": "ruby",
    ".php": "php",
}

MAX_FILE_SIZE_BYTES = 1_048_576  # 1 MiB guard for generated/minified bundles


def compute_sha256(file_path: Path) -> str:
    """Compute hex-encoded SHA-256 digest for a file."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_binary_file(file_path: Path) -> bool:
    """Return True if file extension or leading bytes indicate binary/non-UTF8 content."""
    if file_path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with file_path.open("rb") as handle:
            sample = handle.read(8192)
    except OSError:
        return True
    if b"\x00" in sample:
        return True
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def detect_language(file_path: Path) -> str:
    """Classify source/config file language from filename or extension."""
    name_lower = file_path.name.lower()
    if name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
        return "dockerfile"
    if name_lower.startswith("requirements") and name_lower.endswith(".txt"):
        return "requirements"
    if name_lower in {"package.json", "package-lock.json", "poetry.lock", "pipfile", "pipfile.lock"}:
        return "manifest"
    if name_lower.startswith(".env"):
        return "dotenv"
    return EXTENSION_LANGUAGES.get(file_path.suffix.lower(), "text")


def _count_lines(file_path: Path) -> int:
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    if not text:
        return 0
    return len(text.splitlines())


def _chunk_files(entries: list[FileEntry], unit_size: int) -> list[AuditUnit]:
    """Group sorted FileEntry items into deterministic bounded audit units."""
    units: list[AuditUnit] = []
    for index in range(0, len(entries), unit_size):
        batch = entries[index : index + unit_size]
        unit_number = (index // unit_size) + 1
        units.append(
            AuditUnit(
                unit_id=f"unit-{unit_number:03d}",
                files=batch,
                total_bytes=sum(item.size_bytes for item in batch),
            )
        )
    return units


def build_coverage_ledger(
    target_path: str | Path,
    output_dir: str | Path = "artifacts",
    unit_size: int = 12,
    extra_excluded_dirs: Iterable[str] = (),
    write_ledger: bool = True,
) -> CoverageLedger:
    """Walk target_path deterministically, hash source files, group into units, and write coverage-ledger.json."""
    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    clamped_unit_size = max(1, min(unit_size, 15))
    excluded_dirs = set(DEFAULT_EXCLUDED_DIRS) | set(extra_excluded_dirs)
    out_dir_resolved = Path(output_dir).resolve()

    skipped_reasons: dict[str, int] = {}
    entries: list[FileEntry] = []

    def record_skip(reason: str) -> None:
        skipped_reasons[reason] = skipped_reasons.get(reason, 0) + 1

    if root.is_file():
        candidate_paths = [root]
        base_root = root.parent
    else:
        candidate_paths = []
        base_root = root
        for current_root, dirnames, filenames in os.walk(root):
            current_path = Path(current_root)
            # Prune excluded directories and the output artifact directory deterministically
            filtered_dirs: list[str] = []
            for dname in sorted(dirnames):
                dpath = (current_path / dname).resolve()
                if dname in excluded_dirs or dpath == out_dir_resolved:
                    record_skip(f"excluded_dir:{dname}")
                    continue
                filtered_dirs.append(dname)
            dirnames[:] = filtered_dirs

            for fname in sorted(filenames):
                candidate_paths.append(current_path / fname)

    for fpath in candidate_paths:
        try:
            size_bytes = fpath.stat().st_size
        except OSError:
            record_skip("stat_error")
            continue

        if size_bytes > MAX_FILE_SIZE_BYTES:
            record_skip("exceeds_max_size")
            continue

        if is_binary_file(fpath):
            record_skip("binary_or_non_utf8")
            continue

        rel_path = fpath.relative_to(base_root).as_posix()
        sha256 = compute_sha256(fpath)
        entries.append(
            FileEntry(
                file_path=rel_path,
                sha256=sha256,
                size_bytes=size_bytes,
                line_count=_count_lines(fpath),
                language=detect_language(fpath),
            )
        )

    entries.sort(key=lambda item: item.file_path)
    units = _chunk_files(entries, clamped_unit_size)
    file_hashes = {item.file_path: item.sha256 for item in entries}

    ledger = CoverageLedger(
        generated_at=datetime.now(timezone.utc).isoformat(),
        target_path=str(root),
        total_files=len(entries),
        skipped_files_count=sum(skipped_reasons.values()),
        skipped_reasons=skipped_reasons,
        unit_size_target=clamped_unit_size,
        units=units,
        file_hashes=file_hashes,
    )

    if write_ledger:
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / "coverage-ledger.json").write_text(
            ledger.model_dump_json(indent=2),
            encoding="utf-8",
        )

    return ledger
