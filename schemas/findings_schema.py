"""Strict Pydantic models for findings, coverage ledgers, baselines, and retest diffs."""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class FindingStatus(str, Enum):
    """Verification status assigned after skeptic review."""

    CONFIRMED = "confirmed"
    NEEDS_VALIDATION = "needs_validation"
    REJECTED = "rejected"


class Severity(str, Enum):
    """Normalized finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}

STATUS_RANK: dict[FindingStatus, int] = {
    FindingStatus.CONFIRMED: 3,
    FindingStatus.NEEDS_VALIDATION: 2,
    FindingStatus.REJECTED: 1,
}


class Finding(BaseModel):
    """Strict machine-readable schema for every candidate or verified finding."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    id: str = Field(..., min_length=1, description="Deterministic unique identifier for the finding.")
    status: FindingStatus = Field(
        default=FindingStatus.NEEDS_VALIDATION,
        description="Verification status: confirmed, needs_validation, or rejected.",
    )
    severity: Severity = Field(..., description="Risk severity: critical, high, medium, low, or info.")
    category: str = Field(..., min_length=1, description="Vulnerability or misconfiguration category.")
    file_path: str = Field(..., min_length=1, description="POSIX-normalized path relative to target root.")
    line_start: int = Field(..., ge=1, description="1-based starting line number.")
    line_end: int = Field(..., ge=1, description="1-based ending line number.")
    title: str = Field(..., min_length=1, description="Concise finding title.")
    attack_path_summary: str = Field(
        ...,
        min_length=1,
        description="Analytical summary of how untrusted input or missing control creates risk.",
    )
    remediation: str = Field(..., min_length=1, description="Actionable fix recommendation.")
    disproof_notes: str = Field(
        default="",
        description="Notes from skeptic_disproof_agent explaining confirmation or disproof.",
    )
    file_hash: str = Field(..., min_length=64, max_length=64, description="SHA-256 hex digest of file_path.")
    agent_role: str = Field(
        default="unknown",
        description="Originating specialist or synthesizer agent role.",
    )
    is_primitive: bool = Field(
        default=False,
        description="Whether this finding is a low-severity primitive eligible for chaining.",
    )
    chained_from: list[str] = Field(
        default_factory=list,
        description="IDs of primitive findings combined into a chained finding.",
    )
    evidence_snippet: str = Field(
        default="",
        description="Short read-only code excerpt around the flagged lines.",
    )

    @model_validator(mode="after")
    def _validate_line_range(self) -> "Finding":
        if self.line_end < self.line_start:
            raise ValueError(f"line_end ({self.line_end}) must be >= line_start ({self.line_start})")
        return self

    def dedup_key(self) -> tuple[str, int, str]:
        """Return canonical deduplication tuple (file_path, line_start, category)."""
        return (self.file_path, self.line_start, self.category.lower())

    def match_fingerprint(self) -> tuple[str, str, str]:
        """Return line-tolerant fingerprint for baseline comparison across edits."""
        return (self.file_path, self.category.lower(), self.title.lower())


class FileEntry(BaseModel):
    """Metadata for a single indexed source file."""

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(..., min_length=1)
    sha256: str = Field(..., min_length=64, max_length=64)
    size_bytes: int = Field(..., ge=0)
    line_count: int = Field(..., ge=0)
    language: str = Field(..., min_length=1)


class AuditUnit(BaseModel):
    """Bounded group of files (~10-15) assigned together for agent review."""

    model_config = ConfigDict(extra="forbid")

    unit_id: str = Field(..., min_length=1)
    files: list[FileEntry] = Field(default_factory=list)
    total_bytes: int = Field(default=0, ge=0)


class CoverageLedger(BaseModel):
    """Deterministic manifest of scanned files, hashes, and audit units."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0")
    generated_at: str = Field(..., min_length=1)
    target_path: str = Field(..., min_length=1)
    total_files: int = Field(..., ge=0)
    skipped_files_count: int = Field(default=0, ge=0)
    skipped_reasons: dict[str, int] = Field(default_factory=dict)
    unit_size_target: int = Field(..., ge=1)
    units: list[AuditUnit] = Field(default_factory=list)
    file_hashes: dict[str, str] = Field(default_factory=dict)


class BaselineRecord(BaseModel):
    """Saved audit baseline mapping file SHA-256 hashes to findings."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0")
    generated_at: str = Field(..., min_length=1)
    target_path: str = Field(..., min_length=1)
    file_hashes: dict[str, str] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)


class RetestDiff(BaseModel):
    """Before-vs-after diff produced by targeted retest mode."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0")
    generated_at: str = Field(..., min_length=1)
    target_path: str = Field(..., min_length=1)
    modified_files: list[str] = Field(default_factory=list)
    new_files: list[str] = Field(default_factory=list)
    deleted_files: list[str] = Field(default_factory=list)
    previously_flagged_files: list[str] = Field(default_factory=list)
    re_audited_files: list[str] = Field(default_factory=list)
    resolved: list[Finding] = Field(default_factory=list)
    persisting: list[Finding] = Field(default_factory=list)
    new_regressions: list[Finding] = Field(default_factory=list)


class AuditReport(BaseModel):
    """Top-level machine-readable JSON report written to artifacts/findings.json."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0")
    generated_at: str = Field(..., min_length=1)
    target_path: str = Field(..., min_length=1)
    summary: dict[str, int] = Field(default_factory=dict)
    by_severity: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    retest_diff: Optional[RetestDiff] = Field(default=None)
