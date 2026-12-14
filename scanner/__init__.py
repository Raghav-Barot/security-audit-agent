"""Deterministic repository mapping, deduplication, reporting, and retest modules."""

from scanner.dedup_merge import deduplicate_findings, merge_and_render, render_markdown_report
from scanner.mapper import build_coverage_ledger, compute_sha256
from scanner.retest import RetestPlan, compute_retest_diff, compute_retest_plan, load_baseline, save_baseline

__all__ = [
    "RetestPlan",
    "build_coverage_ledger",
    "compute_retest_diff",
    "compute_retest_plan",
    "compute_sha256",
    "deduplicate_findings",
    "load_baseline",
    "merge_and_render",
    "render_markdown_report",
    "save_baseline",
]
