"""CLI entrypoint for the multi-agent security audit and targeted re-test tool."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from agents.base import AgentContext, LLMConfig
from agents.chainer_agent import ChainerAgent
from agents.orchestrator import run_audit_pipeline
from agents.skeptic_disproof_agent import SkepticDisproofAgent
from scanner.dedup_merge import deduplicate_findings, merge_and_render
from scanner.mapper import build_coverage_ledger
from scanner.retest import compute_retest_diff, compute_retest_plan, load_baseline, save_baseline


def _run_full_audit(args: argparse.Namespace) -> int:
    output_dir = Path(args.output_dir)
    ledger = build_coverage_ledger(
        target_path=args.target_path,
        output_dir=output_dir,
        unit_size=args.unit_size,
        write_ledger=True,
    )
    pipeline_res = run_audit_pipeline(
        target_path=args.target_path,
        ledger=ledger,
        force_offline=args.offline,
        prefer_langgraph=args.langgraph,
    )
    report = merge_and_render(
        pipeline_res.verified_findings,
        target_path=args.target_path,
        output_dir=output_dir,
        ledger=ledger,
    )
    save_baseline(
        findings=report.findings,
        file_hashes=ledger.file_hashes,
        target_path=args.target_path,
        baseline_path=output_dir / "baseline.json",
    )

    print(
        f"[audit] Indexed {ledger.total_files} file(s) in {len(ledger.units)} unit(s) "
        f"(engine={'langgraph' if pipeline_res.used_langgraph else 'modular'})."
    )
    print(
        f"[audit] Findings -> confirmed={report.summary['confirmed']}, "
        f"needs_validation={report.summary['needs_validation']}, "
        f"rejected={report.summary['rejected']}"
    )
    print(f"[audit] Artifacts written to {output_dir.resolve()}")
    return 0


def _run_retest(args: argparse.Namespace, fallback_if_missing: bool = False) -> int:
    output_dir = Path(args.output_dir)
    baseline_path = output_dir / "baseline.json"
    baseline = load_baseline(baseline_path)

    if baseline is None:
        if fallback_if_missing:
            print("[retest] No baseline.json found; running initial baseline audit instead.")
            return _run_full_audit(args)
        print(
            f"[retest] Error: baseline not found at {baseline_path}. "
            "Run 'python main.py audit <target_path>' first.",
            file=sys.stderr,
        )
        return 2

    ledger = build_coverage_ledger(
        target_path=args.target_path,
        output_dir=output_dir,
        unit_size=args.unit_size,
        write_ledger=True,
    )
    plan = compute_retest_plan(ledger, baseline)

    re_audited_non_chained = []
    used_langgraph = False
    if plan.target_units:
        pipeline_res = run_audit_pipeline(
            target_path=args.target_path,
            ledger=ledger,
            units=plan.target_units,
            force_offline=args.offline,
            prefer_langgraph=args.langgraph,
        )
        used_langgraph = pipeline_res.used_langgraph
        re_audited_non_chained = [f for f in pipeline_res.verified_findings if not f.chained_from]

    preserved_non_chained = [f for f in plan.preserved_baseline_findings if not f.chained_from]
    combined_base = deduplicate_findings([*preserved_non_chained, *re_audited_non_chained])

    # Re-evaluate cross-unit chains on the merged active finding set
    ctx = AgentContext(
        target_root=Path(args.target_path).resolve(),
        file_hashes=ledger.file_hashes,
        llm_config=LLMConfig.from_env(force_offline=args.offline),
    )
    chained = ChainerAgent().synthesize(combined_base, ctx)
    verified_chained = SkepticDisproofAgent().verify_all([*combined_base, *chained], ctx)
    final_findings = deduplicate_findings(verified_chained)

    diff = compute_retest_diff(
        baseline=baseline,
        current_findings=final_findings,
        plan=plan,
        target_path=args.target_path,
        output_path=output_dir / "retest-diff.json",
    )
    report = merge_and_render(
        final_findings,
        target_path=args.target_path,
        output_dir=output_dir,
        ledger=ledger,
        retest_diff=diff,
    )

    if getattr(args, "update_baseline", False):
        save_baseline(
            findings=report.findings,
            file_hashes=ledger.file_hashes,
            target_path=args.target_path,
            baseline_path=baseline_path,
        )

    print(
        f"[retest] Modified={len(diff.modified_files)}, New={len(diff.new_files)}, "
        f"Deleted={len(diff.deleted_files)}, Re-audited={len(diff.re_audited_files)} file(s) "
        f"(engine={'langgraph' if used_langgraph else 'modular'})."
    )
    print(
        f"[retest] Diff -> resolved={len(diff.resolved)}, persisting={len(diff.persisting)}, "
        f"new_regressions={len(diff.new_regressions)}"
    )
    print(f"[retest] Artifacts written to {output_dir.resolve()}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-audit-agent",
        description="Modular multi-agent static code security audit tool with skeptic disproof and targeted retest.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_common_args(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("target_path", help="Path to repository or directory to audit.")
        sub.add_argument(
            "--output-dir",
            default="artifacts",
            help="Directory for JSON/Markdown artifacts (default: artifacts).",
        )
        sub.add_argument(
            "--unit-size",
            type=int,
            default=12,
            help="Target files per bounded audit unit, 1-15 (default: 12).",
        )
        sub.add_argument(
            "--offline",
            action="store_true",
            help="Force built-in deterministic AST/heuristic backend even if API keys are set.",
        )
        sub.add_argument(
            "--langgraph",
            action="store_true",
            help="Use optional LangGraph StateGraph orchestrator if installed.",
        )

    audit_parser = subparsers.add_parser("audit", help="Run a security audit (or targeted retest with --retest).")
    add_common_args(audit_parser)
    audit_parser.add_argument(
        "--retest",
        action="store_true",
        help="Compare against artifacts/baseline.json and re-audit only changed/new units and flagged files.",
    )
    audit_parser.add_argument(
        "--update-baseline",
        action="store_true",
        help="When used with --retest, overwrite baseline.json with the new run's results.",
    )

    retest_parser = subparsers.add_parser(
        "retest",
        help="Compare against baseline.json and re-audit only modified/new units and previously flagged files.",
    )
    add_common_args(retest_parser)
    retest_parser.add_argument(
        "--update-baseline",
        action="store_true",
        help="Overwrite baseline.json with the new retest results.",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "audit":
        if args.retest:
            return _run_retest(args, fallback_if_missing=True)
        return _run_full_audit(args)
    if args.command == "retest":
        return _run_retest(args, fallback_if_missing=False)
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
