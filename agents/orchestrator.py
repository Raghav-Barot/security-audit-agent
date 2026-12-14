"""Modular multi-agent pipeline orchestrator with optional LangGraph support."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, TypedDict

from agents.auth_access_agent import AuthAccessAgent
from agents.base import AgentContext, LLMConfig, ReadOnlyAuditAgent
from agents.chainer_agent import ChainerAgent
from agents.dependency_supply_agent import DependencySupplyAgent
from agents.input_flow_agent import InputFlowAgent
from agents.secrets_config_agent import SecretsConfigAgent
from agents.skeptic_disproof_agent import SkepticDisproofAgent
from scanner.dedup_merge import deduplicate_findings
from schemas.findings_schema import AuditUnit, CoverageLedger, Finding


@dataclass
class AuditPipelineResult:
    """Intermediate and final outputs from a multi-agent pipeline run."""

    raw_candidates: list[Finding] = field(default_factory=list)
    chained_candidates: list[Finding] = field(default_factory=list)
    verified_findings: list[Finding] = field(default_factory=list)
    used_langgraph: bool = False


class _GraphState(TypedDict):
    units: list[AuditUnit]
    candidates: list[Finding]
    chained: list[Finding]
    verified: list[Finding]


def _default_unit_agents() -> list[ReadOnlyAuditAgent]:
    return [
        AuthAccessAgent(),
        InputFlowAgent(),
        SecretsConfigAgent(),
        DependencySupplyAgent(),
    ]


def _run_unit_specialists(
    units: list[AuditUnit],
    agents: list[ReadOnlyAuditAgent],
    ctx: AgentContext,
    max_workers: int = 4,
) -> list[Finding]:
    if not units:
        return []

    tasks = [(agent, unit) for unit in units for agent in agents]
    candidates: list[Finding] = []
    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(tasks)))) as pool:
        futures = [pool.submit(agent.analyze_unit, unit, ctx) for agent, unit in tasks]
        for fut in futures:
            candidates.extend(fut.result())
    return candidates


def _run_modular_pipeline(
    units: list[AuditUnit],
    ctx: AgentContext,
) -> AuditPipelineResult:
    specialists = _default_unit_agents()
    chainer = ChainerAgent()
    skeptic = SkepticDisproofAgent()

    raw_candidates = _run_unit_specialists(units, specialists, ctx)
    deduped_pre_chain = deduplicate_findings(raw_candidates)
    chained_candidates = chainer.synthesize(deduped_pre_chain, ctx)
    combined = deduplicate_findings([*deduped_pre_chain, *chained_candidates])
    verified = deduplicate_findings(skeptic.verify_all(combined, ctx))

    return AuditPipelineResult(
        raw_candidates=raw_candidates,
        chained_candidates=chained_candidates,
        verified_findings=verified,
        used_langgraph=False,
    )


def _try_run_langgraph_pipeline(
    units: list[AuditUnit],
    ctx: AgentContext,
) -> Optional[AuditPipelineResult]:
    """Use LangGraph StateGraph when langgraph is installed; return None otherwise."""
    try:
        from langgraph.graph import END, START, StateGraph
    except ImportError:
        return None

    specialists = _default_unit_agents()
    chainer = ChainerAgent()
    skeptic = SkepticDisproofAgent()

    def node_specialists(state: _GraphState) -> dict[str, list[Finding]]:
        raw = _run_unit_specialists(state["units"], specialists, ctx)
        return {"candidates": deduplicate_findings(raw)}

    def node_chainer(state: _GraphState) -> dict[str, list[Finding]]:
        chained = chainer.synthesize(state["candidates"], ctx)
        return {"chained": chained}

    def node_skeptic(state: _GraphState) -> dict[str, list[Finding]]:
        combined = deduplicate_findings([*state["candidates"], *state["chained"]])
        verified = deduplicate_findings(skeptic.verify_all(combined, ctx))
        return {"verified": verified}

    graph = StateGraph(_GraphState)
    graph.add_node("specialists", node_specialists)
    graph.add_node("chainer", node_chainer)
    graph.add_node("skeptic", node_skeptic)
    graph.add_edge(START, "specialists")
    graph.add_edge("specialists", "chainer")
    graph.add_edge("chainer", "skeptic")
    graph.add_edge("skeptic", END)

    app = graph.compile()
    final_state = app.invoke({"units": units, "candidates": [], "chained": [], "verified": []})

    return AuditPipelineResult(
        raw_candidates=final_state["candidates"],
        chained_candidates=final_state["chained"],
        verified_findings=final_state["verified"],
        used_langgraph=True,
    )


def run_audit_pipeline(
    *,
    target_path: str | Path,
    ledger: CoverageLedger,
    units: Optional[list[AuditUnit]] = None,
    force_offline: bool = False,
    prefer_langgraph: bool = False,
) -> AuditPipelineResult:
    """Execute the 6-agent read-only audit pipeline on the specified audit units."""
    selected_units = ledger.units if units is None else units
    ctx = AgentContext(
        target_root=Path(target_path).resolve(),
        file_hashes=ledger.file_hashes,
        llm_config=LLMConfig.from_env(force_offline=force_offline),
    )

    if prefer_langgraph:
        lg_result = _try_run_langgraph_pipeline(selected_units, ctx)
        if lg_result is not None:
            return lg_result

    return _run_modular_pipeline(selected_units, ctx)
