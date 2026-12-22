from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from cairn.dispatcher.controller.policy import in_scope, technique_allowed, technique_weight
from cairn.server.state_models import (
    BudgetSummary,
    CoverageBasis,
    CoverageFrontier,
    CoverageSummary,
    EngagementPolicy,
    EvaluationReport,
    SystemState,
)

Decision = Literal[
    "probe", "wait", "converged", "stalled", "empty", "budget_exhausted"
]


@dataclass(frozen=True, slots=True)
class Assessment:
    decision: Decision
    reason: str


def policy_coverage_summary(state: SystemState, policy: EngagementPolicy) -> CoverageSummary:
    """Summarize only coverage cells allowed by the current engagement policy."""
    entities_by_id = {e.id: e for e in state.entities}
    counts = dict.fromkeys(
        ("untested", "queued", "testing", "vulnerable", "not_vulnerable", "error"), 0
    )
    for cell in state.coverage:
        entity = entities_by_id.get(cell.target_entity_id)
        if entity is None:
            continue
        if not in_scope(policy, entity.name) or not technique_allowed(policy, cell.technique):
            continue
        if technique_weight(policy, cell.technique) <= 0:
            continue
        counts[cell.status] = counts.get(cell.status, 0) + 1
    return CoverageSummary(total=sum(counts.values()), **counts)


def assess(
    summary: CoverageSummary,
    *,
    threshold: float,
    plannable: int,
    in_flight: int,
    urgent_plannable: int = 0,
    discovery_pending: int = 0,
    budget: BudgetSummary | None = None,
    frontier: CoverageFrontier | None = None,
    verification_pending: int = 0,
    risk_threshold: float = 0.0,
) -> Assessment:
    """Decide the Controller's next move for one project.

    Converged means the explored share reached the threshold (with no urgent follow-ups or
    discovery probes pending), or no cell the policy allows is left to probe; either way only
    once nothing is in flight.
    """
    ratio = summary.explored_ratio
    if budget is not None and budget.exhausted and not in_flight:
        return Assessment(
            "budget_exhausted",
            budget.exhaustion_reason or "project budget exhausted",
        )
    if summary.total == 0:
        if in_flight:
            return Assessment("wait", "coverage map empty, probes in flight")
        return Assessment("empty", "coverage map empty")
    if verification_pending:
        return Assessment(
            "probe", f"{verification_pending} vulnerability claim(s) awaiting verification"
        )
    if urgent_plannable:
        return Assessment("probe", f"{urgent_plannable} urgent follow-up probe(s) pending")
    if discovery_pending and plannable:
        return Assessment("probe", f"{discovery_pending} discovery probe(s) pending")
    if (
        frontier is not None
        and not in_flight
        and frontier.risk_weighted_remaining <= risk_threshold
        and frontier.unverified_vulnerable_cells == 0
    ):
        return Assessment(
            "converged",
            f"risk-weighted uncovered frontier {frontier.risk_weighted_remaining:.2f} "
            f"<= threshold {risk_threshold:.2f}",
        )
    if ratio < threshold and plannable:
        return Assessment("probe", f"explored {ratio:.0%} < {threshold:.0%}")
    if in_flight:
        return Assessment("wait", f"explored {ratio:.0%}, waiting on {in_flight} probe(s)")
    if frontier is not None and frontier.coverage_complete:
        return Assessment("converged", "coverage frontier complete within policy")
    if ratio >= threshold:
        return Assessment("converged", f"explored {ratio:.0%} >= {threshold:.0%}")
    if frontier is not None and plannable:
        return Assessment(
            "probe",
            f"frontier still has {frontier.untested_cells} untested cell(s)"
            f" (risk_remaining={frontier.risk_weighted_remaining:.2f})",
        )
    if summary.error > 0:
        return Assessment(
            "stalled",
            f"explored {ratio:.0%} < {threshold:.0%}, {summary.error} errored cell(s), no probe left within policy",
        )
    return Assessment("converged", f"explored {ratio:.0%}, no probe left within policy")


def completion_report(
    state: SystemState,
    summary: CoverageSummary,
    reason: str,
    *,
    coverage_basis: CoverageBasis = "discovered",
    policy: EngagementPolicy | None = None,
    frontier: CoverageFrontier | None = None,
    budget: BudgetSummary | None = None,
    evaluation: EvaluationReport | None = None,
) -> tuple[str, list[str]]:
    """Completion description plus the fact ids it rests on (vulnerable findings first)."""
    names = {entity.id: f"{entity.entity_type} {entity.name}" for entity in state.entities}
    entities_by_id = {entity.id: entity for entity in state.entities}

    def allowed(cell) -> bool:
        if policy is None:
            return True
        entity = entities_by_id.get(cell.target_entity_id)
        if entity is None or not in_scope(policy, entity.name):
            return False
        return technique_allowed(policy, cell.technique) and technique_weight(policy, cell.technique) > 0

    findings = [cell for cell in state.coverage if cell.status == "vulnerable" and allowed(cell)]
    basis_label = (
        "inventory-backed"
        if coverage_basis == "inventory"
        else "discovered-frontier only"
    )
    lines = [
        f"Coverage converged ({basis_label}): {reason}.",
        f"{summary.total} cells: {summary.vulnerable} vulnerable, "
        f"{summary.not_vulnerable} not vulnerable, {summary.error} errored, "
        f"{summary.untested} untested.",
    ]
    if frontier is not None:
        lines.append(
            f"Coverage frontier: {frontier.explored_ratio:.0%} explored, "
            f"{frontier.verified_vulnerable_cells} verified vulnerable, "
            f"{frontier.unverified_vulnerable_cells} unverified vulnerable, "
            f"{frontier.contradicted_or_false_positive_cells} false-positive/contradicted claims, "
            f"{frontier.untested_cells} blind-spot cell(s)."
        )
    if evaluation is not None and not evaluation.convergence_ready:
        lines.append(
            f"Warning: evaluation is not convergence-ready "
            f"({evaluation.blind_spot_count} blind spots, "
            f"{evaluation.unverified_vulnerable} unverified vulnerability claim(s))."
        )
    if budget is not None and budget.exhausted:
        lines.append(
            f"Budget exhausted: {budget.exhaustion_reason or 'limit reached'} "
            f"(probes={budget.probes_used}/{budget.max_probes}, "
            f"elapsed={budget.elapsed_seconds:.1f}s/{budget.max_wall_seconds})."
        )
    for cell in findings:
        detail = f": {cell.result_summary}" if cell.result_summary else ""
        scope_parts: list[str] = []
        if cell.identity_id != "anonymous":
            scope_parts.append(f"as {cell.identity_id}")
        if cell.http_method:
            scope_parts.append(cell.http_method)
        if cell.parameter:
            scope_parts.append(f"param={cell.parameter}")
        scope_str = f" ({', '.join(scope_parts)})" if scope_parts else ""
        lines.append(
            f"- {cell.technique}{scope_str} on {names.get(cell.target_entity_id, cell.target_entity_id)}{detail}"
        )
    sources = [cell.source_fact_id for cell in findings if cell.source_fact_id]
    if not sources:
        sources = [
            cell.source_fact_id
            for cell in state.coverage
            if cell.source_fact_id and cell.status == "not_vulnerable" and allowed(cell)
        ][:10]
    return "\n".join(lines), list(dict.fromkeys(sources)) or ["origin"]
