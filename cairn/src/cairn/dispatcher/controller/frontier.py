from __future__ import annotations

from typing import Any

from cairn.dispatcher.controller.policy import in_scope, technique_allowed, technique_weight
from cairn.server.state_models import (
    BudgetSummary,
    CoverageFrontier,
    DimensionCoverage,
    EngagementPolicy,
    EvaluationReport,
    SystemState,
)


def _add_dimension(
    mapping: dict[str, DimensionCoverage],
    key: str,
    *,
    status: str,
    verification: str,
) -> None:
    item = mapping.setdefault(key, DimensionCoverage())
    item.total += 1
    if status in ("vulnerable", "not_vulnerable"):
        item.conclusive += 1
        if status == "vulnerable":
            item.vulnerable += 1
            if verification == "verified":
                item.verified_vulnerable += 1
            else:
                item.unverified_vulnerable += 1
    elif status == "untested":
        item.untested += 1
    elif status == "error":
        item.error += 1


def build_coverage_frontier(
    state: SystemState,
    policy: EngagementPolicy | None = None,
) -> CoverageFrontier:
    """Build a factorized, policy-aware coverage frontier / blind-spot map."""
    entities_by_id = {entity.id: entity for entity in state.entities}
    cells = []
    for cell in state.coverage:
        entity = entities_by_id.get(cell.target_entity_id)
        if entity is None:
            continue
        if policy is not None:
            if not in_scope(policy, entity.name):
                continue
            if not technique_allowed(policy, cell.technique):
                continue
            if technique_weight(policy, cell.technique) <= 0:
                continue
        cells.append((cell, entity))

    total = len(cells)
    conclusive = sum(1 for cell, _ in cells if cell.status in ("vulnerable", "not_vulnerable"))
    untested = sum(1 for cell, _ in cells if cell.status == "untested")
    error_cells = sum(1 for cell, _ in cells if cell.status == "error")
    vulnerable = sum(1 for cell, _ in cells if cell.status == "vulnerable")
    verified_vulnerable = sum(
        1
        for cell, _ in cells
        if cell.status == "vulnerable" and cell.verification == "verified"
    )
    unverified_vulnerable = sum(
        1
        for cell, _ in cells
        if cell.status == "vulnerable" and cell.verification != "verified"
    )
    false_positive_claims = sum(
        1
        for cell, _ in cells
        if cell.verification in ("contradicted", "false_positive")
    )
    risk_weighted_remaining = round(
        sum(
            float(cell.priority)
            for cell, _ in cells
            if cell.status in ("untested", "error")
        ),
        4,
    )
    by_technique: dict[str, DimensionCoverage] = {}
    by_identity: dict[str, DimensionCoverage] = {}
    by_method: dict[str, DimensionCoverage] = {}
    by_parameter: dict[str, DimensionCoverage] = {}
    for cell, _ in cells:
        _add_dimension(
            by_technique,
            cell.technique,
            status=cell.status,
            verification=cell.verification,
        )
        _add_dimension(
            by_identity,
            cell.identity_id or "anonymous",
            status=cell.status,
            verification=cell.verification,
        )
        _add_dimension(
            by_method,
            cell.http_method or "*",
            status=cell.status,
            verification=cell.verification,
        )
        _add_dimension(
            by_parameter,
            cell.parameter or "*",
            status=cell.status,
            verification=cell.verification,
        )
    for mapping in (by_technique, by_identity, by_method, by_parameter):
        for item in mapping.values():
            item.coverage_ratio = (
                round(item.conclusive / item.total, 6) if item.total else 0.0
            )

    blind_spot_cells = sorted(
        (
            (cell, entity)
            for cell, entity in cells
            if cell.status == "untested"
        ),
        key=lambda pair: (
            -float(pair[0].priority),
            len(pair[0].target_entity_id),
            pair[0].target_entity_id,
            pair[0].technique,
            pair[0].identity_id,
            pair[0].http_method,
            pair[0].parameter,
        ),
    )
    blind_spots = [
        f"{entity.entity_type}:{entity.name}|{cell.technique}|identity={cell.identity_id}"
        f"|method={cell.http_method or '*'}|param={cell.parameter or '*'}"
        for cell, entity in blind_spot_cells[:100]
    ]
    explored_ratio = round(conclusive / total, 6) if total else 0.0
    return CoverageFrontier(
        total_cells=total,
        conclusive_cells=conclusive,
        untested_cells=untested,
        error_cells=error_cells,
        vulnerable_cells=vulnerable,
        verified_vulnerable_cells=verified_vulnerable,
        unverified_vulnerable_cells=unverified_vulnerable,
        contradicted_or_false_positive_cells=false_positive_claims,
        explored_ratio=explored_ratio,
        risk_weighted_remaining=risk_weighted_remaining,
        coverage_complete=total > 0 and untested == 0 and error_cells == 0,
        blind_spots=blind_spots,
        by_technique=by_technique,
        by_identity=by_identity,
        by_method=by_method,
        by_parameter=by_parameter,
    )


def evaluate_frontier(
    frontier: CoverageFrontier,
    summary: Any,
    budget: BudgetSummary | None,
    policy: EngagementPolicy,
    *,
    threshold: float | None = None,
) -> EvaluationReport:
    total = frontier.total_cells or getattr(summary, "total", 0)
    error_cells = frontier.error_cells
    worker_error_rate = round(error_cells / total, 6) if total else 0.0
    coverage_completeness = frontier.explored_ratio
    effective_threshold = (
        threshold
        if threshold is not None
        else (policy.coverage_threshold if policy.coverage_threshold is not None else 1.0)
    )
    verification_blocked = policy.require_verification and frontier.unverified_vulnerable_cells > 0
    convergence_ready = bool(
        total > 0
        and not verification_blocked
        and (
            frontier.untested_cells == 0
            or (
                coverage_completeness >= effective_threshold
                and frontier.risk_weighted_remaining <= policy.risk_threshold
            )
        )
        and error_cells == 0
    )
    return EvaluationReport(
        verified_vulnerable=frontier.verified_vulnerable_cells,
        unverified_vulnerable=frontier.unverified_vulnerable_cells,
        false_positive_claims=frontier.contradicted_or_false_positive_cells,
        conclusive_cells=frontier.conclusive_cells,
        total_cells=total,
        coverage_completeness=coverage_completeness,
        blind_spot_count=frontier.untested_cells,
        worker_errors=error_cells,
        worker_error_rate=worker_error_rate,
        probes_used=budget.probes_used if budget is not None else 0,
        elapsed_seconds=budget.elapsed_seconds if budget is not None else 0.0,
        convergence_ready=convergence_ready,
    )
