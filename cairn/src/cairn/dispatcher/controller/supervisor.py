from __future__ import annotations

from cairn.server.state_models import (
    BudgetSummary,
    CoverageFrontier,
    EngagementPolicy,
    EvaluationReport,
    SupervisorReport,
    SystemState,
)


def propose_policy(
    policy: EngagementPolicy,
    evaluation: EvaluationReport,
    frontier: CoverageFrontier,
) -> EngagementPolicy:
    """Return a bounded policy proposal for the human/copilot supervisory loop."""
    updates: dict[str, object] = {}
    if evaluation.unverified_vulnerable > 0 and not policy.require_verification:
        updates["require_verification"] = True
    if (
        policy.mode == "goal"
        and frontier.untested_cells > 0
        and policy.max_probes is None
    ):
        updates["mode"] = "hybrid"
    if updates:
        return policy.model_copy(update=updates)
    return policy.model_copy(deep=True)


def build_supervisor_report(
    state: SystemState,
    policy: EngagementPolicy,
    frontier: CoverageFrontier,
    budget: BudgetSummary,
    evaluation: EvaluationReport,
    *,
    policy_version: int = 1,
) -> SupervisorReport:
    recommendations: list[str] = []
    if evaluation.unverified_vulnerable > 0:
        recommendations.append(
            f"Verify {evaluation.unverified_vulnerable} unverified vulnerability claim(s) before completion."
        )
    if frontier.untested_cells > 0:
        recommendations.append(
            f"Drive {frontier.untested_cells} untested coverage cell(s) to a verdict; "
            f"top blind spots include {', '.join(frontier.blind_spots[:3]) or 'none'}."
        )
    if evaluation.false_positive_claims > 0:
        recommendations.append(
            f"Review {evaluation.false_positive_claims} contradicted/false-positive claim(s) "
            "and preserve their evidence for policy feedback."
        )
    if evaluation.worker_error_rate >= 0.2:
        recommendations.append(
            f"Worker error rate is {evaluation.worker_error_rate:.0%}; inspect timeouts, "
            "auth failures, and tool execution health before widening scope."
        )
    if budget.exhausted:
        recommendations.append(
            f"Project budget exhausted ({budget.exhaustion_reason or 'budget limit reached'}); "
            "review blind spots and policy before resuming."
        )
    if policy.mode == "goal" and frontier.untested_cells > 0:
        recommendations.append(
            "Goal mode has remaining uncovered surface; switch to hybrid mode for systematic validation."
        )
    if not recommendations:
        recommendations.append(
            "Coverage frontier is closed within policy; validate evidence and record final assessment."
        )
    proposed = propose_policy(policy, evaluation, frontier)
    return SupervisorReport(
        policy_version=policy_version,
        mode=policy.mode,
        coverage_ratio=frontier.explored_ratio,
        verified_vulnerable=evaluation.verified_vulnerable,
        unverified_vulnerable=evaluation.unverified_vulnerable,
        false_positive_claims=evaluation.false_positive_claims,
        blind_spot_count=evaluation.blind_spot_count,
        worker_error_rate=evaluation.worker_error_rate,
        budget_exhausted=budget.exhausted,
        recommendations=recommendations,
        evaluation=evaluation,
        proposed_policy=proposed,
    )
