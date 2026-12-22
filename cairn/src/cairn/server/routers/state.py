from fastapi import APIRouter, Query

from cairn.server.db import get_conn
from cairn.server.services import get_project_or_404
from cairn.server.state_models import (
    BudgetSummary,
    CoverageCell,
    CoverageFrontier,
    CoverageSummary,
    CreateObservationRequest,
    CreateRelationRequest,
    Dashboard,
    EngagementPolicy,
    EntityRelation,
    EvaluationReport,
    EvidenceArtifact,
    ImportInventoryRequest,
    ImportInventoryResponse,
    Observation,
    PolicyVersionRecord,
    ProcessObservationRequest,
    ProjectPolicy,
    RecordUsageRequest,
    SeedCoverageRequest,
    StoreEvidenceRequest,
    SupervisorReport,
    SystemState,
    UpdateCoverageRequest,
    UpsertEntityRequest,
    UpsertEntityResponse,
)
from cairn.server.state_services import (
    create_relation,
    get_budget_summary,
    get_coverage_basis,
    get_coverage_frontier,
    get_coverage_gaps,
    get_coverage_summary,
    get_evaluation_report,
    get_policy,
    get_supervisor_report,
    get_system_state,
    import_inventory,
    list_evidence,
    list_policy_history,
    mark_observation_processed,
    put_policy,
    recent_observations,
    record_usage,
    seed_coverage,
    store_evidence,
    store_observation,
    update_coverage,
    upsert_entity,
)

router = APIRouter(prefix="/projects/{project_id}/state", tags=["state"])


@router.get("", response_model=SystemState)
def read_state(project_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return get_system_state(conn, project_id)


@router.get("/dashboard", response_model=Dashboard)
def read_dashboard(project_id: str, observations: int = Query(default=10, ge=0, le=100)):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        project_policy = get_policy(conn, project_id)
        state = get_system_state(conn, project_id)
        summary = get_coverage_summary(conn, project_id)
        frontier = get_coverage_frontier(conn, project_id, project_policy.policy)
        budget = get_budget_summary(conn, project_id, project_policy.policy)
        supervisor = get_supervisor_report(conn, project_id, project_policy.policy)
        return Dashboard(
            state=state,
            summary=summary,
            policy=project_policy,
            recent_observations=recent_observations(conn, project_id, observations),
            coverage_basis=get_coverage_basis(conn, project_id),
            frontier=frontier,
            budget=budget,
            supervisor=supervisor,
        )


@router.post("/inventory", response_model=ImportInventoryResponse)
def write_inventory(project_id: str, body: ImportInventoryRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return import_inventory(conn, project_id, body)


@router.get("/policy", response_model=ProjectPolicy)
def read_policy(project_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return get_policy(conn, project_id)


@router.put("/policy", response_model=ProjectPolicy)
def write_policy(
    project_id: str,
    body: EngagementPolicy,
    author: str = Query(default="human"),
    note: str = Query(default=""),
):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return put_policy(conn, project_id, body, author=author, note=note)


@router.get("/policy/history", response_model=list[PolicyVersionRecord])
def read_policy_history(project_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return list_policy_history(conn, project_id)


@router.post("/entities", response_model=UpsertEntityResponse)
def write_entity(project_id: str, body: UpsertEntityRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        entity, created = upsert_entity(conn, project_id, body)
        return UpsertEntityResponse(entity=entity, created=created)


@router.post("/relations", response_model=EntityRelation, status_code=201)
def write_relation(project_id: str, body: CreateRelationRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return create_relation(
            conn, project_id, body.from_entity_id, body.to_entity_id, body.relation_type
        )


@router.get("/coverage", response_model=CoverageSummary)
def read_coverage_summary(project_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return get_coverage_summary(conn, project_id)


@router.get("/coverage/gaps", response_model=list[CoverageCell])
def read_coverage_gaps(project_id: str, limit: int = Query(default=20, ge=1, le=500)):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return get_coverage_gaps(conn, project_id, limit)


@router.post("/coverage/seed", response_model=list[CoverageCell])
def write_coverage_seed(project_id: str, body: SeedCoverageRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return seed_coverage(conn, project_id, body.cells)


@router.put("/coverage/{target_entity_id}/{technique:path}", response_model=CoverageCell)
def write_coverage(
    project_id: str, target_entity_id: str, technique: str, body: UpdateCoverageRequest
):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return update_coverage(conn, project_id, target_entity_id, technique, body)


@router.post("/observations", response_model=Observation, status_code=201)
def write_observation(project_id: str, body: CreateObservationRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return store_observation(
            conn, project_id, body.worker_name, body.intent_id, body.raw_text
        )


@router.post("/observations/{observation_id}/processed", response_model=Observation)
def write_observation_processed(
    project_id: str, observation_id: str, body: ProcessObservationRequest
):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return mark_observation_processed(
            conn, project_id, observation_id, body.structured, body.innovations
        )


@router.get("/frontier", response_model=CoverageFrontier)
def read_frontier(project_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return get_coverage_frontier(conn, project_id)


@router.get("/budget", response_model=BudgetSummary)
def read_budget(project_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return get_budget_summary(conn, project_id)


@router.get("/evaluation", response_model=EvaluationReport)
def read_evaluation(project_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return get_evaluation_report(conn, project_id)


@router.get("/supervisor", response_model=SupervisorReport)
def read_supervisor(project_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return get_supervisor_report(conn, project_id)


@router.post("/evidence", response_model=EvidenceArtifact, status_code=201)
def write_evidence(project_id: str, body: StoreEvidenceRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return store_evidence(conn, project_id, body)


@router.get("/evidence", response_model=list[EvidenceArtifact])
def read_evidence(
    project_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    target_entity_id: str | None = None,
    technique: str | None = None,
):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return list_evidence(
            conn,
            project_id,
            limit=limit,
            target_entity_id=target_entity_id,
            technique=technique,
        )


@router.post("/usage", response_model=BudgetSummary)
def write_usage(project_id: str, body: RecordUsageRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        return record_usage(conn, project_id, body)
