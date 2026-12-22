from __future__ import annotations

import json
import math
import re
from typing import Annotated, Any, Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

from cairn.dispatcher.output_parser import load_json_tolerant
from cairn.dispatcher.observer.extractor import (
    RESULT_ALIASES,
    confidence_word_score,
    clean_edge_wrapped_token,
    clean_surface_token,
    coerce_json_mapping,
    normalize_entity_type,
    normalize_http_method,
    normalize_numeric_text,
    normalize_parameter_name,
    normalize_relation_type,
    normalize_secret_value,
    surface_list_items,
    normalize_technique_id,
    strip_markdown_wrappers,
)

EntityType = Literal["host", "service", "endpoint", "credential", "domain", "network", "module"]
CoverageStatus = Literal["untested", "queued", "testing", "vulnerable", "not_vulnerable", "error"]
CoverageBasis = Literal["discovered", "inventory"]
VerificationStatus = Literal[
    "unverified", "claimed", "supported", "verified", "contradicted", "false_positive"
]
PolicyMode = Literal["coverage", "goal", "hybrid"]


def _normalize_verification_status(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    cleaned = re.sub(r"[\s-]+", "_", clean_edge_wrapped_token(value).lower()).strip("_")
    aliases = {
        "unverified": "unverified",
        "claimed": "claimed",
        "claim": "claimed",
        "reported": "claimed",
        "supported": "supported",
        "evidence": "supported",
        "verified": "verified",
        "confirmed": "verified",
        "reproduced": "verified",
        "validated": "verified",
        "contradicted": "contradicted",
        "contradiction": "contradicted",
        "false_positive": "false_positive",
        "falsepositive": "false_positive",
        "fp": "false_positive",
        "invalid": "false_positive",
    }
    return aliases.get(cleaned, cleaned)


def _normalize_policy_technique(value: str) -> str:
    normalized = normalize_technique_id(value)
    if normalized and not any(char.isalnum() for char in normalized):
        return ""
    return normalized


POLICY_QUOTE_PAIRS = {
    '"': '"',
    "'": "'",
    "`": "`",
    "<": ">",
    "(": ")",
    "\u201c": "\u201d",
    "\u2018": "\u2019",
}


def _decode_stringified_mapping_list(value: Any) -> Any:
    if not isinstance(value, list):
        return value
    decoded_items: list[Any] = []
    for item in value:
        if isinstance(item, str):
            decoded = coerce_json_mapping(item)
            decoded_items.append(decoded if decoded is not None else item)
        else:
            decoded_items.append(item)
    return decoded_items


def _coerce_numeric_text(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    cleaned = normalize_numeric_text(value)
    try:
        if cleaned.endswith("%"):
            return float(cleaned[:-1].strip()) / 100.0
        return float(cleaned)
    except ValueError:
        return value


class Entity(BaseModel):
    id: str
    entity_type: EntityType
    name: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    confidence: float = 1.0
    source_fact_id: str | None = None
    created_at: str
    updated_at: str


class EntityRelation(BaseModel):
    from_entity_id: str
    to_entity_id: str
    relation_type: str
    created_at: str


class CoverageCell(BaseModel):
    target_entity_id: str
    technique: str
    identity_id: str = "anonymous"
    http_method: str = ""
    parameter: str = ""
    status: CoverageStatus
    priority: float = 0.5
    worker_name: str | None = None
    result_summary: str | None = None
    source_fact_id: str | None = None
    confidence: float = 0.0
    attempts: int = 0
    verification: VerificationStatus = "unverified"
    evidence_ids: list[str] = Field(default_factory=list)
    scope_conditions: dict[str, Any] = Field(default_factory=dict)
    updated_at: str


class EvidenceArtifact(BaseModel):
    id: str
    project_id: str
    observation_id: str | None = None
    fact_id: str | None = None
    worker_name: str = ""
    kind: str = "http"
    target_entity_id: str | None = None
    target_name: str | None = None
    technique: str | None = None
    identity_id: str | None = None
    http_method: str = ""
    parameter: str = ""
    verdict: str | None = None
    request: dict[str, Any] = Field(default_factory=dict)
    response: dict[str, Any] = Field(default_factory=dict)
    summary: str = ""
    content_hash: str = ""
    tool: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: str


class DimensionCoverage(BaseModel):
    total: int = 0
    conclusive: int = 0
    untested: int = 0
    error: int = 0
    vulnerable: int = 0
    verified_vulnerable: int = 0
    unverified_vulnerable: int = 0
    coverage_ratio: float = 0.0


class CoverageFrontier(BaseModel):
    total_cells: int = 0
    conclusive_cells: int = 0
    untested_cells: int = 0
    error_cells: int = 0
    vulnerable_cells: int = 0
    verified_vulnerable_cells: int = 0
    unverified_vulnerable_cells: int = 0
    contradicted_or_false_positive_cells: int = 0
    explored_ratio: float = 0.0
    risk_weighted_remaining: float = 0.0
    coverage_complete: bool = False
    blind_spots: list[str] = Field(default_factory=list)
    by_technique: dict[str, DimensionCoverage] = Field(default_factory=dict)
    by_identity: dict[str, DimensionCoverage] = Field(default_factory=dict)
    by_method: dict[str, DimensionCoverage] = Field(default_factory=dict)
    by_parameter: dict[str, DimensionCoverage] = Field(default_factory=dict)


class BudgetSummary(BaseModel):
    mode: PolicyMode = "coverage"
    probes_used: int = 0
    max_probes: int | None = None
    remaining_probes: int | None = None
    elapsed_seconds: float = 0.0
    max_wall_seconds: int | None = None
    remaining_wall_seconds: float | None = None
    tokens_used: int = 0
    max_tokens: int | None = None
    remaining_tokens: int | None = None
    tool_calls: int = 0
    exhausted: bool = False
    exhaustion_reason: str | None = None


class EvaluationReport(BaseModel):
    verified_vulnerable: int = 0
    unverified_vulnerable: int = 0
    false_positive_claims: int = 0
    conclusive_cells: int = 0
    total_cells: int = 0
    coverage_completeness: float = 0.0
    blind_spot_count: int = 0
    worker_errors: int = 0
    worker_error_rate: float = 0.0
    probes_used: int = 0
    elapsed_seconds: float = 0.0
    convergence_ready: bool = False


class SupervisorReport(BaseModel):
    policy_version: int = 1
    mode: PolicyMode = "coverage"
    coverage_ratio: float = 0.0
    verified_vulnerable: int = 0
    unverified_vulnerable: int = 0
    false_positive_claims: int = 0
    blind_spot_count: int = 0
    worker_error_rate: float = 0.0
    budget_exhausted: bool = False
    recommendations: list[str] = Field(default_factory=list)
    evaluation: EvaluationReport | None = None
    proposed_policy: EngagementPolicy | None = None


class Observation(BaseModel):
    id: str
    worker_name: str
    intent_id: str | None = None
    raw_text: str
    structured: dict[str, Any] | None = None
    innovations: list[dict[str, Any]] | None = None
    processed_at: str | None = None
    created_at: str


class SystemState(BaseModel):
    entities: list[Entity]
    relations: list[EntityRelation]
    coverage: list[CoverageCell]


class CoverageSummary(BaseModel):
    total: int
    untested: int
    queued: int
    testing: int
    vulnerable: int
    not_vulnerable: int
    error: int

    @property
    def explored_ratio(self) -> float:
        """Share of cells probed to a conclusive outcome (excluding errored attempts)."""
        if self.total == 0:
            return 0.0
        return (self.vulnerable + self.not_vulnerable) / self.total


class EngagementPolicy(BaseModel):
    """Outer-loop controls the Controller reads before every planning round."""

    model_config = ConfigDict(extra="forbid")

    allowed_categories: list[str] | None = Field(
        default=None,
        validation_alias=AliasChoices("allowed_categories", "allowedCategories"),
    )
    blocked_techniques: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices(
            "blocked_techniques", "blockedTechniques", "blocked"
        ),
    )
    scope: list[str] = Field(
        default_factory=list, validation_alias=AliasChoices("scope", "scopes")
    )
    weights: dict[str, Annotated[float, Field(ge=0.0)]] = Field(
        default_factory=dict,
        validation_alias=AliasChoices(
            "weights", "technique_weights", "techniqueWeights"
        ),
    )
    coverage_threshold: float | None = Field(
        default=None,
        gt=0.0,
        le=1.0,
        validation_alias=AliasChoices(
            "coverage_threshold", "coverageThreshold", "threshold"
        ),
    )
    mode: PolicyMode = Field(
        default="coverage",
        validation_alias=AliasChoices("mode", "objective_mode", "objectiveMode"),
    )
    max_probes: int | None = Field(
        default=None,
        ge=1,
        validation_alias=AliasChoices("max_probes", "maxProbes", "probe_budget"),
    )
    max_wall_seconds: int | None = Field(
        default=None,
        ge=1,
        validation_alias=AliasChoices(
            "max_wall_seconds", "maxWallSeconds", "wall_budget_seconds"
        ),
    )
    max_tokens: int | None = Field(
        default=None,
        ge=1,
        validation_alias=AliasChoices("max_tokens", "maxTokens", "token_budget"),
    )
    require_verification: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "require_verification", "requireVerification", "verify_findings"
        ),
    )
    risk_threshold: float = Field(
        default=0.05,
        ge=0.0,
        le=1.0,
        validation_alias=AliasChoices(
            "risk_threshold", "riskThreshold", "frontier_threshold"
        ),
    )
    scheduler: Literal["legacy", "voi"] = Field(
        default="legacy",
        validation_alias=AliasChoices(
            "scheduler", "controller_scheduler", "controllerScheduler"
        ),
    )

    @field_validator("scope", mode="before")
    @classmethod
    def clean_policy_scope(cls, value: Any) -> Any:
        if isinstance(value, list):
            cleaned: list[str] = []
            seen: set[str] = set()
            for item in value:
                if not isinstance(item, str):
                    continue
                pattern = item.lstrip("\ufeff").strip()
                while True:
                    updated = pattern.strip(".,;:!")
                    if (
                        len(updated) >= 2
                        and updated[-1] == POLICY_QUOTE_PAIRS.get(updated[0])
                    ):
                        updated = updated[1:-1].strip()
                    elif (
                        len(updated) >= 4
                        and updated.startswith("**")
                        and updated.endswith("**")
                    ):
                        updated = updated[2:-2].strip()
                    if updated == pattern:
                        break
                    pattern = updated
                key = pattern.casefold()
                if not pattern or key in seen:
                    continue
                seen.add(key)
                cleaned.append(pattern)
            return cleaned
        return value

    @field_validator("blocked_techniques", mode="before")
    @classmethod
    def clean_blocked_techniques(cls, value: Any) -> Any:
        if isinstance(value, list):
            cleaned: list[str] = []
            for item in value:
                if not isinstance(item, str) or not item.strip():
                    continue
                normalized = _normalize_policy_technique(item)
                if normalized:
                    cleaned.append(normalized)
            return list(dict.fromkeys(cleaned))
        return value

    @field_validator("allowed_categories", mode="before")
    @classmethod
    def clean_allowed_categories(cls, value: Any) -> Any:
        if isinstance(value, list):
            cleaned: list[str] = []
            for item in value:
                if not isinstance(item, str) or not item.strip():
                    continue
                normalized = re.sub(
                    r"[\s-]+", "_", clean_edge_wrapped_token(item, "/[]{}").lower()
                ).strip("_/.,;:!?")
                if any(char.isalnum() for char in normalized):
                    cleaned.append(normalized)
            return list(dict.fromkeys(cleaned))
        return value

    @field_validator("weights", mode="before")
    @classmethod
    def clean_weight_keys(cls, value: Any) -> Any:
        if isinstance(value, dict):
            cleaned: dict[str, Any] = {}
            for key, weight in value.items():
                clean_key = _normalize_policy_technique(str(key))
                if not clean_key:
                    continue
                coerced_weight = _coerce_numeric_text(weight)
                try:
                    numeric = float(coerced_weight)
                except (TypeError, ValueError) as exc:
                    raise ValueError("weights must be finite numbers") from exc
                if not math.isfinite(numeric):
                    raise ValueError("weights must be finite numbers")
                cleaned[clean_key] = coerced_weight
            return cleaned
        return value

    @field_validator("coverage_threshold", "risk_threshold", mode="before")
    @classmethod
    def normalize_threshold_input(cls, value: Any) -> Any:
        return _coerce_numeric_text(value) if value is not None else value

    @field_validator("mode", mode="before")
    @classmethod
    def normalize_mode_input(cls, value: Any) -> Any:
        if isinstance(value, str):
            lowered = clean_edge_wrapped_token(value).lower().replace("-", "_")
            aliases = {
                "coverage": "coverage",
                "coverage_driven": "coverage",
                "discovery": "coverage",
                "goal": "goal",
                "goal_directed": "goal",
                "goal_attainment": "goal",
                "hybrid": "hybrid",
                "mixed": "hybrid",
            }
            return aliases.get(lowered, lowered)
        return value

    @field_validator("scheduler", mode="before")
    @classmethod
    def normalize_scheduler_input(cls, value: Any) -> Any:
        if isinstance(value, str):
            lowered = clean_edge_wrapped_token(value).lower().replace("-", "_")
            aliases = {
                "legacy": "legacy",
                "balanced": "legacy",
                "default": "legacy",
                "voi": "voi",
                "frontier": "voi",
                "active_slam": "voi",
                "activeslam": "voi",
            }
            return aliases.get(lowered, lowered)
        return value

    @field_validator("require_verification", mode="before")
    @classmethod
    def coerce_require_verification(cls, value: Any) -> Any:
        if isinstance(value, str):
            lowered = clean_edge_wrapped_token(value).lower()
            if lowered in ("true", "yes", "1", "on"):
                return True
            if lowered in ("false", "no", "0", "off", ""):
                return False
        return value


class ProjectPolicy(BaseModel):
    policy: EngagementPolicy
    version: int = 1
    updated_at: str | None = None


class PolicyVersionRecord(BaseModel):
    version: int
    policy: EngagementPolicy
    author: str = "human"
    note: str = ""
    created_at: str


class Dashboard(BaseModel):
    state: SystemState
    summary: CoverageSummary
    policy: ProjectPolicy
    recent_observations: list[Observation]
    coverage_basis: CoverageBasis = "discovered"
    frontier: CoverageFrontier | None = None
    budget: BudgetSummary | None = None
    supervisor: SupervisorReport | None = None


class UpsertEntityRequest(BaseModel):
    entity_type: EntityType = Field(
        validation_alias=AliasChoices("entity_type", "entityType", "type", "kind")
    )
    name: str = Field(
        min_length=1,
        validation_alias=AliasChoices(
            "name", "value", "entity_name", "entityName", "label", "identifier"
        ),
    )
    attributes: dict[str, Any] = Field(
        default_factory=dict,
        validation_alias=AliasChoices(
            "attributes", "attrs", "metadata", "meta", "properties", "props"
        ),
    )
    confidence: float = Field(
        default=1.0,
        ge=0.0,
        le=1.0,
        validation_alias=AliasChoices("confidence", "certainty", "score"),
    )
    source_fact_id: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "source_fact_id", "sourceFactId", "fact_id", "factId"
        ),
    )

    @field_validator("name", mode="before")
    @classmethod
    def strip_entity_name(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value

    @field_validator("attributes", mode="before")
    @classmethod
    def parse_json_attributes(cls, value: Any) -> Any:
        return coerce_json_mapping(value) if isinstance(value, str) else value

    @field_validator("confidence", mode="before")
    @classmethod
    def normalize_confidence_input(cls, value: Any) -> Any:
        if isinstance(value, str):
            word_value = confidence_word_score(value)
            if word_value is not None:
                return word_value
        return _coerce_numeric_text(value)

    @field_validator("source_fact_id", mode="before")
    @classmethod
    def clean_entity_source_fact(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        cleaned = value.lstrip("\ufeff").strip()
        return cleaned or None

    @field_validator("entity_type", mode="before")
    @classmethod
    def normalize_entity_type(cls, value: Any) -> Any:
        return normalize_entity_type(value) if isinstance(value, str) else value


class UpsertEntityResponse(BaseModel):
    entity: Entity
    created: bool


class RecordUsageRequest(BaseModel):
    prompt_tokens: int | None = Field(
        default=None,
        ge=0,
        validation_alias=AliasChoices("prompt_tokens", "promptTokens", "input_tokens", "inputTokens"),
    )
    completion_tokens: int | None = Field(
        default=None,
        ge=0,
        validation_alias=AliasChoices(
            "completion_tokens", "completionTokens", "output_tokens", "outputTokens"
        ),
    )
    tokens_used: int | None = Field(
        default=None,
        ge=0,
        validation_alias=AliasChoices(
            "tokens_used", "tokensUsed", "total_tokens", "totalTokens", "tokens"
        ),
    )
    tool_calls: int | None = Field(
        default=None,
        ge=0,
        validation_alias=AliasChoices("tool_calls", "toolCalls", "tools_used", "toolsUsed"),
    )
    worker_runs: int | None = Field(
        default=None,
        ge=0,
        validation_alias=AliasChoices("worker_runs", "workerRuns", "runs"),
    )
    wall_ms: int | None = Field(
        default=None,
        ge=0,
        validation_alias=AliasChoices("wall_ms", "wallMs", "elapsed_ms", "elapsedMs"),
    )


class StoreEvidenceRequest(BaseModel):
    kind: str = "http"
    observation_id: str | None = None
    fact_id: str | None = Field(
        default=None, validation_alias=AliasChoices("fact_id", "factId", "source_fact_id")
    )
    worker_name: str = Field(
        default="", validation_alias=AliasChoices("worker_name", "workerName", "worker")
    )
    target_entity_id: str | None = Field(
        default=None,
        validation_alias=AliasChoices("target_entity_id", "targetEntityId", "target_id"),
    )
    target_name: str | None = Field(
        default=None, validation_alias=AliasChoices("target_name", "targetName", "target")
    )
    technique: str | None = None
    identity_id: str | None = Field(
        default=None, validation_alias=AliasChoices("identity_id", "identityId", "identity")
    )
    http_method: str = Field(
        default="", validation_alias=AliasChoices("http_method", "httpMethod", "method")
    )
    parameter: str = Field(
        default="", validation_alias=AliasChoices("parameter", "param", "parameter_name")
    )
    verdict: str | None = Field(
        default=None, validation_alias=AliasChoices("verdict", "status", "result")
    )
    request: dict[str, Any] = Field(default_factory=dict)
    response: dict[str, Any] = Field(default_factory=dict)
    summary: str = Field(default="", validation_alias=AliasChoices("summary", "description", "details"))
    content_hash: str = Field(
        default="", validation_alias=AliasChoices("content_hash", "contentHash", "hash")
    )
    tool: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("request", "response", mode="before")
    @classmethod
    def coerce_evidence_payload(cls, value: Any) -> Any:
        if value is None:
            return {}
        if isinstance(value, dict):
            return value
        parsed = coerce_json_mapping(value) if isinstance(value, str) else None
        if parsed is not None:
            return parsed
        if isinstance(value, str) and value.strip():
            return {"raw": value}
        if isinstance(value, list):
            return {"items": value}
        return {}

    @field_validator("metadata", mode="before")
    @classmethod
    def coerce_evidence_metadata(cls, value: Any) -> Any:
        if value is None:
            return {}
        if isinstance(value, dict):
            return value
        parsed = coerce_json_mapping(value) if isinstance(value, str) else None
        return parsed if parsed is not None else {}

    @field_validator("http_method", mode="before")
    @classmethod
    def normalize_evidence_method(cls, value: Any) -> Any:
        return normalize_http_method(value) if isinstance(value, str) else value

    @field_validator("parameter", mode="before")
    @classmethod
    def normalize_evidence_param(cls, value: Any) -> Any:
        return normalize_parameter_name(value) if isinstance(value, str) else value

    @field_validator("technique", mode="before")
    @classmethod
    def normalize_evidence_technique(cls, value: Any) -> Any:
        return normalize_technique_id(value) if isinstance(value, str) else value


class SeedCoverageItem(BaseModel):
    target_entity_id: str = Field(
        min_length=1,
        validation_alias=AliasChoices(
            "target_entity_id",
            "targetEntityId",
            "target_id",
            "targetId",
            "entity_id",
            "entityId",
            "target",
            "entity",
        ),
    )
    technique: str = Field(
        min_length=1,
        validation_alias=AliasChoices("technique", "technique_id", "techniqueId"),
    )
    identity_id: str = Field(
        default="anonymous",
        min_length=1,
        validation_alias=AliasChoices("identity_id", "identityId", "identity"),
    )
    http_method: str = Field(
        default="",
        validation_alias=AliasChoices("http_method", "httpMethod", "method"),
    )
    parameter: str = Field(
        default="",
        validation_alias=AliasChoices(
            "parameter", "param", "parameter_name", "parameterName"
        ),
    )
    priority: float = Field(
        default=0.5,
        ge=0.0,
        le=1.0,
        validation_alias=AliasChoices("priority", "score", "weight"),
    )

    @field_validator("target_entity_id", mode="before")
    @classmethod
    def strip_target_entity_id(cls, value: Any) -> Any:
        return clean_edge_wrapped_token(value) if isinstance(value, str) else value

    @field_validator("technique", mode="before")
    @classmethod
    def normalize_technique(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        normalized = normalize_technique_id(value)
        if normalized and not any(char.isalnum() for char in normalized):
            raise ValueError("technique must contain an alphanumeric character")
        return normalized

    @field_validator("identity_id", mode="before")
    @classmethod
    def strip_required_scope_text(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        cleaned = clean_surface_token(value)
        return "anonymous" if cleaned.casefold() == "anonymous" else cleaned

    @field_validator("http_method", mode="before")
    @classmethod
    def normalize_http_method(cls, value: Any) -> Any:
        return normalize_http_method(value) if isinstance(value, str) else value

    @field_validator("parameter", mode="before")
    @classmethod
    def strip_parameter(cls, value: Any) -> Any:
        return normalize_parameter_name(value) if isinstance(value, str) else value

    @field_validator("priority", mode="before")
    @classmethod
    def normalize_priority_input(cls, value: Any) -> Any:
        return _coerce_numeric_text(value)


class SeedCoverageRequest(BaseModel):
    cells: list[SeedCoverageItem] = Field(
        validation_alias=AliasChoices("cells", "items", "entries", "coverage")
    )

    @field_validator("cells", mode="before")
    @classmethod
    def parse_json_cells(cls, value: Any) -> Any:
        if isinstance(value, str):
            stripped_value = value.lstrip("\ufeff").strip()
            if stripped_value.startswith("["):
                try:
                    parsed_cells = load_json_tolerant(stripped_value)
                except json.JSONDecodeError:
                    return value
                if isinstance(parsed_cells, list):
                    return _decode_stringified_mapping_list(parsed_cells)
        return _decode_stringified_mapping_list(value)


class CreateRelationRequest(BaseModel):
    from_entity_id: str = Field(
        min_length=1,
        validation_alias=AliasChoices(
            "from_entity_id",
            "fromEntityId",
            "from_id",
            "fromId",
            "source_id",
            "sourceId",
            "from",
            "source",
        ),
    )
    to_entity_id: str = Field(
        min_length=1,
        validation_alias=AliasChoices(
            "to_entity_id",
            "toEntityId",
            "to_id",
            "toId",
            "target_id",
            "targetId",
            "to",
            "target",
        ),
    )
    relation_type: str = Field(
        min_length=1,
        validation_alias=AliasChoices(
            "relation_type", "relationType", "relation", "relationship", "type", "kind"
        ),
    )

    @field_validator("from_entity_id", "to_entity_id", mode="before")
    @classmethod
    def trim_entity_ids(cls, value: Any) -> Any:
        return clean_edge_wrapped_token(value) if isinstance(value, str) else value

    @field_validator("relation_type", mode="before")
    @classmethod
    def normalize_relation_type_input(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        normalized = normalize_relation_type(value)
        if normalized and not any(char.isalnum() for char in normalized):
            raise ValueError("relation_type must contain an alphanumeric character")
        return normalized


class UpdateCoverageRequest(BaseModel):
    status: CoverageStatus = Field(
        validation_alias=AliasChoices("status", "result", "outcome", "verdict")
    )
    identity_id: str = Field(
        default="anonymous",
        min_length=1,
        validation_alias=AliasChoices("identity_id", "identityId", "identity"),
    )
    http_method: str = Field(
        default="",
        validation_alias=AliasChoices("http_method", "httpMethod", "method"),
    )
    parameter: str = Field(
        default="",
        validation_alias=AliasChoices(
            "parameter", "param", "parameter_name", "parameterName"
        ),
    )
    priority: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        validation_alias=AliasChoices("priority", "score", "weight"),
    )
    worker_name: str | None = Field(
        default=None,
        validation_alias=AliasChoices("worker_name", "workerName", "worker"),
    )
    result_summary: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "result_summary", "resultSummary", "details", "summary", "note"
        ),
    )
    source_fact_id: str | None = Field(
        default=None,
        validation_alias=AliasChoices("source_fact_id", "sourceFactId"),
    )
    confidence: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        validation_alias=AliasChoices("confidence", "certainty", "score"),
    )
    verification: VerificationStatus | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "verification", "verification_status", "verificationStatus", "verified"
        ),
    )
    evidence_ids: list[str] | None = Field(
        default=None,
        validation_alias=AliasChoices("evidence_ids", "evidenceIds", "evidence"),
    )
    scope_conditions: dict[str, Any] | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "scope_conditions", "scopeConditions", "conditions", "preconditions"
        ),
    )

    @field_validator("verification", mode="before")
    @classmethod
    def normalize_verification_input(cls, value: Any) -> Any:
        return _normalize_verification_status(value)

    @field_validator("confidence", mode="before")
    @classmethod
    def normalize_confidence_update(cls, value: Any) -> Any:
        return _coerce_numeric_text(value) if value is not None else value

    @field_validator("evidence_ids", mode="before")
    @classmethod
    def parse_evidence_ids(cls, value: Any) -> Any:
        if isinstance(value, str):
            stripped = value.lstrip("\ufeff").strip()
            if stripped.startswith("["):
                try:
                    parsed = load_json_tolerant(stripped)
                except json.JSONDecodeError:
                    parsed = None
                if isinstance(parsed, list):
                    value = parsed
            else:
                value = [stripped] if stripped else []
        if isinstance(value, list):
            cleaned: list[str] = []
            for item in value:
                if not isinstance(item, str):
                    continue
                clean = clean_edge_wrapped_token(item).strip()
                if clean and clean not in cleaned:
                    cleaned.append(clean)
            return cleaned
        return value

    @field_validator("scope_conditions", mode="before")
    @classmethod
    def parse_scope_conditions(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, dict):
            return value
        parsed = coerce_json_mapping(value) if isinstance(value, str) else None
        return parsed if parsed is not None else {}

    @field_validator("status", mode="before")
    @classmethod
    def normalize_status(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        normalized = re.sub(
            r"[\s-]+", "_", clean_edge_wrapped_token(value).lower()
        ).strip("_")
        return RESULT_ALIASES.get(normalized, normalized)

    @field_validator("identity_id", mode="before")
    @classmethod
    def strip_identity_id(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        cleaned = clean_surface_token(value)
        return "anonymous" if cleaned.casefold() == "anonymous" else cleaned

    @field_validator("http_method", mode="before")
    @classmethod
    def normalize_http_method(cls, value: Any) -> Any:
        return normalize_http_method(value) if isinstance(value, str) else value

    @field_validator("parameter", mode="before")
    @classmethod
    def strip_parameter(cls, value: Any) -> Any:
        return normalize_parameter_name(value) if isinstance(value, str) else value

    @field_validator("priority", mode="before")
    @classmethod
    def normalize_priority_input(cls, value: Any) -> Any:
        return _coerce_numeric_text(value)

    @field_validator("result_summary", "worker_name", "source_fact_id", mode="before")
    @classmethod
    def clean_optional_coverage_text(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        cleaned = value.lstrip("\ufeff").strip()
        return cleaned or None


class CreateObservationRequest(BaseModel):
    worker_name: str = Field(
        validation_alias=AliasChoices("worker_name", "workerName", "worker")
    )
    intent_id: str | None = Field(
        default=None,
        validation_alias=AliasChoices("intent_id", "intentId", "intent"),
    )
    raw_text: str = Field(
        validation_alias=AliasChoices(
            "raw_text", "rawText", "text", "raw", "content", "body"
        )
    )

    @field_validator("worker_name", mode="before")
    @classmethod
    def clean_worker_name(cls, value: Any) -> Any:
        if isinstance(value, str):
            cleaned = value.lstrip("\ufeff").strip()
            if not cleaned:
                raise ValueError("worker_name must not be blank")
            return cleaned
        return value

    @field_validator("intent_id", mode="before")
    @classmethod
    def clean_intent_id(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.lstrip("\ufeff").strip() or None
        return value

    @field_validator("raw_text", mode="before")
    @classmethod
    def require_raw_text(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.lstrip("\ufeff").strip():
            raise ValueError("raw_text must not be blank")
        return value


class ProcessObservationRequest(BaseModel):
    structured: dict[str, Any] = Field(
        validation_alias=AliasChoices(
            "structured",
            "structured_data",
            "data",
            "observation",
            "extraction",
            "analysis",
        )
    )
    innovations: list[dict[str, Any]] = Field(
        validation_alias=AliasChoices(
            "innovations",
            "updates",
            "changes",
            "changeset",
            "deltas",
            "modifications",
        )
    )

    @field_validator("structured", mode="before")
    @classmethod
    def parse_json_structured(cls, value: Any) -> Any:
        return coerce_json_mapping(value) if isinstance(value, str) else value

    @field_validator("innovations", mode="before")
    @classmethod
    def parse_json_innovations(cls, value: Any) -> Any:
        if isinstance(value, str):
            stripped_value = value.lstrip("\ufeff").strip()
            if stripped_value.startswith("["):
                try:
                    parsed = load_json_tolerant(stripped_value)
                except json.JSONDecodeError:
                    return value
                if isinstance(parsed, list):
                    value = parsed
        if isinstance(value, list):
            cleaned: list[Any] = []
            for item in value:
                if isinstance(item, str):
                    decoded = coerce_json_mapping(item)
                    cleaned.append(decoded if decoded is not None else item)
                else:
                    cleaned.append(item)
            return cleaned
        return value


class InventoryEndpoint(BaseModel):
    url: str = Field(
        min_length=1,
        validation_alias=AliasChoices(
            "url", "uri", "link", "endpoint", "endpointUrl", "endpoint_url", "href"
        ),
    )
    methods: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices(
            "methods", "method", "verbs", "http_methods", "httpMethods"
        ),
    )
    params: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices(
            "params",
            "parameters",
            "parameter",
            "params_list",
            "query_params",
            "queryParams",
            "body_params",
            "bodyParams",
        ),
    )
    module: str | None = Field(
        default=None, validation_alias=AliasChoices("module", "component")
    )
    attributes: dict[str, Any] = Field(
        default_factory=dict,
        validation_alias=AliasChoices("attributes", "attrs", "metadata", "meta"),
    )

    @field_validator("url", mode="before")
    @classmethod
    def trim_url(cls, value: Any) -> Any:
        return strip_markdown_wrappers(value) if isinstance(value, str) else value

    @field_validator("methods", "params", mode="before")
    @classmethod
    def split_surface_lists(cls, value: Any) -> Any:
        if isinstance(value, str):
            return surface_list_items(value)
        if isinstance(value, list) and all(
            isinstance(item, (str, dict, list)) for item in value
        ):
            return surface_list_items(value)
        if isinstance(value, dict):
            return [
                clean_item
                for key in value
                if isinstance(key, str)
                and (clean_item := clean_surface_token(key))
            ]
        return value

    @field_validator("module", mode="before")
    @classmethod
    def clean_module(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        return strip_markdown_wrappers(value) or None

    @field_validator("attributes", mode="before")
    @classmethod
    def parse_json_attributes(cls, value: Any) -> Any:
        return coerce_json_mapping(value) if isinstance(value, str) else value


class InventoryCredential(BaseModel):
    @model_validator(mode="before")
    @classmethod
    def synthesize_credential_fields(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        updated = dict(data)
        attributes = next(
            (
                updated.get(key)
                for key in ("attributes", "attrs", "metadata", "meta")
                if key in updated
            ),
            {},
        )
        parsed_attributes = coerce_json_mapping(attributes)
        if not isinstance(parsed_attributes, dict):
            parsed_attributes = {}
        username = next(
            (
                updated.get(key)
                for key in ("username", "user", "login")
                if isinstance(updated.get(key), str) and updated.get(key, "").strip()
            ),
            "",
        )
        password = next(
            (
                updated.get(key)
                for key in ("password", "pass", "passwd", "pwd", "secret")
                if isinstance(updated.get(key), str) and updated.get(key, "").strip()
            ),
            "",
        )
        if username:
            parsed_attributes.setdefault(
                "username", clean_edge_wrapped_token(username)
            )
        if password:
            parsed_attributes.setdefault("password", normalize_secret_value(password))
        if parsed_attributes:
            updated["attributes"] = parsed_attributes
        if not any(key in updated for key in ("name", "value", "credential")) and username:
            clean_username = clean_edge_wrapped_token(username)
            clean_password = normalize_secret_value(password) if password else ""
            updated["name"] = (
                f"{clean_username}:{clean_password}"
                if clean_password
                else clean_username
            )
        return updated

    name: str = Field(
        min_length=1,
        validation_alias=AliasChoices("name", "value", "credential"),
    )
    role: str | None = Field(
        default=None,
        validation_alias=AliasChoices("role", "privilege", "privileges"),
    )
    attributes: dict[str, Any] = Field(
        default_factory=dict,
        validation_alias=AliasChoices("attributes", "attrs", "metadata", "meta"),
    )

    @field_validator("name", mode="before")
    @classmethod
    def trim_name(cls, value: Any) -> Any:
        return strip_markdown_wrappers(value) if isinstance(value, str) else value

    @field_validator("role", mode="before")
    @classmethod
    def clean_role(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        return strip_markdown_wrappers(value) or None

    @field_validator("attributes", mode="before")
    @classmethod
    def parse_json_attributes(cls, value: Any) -> Any:
        return coerce_json_mapping(value) if isinstance(value, str) else value


class ImportInventoryRequest(BaseModel):
    modules: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("modules", "module_list", "moduleList"),
    )
    hosts: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("hosts", "hostnames", "host_names"),
    )
    domains: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("domains", "fqdns", "subdomains"),
    )
    networks: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("networks", "cidrs", "subnets"),
    )
    services: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("services", "svcs", "service_list"),
    )
    endpoints: list[InventoryEndpoint] = Field(
        default_factory=list,
        validation_alias=AliasChoices("endpoints", "urls", "routes"),
    )
    credentials: list[InventoryCredential] = Field(
        default_factory=list,
        validation_alias=AliasChoices("credentials", "creds", "accounts"),
    )

    @field_validator("endpoints", "credentials", mode="before")
    @classmethod
    def parse_json_object_lists(cls, value: Any, info: ValidationInfo) -> Any:
        if isinstance(value, str):
            stripped_value = value.lstrip("\ufeff").strip()
            if stripped_value.startswith("["):
                try:
                    parsed_list = load_json_tolerant(stripped_value)
                except json.JSONDecodeError:
                    return value
                if isinstance(parsed_list, list):
                    value = parsed_list
        if not isinstance(value, list):
            return value
        cleaned: list[Any] = []
        for item in value:
            if isinstance(item, str):
                stripped_item = item.lstrip("\ufeff").strip()
                decoded = coerce_json_mapping(stripped_item)
                if decoded is not None:
                    cleaned.append(decoded)
                elif info.field_name == "endpoints":
                    cleaned.append({"url": stripped_item})
                else:
                    cleaned.append({"name": stripped_item})
            else:
                cleaned.append(item)
        return cleaned

    @field_validator("modules", "hosts", "domains", "networks", "services", mode="before")
    @classmethod
    def clean_inventory_lists(cls, value: Any) -> Any:
        if isinstance(value, str):
            stripped_value = value.lstrip("\ufeff").strip()
            if stripped_value.startswith("["):
                try:
                    parsed_list = load_json_tolerant(stripped_value)
                except json.JSONDecodeError:
                    parsed_list = None
                if isinstance(parsed_list, list):
                    value = parsed_list
        if isinstance(value, list):
            cleaned: list[str] = []
            for item in value:
                if not isinstance(item, str):
                    continue
                clean_item = clean_edge_wrapped_token(item).strip()
                if clean_item:
                    cleaned.append(clean_item)
            return list(dict.fromkeys(cleaned))
        return value


class ImportInventoryResponse(BaseModel):
    entities_created: int
    cells_seeded: int
    coverage_basis: CoverageBasis = "inventory"
