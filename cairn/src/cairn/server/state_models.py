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
    updated_at: str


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

    @field_validator("coverage_threshold", mode="before")
    @classmethod
    def normalize_threshold_input(cls, value: Any) -> Any:
        return _coerce_numeric_text(value) if value is not None else value


class ProjectPolicy(BaseModel):
    policy: EngagementPolicy
    updated_at: str | None = None


class Dashboard(BaseModel):
    state: SystemState
    summary: CoverageSummary
    policy: ProjectPolicy
    recent_observations: list[Observation]
    coverage_basis: CoverageBasis = "discovered"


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
