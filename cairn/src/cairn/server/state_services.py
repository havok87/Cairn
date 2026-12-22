from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException

from cairn.dispatcher.controller.techniques import (
    authenticated_coverage_seed,
    coverage_seed,
    endpoint_surface_seed,
)
from cairn.dispatcher.output_parser import load_json_tolerant
from cairn.dispatcher.observer.extractor import (
    FLAT_ENTITY_HEADER_NAMES,
    URL_WRAPPER_PAIRS,
    canonical_attribute_key,
    clean_header_value,
    credential_username_aliases,
    clean_edge_wrapped_token,
    clean_surface_token,
    coerce_json_mapping,
    extract_html_surface,
    extract_url_params,
    header_lookup_name,
    is_static_asset,
    methods_from_allow_headers,
    normalize_content_type_value,
    normalize_endpoint_url,
    normalize_http_method,
    normalize_parameter_name,
    normalize_relation_type,
    params_from_request_metadata,
    params_from_template_metadata,
    surface_list_items,
    normalize_secret_value,
    normalize_technique_id,
    strip_markdown_wrappers,
)
from cairn.server.services import _next_scoped_id, utcnow
from cairn.server.state_models import (
    BudgetSummary,
    CoverageBasis,
    CoverageCell,
    CoverageFrontier,
    CoverageSummary,
    Entity,
    EngagementPolicy,
    EntityRelation,
    EvaluationReport,
    EvidenceArtifact,
    ImportInventoryRequest,
    ImportInventoryResponse,
    Observation,
    PolicyVersionRecord,
    ProjectPolicy,
    RecordUsageRequest,
    SeedCoverageItem,
    StoreEvidenceRequest,
    SupervisorReport,
    SystemState,
    UpdateCoverageRequest,
    UpsertEntityRequest,
)
from cairn.dispatcher.controller.frontier import build_coverage_frontier, evaluate_frontier
from cairn.dispatcher.controller.supervisor import build_supervisor_report

COVERAGE_STATUSES = ("untested", "queued", "testing", "vulnerable", "not_vulnerable", "error")


def _entity_from_row(row: sqlite3.Row) -> Entity:
    return Entity(
        id=row["id"],
        entity_type=row["entity_type"],
        name=row["name"],
        attributes=json.loads(row["attributes"]),
        confidence=row["confidence"],
        source_fact_id=row["source_fact_id"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_has(row: sqlite3.Row, column: str) -> bool:
    return column in row.keys()


def _coverage_from_row(row: sqlite3.Row) -> CoverageCell:
    def json_field(column: str, default: Any) -> Any:
        if not _row_has(row, column):
            return default
        raw = row[column]
        if raw in (None, ""):
            return default
        try:
            return json.loads(raw)
        except (TypeError, ValueError):
            return default

    return CoverageCell(
        target_entity_id=row["target_entity_id"],
        technique=row["technique"],
        identity_id=row["identity_id"],
        http_method=row["http_method"],
        parameter=row["parameter"],
        status=row["status"],
        priority=row["priority"],
        worker_name=row["worker_name"],
        result_summary=row["result_summary"],
        source_fact_id=row["source_fact_id"],
        confidence=float(row["confidence"]) if _row_has(row, "confidence") else 0.0,
        attempts=int(row["attempts"]) if _row_has(row, "attempts") else 0,
        verification=(
            row["verification"]
            if _row_has(row, "verification") and row["verification"]
            else "unverified"
        ),
        evidence_ids=json_field("evidence_ids", []),
        scope_conditions=json_field("scope_conditions", {}),
        updated_at=row["updated_at"],
    )


def _evidence_from_row(row: sqlite3.Row) -> EvidenceArtifact:
    def json_field(column: str, default: Any) -> Any:
        raw = row[column]
        if raw in (None, ""):
            return default
        try:
            return json.loads(raw)
        except (TypeError, ValueError):
            return default

    return EvidenceArtifact(
        id=row["id"],
        project_id=row["project_id"],
        observation_id=row["observation_id"],
        fact_id=row["fact_id"],
        worker_name=row["worker_name"] or "",
        kind=row["kind"] or "http",
        target_entity_id=row["target_entity_id"],
        target_name=row["target_name"],
        technique=row["technique"],
        identity_id=row["identity_id"],
        http_method=row["http_method"] or "",
        parameter=row["parameter"] or "",
        verdict=row["verdict"],
        request=json_field("request", {}),
        response=json_field("response", {}),
        summary=row["summary"] or "",
        content_hash=row["content_hash"] or "",
        tool=row["tool"] or "",
        metadata=json_field("metadata", {}),
        created_at=row["created_at"],
    )


def _observation_from_row(row: sqlite3.Row) -> Observation:
    return Observation(
        id=row["id"],
        worker_name=row["worker_name"],
        intent_id=row["intent_id"],
        raw_text=row["raw_text"],
        structured=json.loads(row["structured"]) if row["structured"] else None,
        innovations=json.loads(row["innovations"]) if row["innovations"] else None,
        processed_at=row["processed_at"],
        created_at=row["created_at"],
    )


def get_entity_or_404(conn: sqlite3.Connection, project_id: str, entity_id: str) -> Entity:
    row = conn.execute(
        "SELECT * FROM entities WHERE project_id = ? AND id = ?", (project_id, entity_id)
    ).fetchone()
    if row is None:
        row = conn.execute(
            "SELECT * FROM entities WHERE project_id = ? AND id = ? COLLATE NOCASE"
            " ORDER BY length(id), id LIMIT 1",
            (project_id, entity_id),
        ).fetchone()
    if row is None:
        raise HTTPException(404, f"Entity {entity_id} not found")
    return _entity_from_row(row)


def _merge_header_map(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = dict(existing)
    for header_name, header_value in incoming.items():
        clean_name = clean_surface_token(str(header_name))
        if not clean_name:
            continue
        clean_value = clean_header_value(header_value)
        if clean_value is None:
            continue
        lowered = clean_name.lower()
        for existing_name in list(merged):
            if str(existing_name).strip().lower() == lowered:
                merged.pop(existing_name)
        merged[clean_name] = clean_value
    return merged


def _coerce_header_map(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return _merge_header_map({}, value)
    if isinstance(value, list):
        parsed_headers: dict[str, Any] = {}
        for header_item in value:
            if isinstance(header_item, dict):
                raw_name = (
                    header_item.get("name")
                    or header_item.get("key")
                    or header_item.get("header")
                    or header_item.get("header_name")
                    or header_item.get("headerName")
                    or header_item.get("field")
                )
                raw_value = header_item.get("value", "")
                if "value" not in header_item:
                    for value_key in (
                        "values",
                        "header_value",
                        "headerValue",
                        "header_values",
                        "headerValues",
                        "val",
                    ):
                        if value_key in header_item:
                            raw_value = header_item[value_key]
                            break
                if (
                    isinstance(raw_name, str)
                    and raw_name.strip()
                    and raw_value is not None
                ):
                    parsed_headers[raw_name.strip()] = raw_value
                continue
            if isinstance(header_item, (list, tuple)) and len(header_item) == 2:
                raw_name, raw_value = header_item
                if (
                    isinstance(raw_name, str)
                    and raw_name.strip()
                    and raw_value is not None
                ):
                    parsed_headers[raw_name.strip()] = clean_header_value(raw_value)
                continue
            if not isinstance(header_item, str) or ":" not in header_item:
                continue
            header_name, header_value = header_item.split(":", 1)
            header_name = header_name.strip()
            if header_name:
                parsed_headers[header_name] = clean_header_value(header_value)
        return _merge_header_map({}, parsed_headers)
    if isinstance(value, str):
        stripped_value = value.lstrip("\ufeff").strip()
        if stripped_value.startswith(("{", "[")):
            try:
                parsed_json = load_json_tolerant(stripped_value)
            except json.JSONDecodeError:
                parsed_json = None
            if isinstance(parsed_json, dict):
                return _merge_header_map({}, parsed_json)
            if isinstance(parsed_json, list):
                return _coerce_header_map(parsed_json)
        parsed_headers: dict[str, Any] = {}
        for header_line in value.splitlines():
            if ":" not in header_line:
                continue
            header_name, header_value = header_line.split(":", 1)
            header_name = header_name.strip()
            if header_name:
                parsed_headers[header_name] = clean_header_value(header_value)
        if parsed_headers:
            return _merge_header_map({}, parsed_headers)
    return None


def _merge_surface_attribute_values(
    canonical_key: str, existing: Any, incoming: Any
) -> Any:
    if canonical_key in ("methods", "params"):
        return [*surface_list_items(existing), *surface_list_items(incoming)]
    if canonical_key in ("headers", "response_headers"):
        existing_map = _coerce_header_map(existing)
        incoming_map = _coerce_header_map(incoming)
        if existing_map is not None and incoming_map is not None:
            return _merge_header_map(existing_map, incoming_map)
        if incoming_map is not None:
            return incoming_map
        return existing
    if canonical_key in ("module", "role", "username", "content_type", "content-type", "mime_type", "mime-type", "verified"):
        if canonical_key == "verified":
            valid_existing = isinstance(existing, (bool, str)) and (
                not isinstance(existing, str)
                or bool(clean_edge_wrapped_token(existing).strip())
            )
        else:
            valid_existing = isinstance(existing, str) and bool(
                clean_edge_wrapped_token(existing).strip()
            )
        return existing if valid_existing else incoming
    if canonical_key == "response":
        if isinstance(incoming, dict) and not isinstance(existing, dict):
            return incoming
        if not (isinstance(existing, dict) and isinstance(incoming, dict)):
            return existing
        merged_response = dict(existing)
        for subkey, subvalue in incoming.items():
            if subkey in ("headers", "response_headers"):
                existing_map = _coerce_header_map(merged_response.get(subkey)) or {}
                incoming_map = _coerce_header_map(subvalue)
                if incoming_map is not None:
                    merged_response[subkey] = _merge_header_map(existing_map, incoming_map)
                else:
                    merged_response[subkey] = subvalue
            else:
                merged_response[subkey] = subvalue
        return merged_response
    return existing


def _valid_dns_labels(value: str) -> bool:
    return all(
        label
        and label.isascii()
        and len(label) <= 63
        and not label.startswith("-")
        and not label.endswith("-")
        and all(ch.isalnum() or ch in "-_" for ch in label)
        for label in value.split(".")
    )


def _normalize_surface_attributes(attributes: dict[str, Any]) -> dict[str, Any]:
    """Normalize and alias-merge known surface metadata fields."""
    normalized = dict(attributes)
    for attr_key in list(normalized):
        canonical_key = canonical_attribute_key(attr_key)
        if canonical_key is not None and attr_key != canonical_key:
            value = normalized.pop(attr_key)
            if canonical_key in normalized:
                normalized[canonical_key] = _merge_surface_attribute_values(
                    canonical_key, normalized[canonical_key], value
                )
            else:
                normalized[canonical_key] = value
        elif canonical_key is None and isinstance(attr_key, str):
            clean_key = clean_edge_wrapped_token(attr_key)
            if clean_key and clean_key != attr_key:
                value = normalized.pop(attr_key)
                normalized.setdefault(clean_key, value)
    for field in ("methods", "params"):
        if field not in normalized:
            continue
        raw_value = normalized.get(field)
        if isinstance(raw_value, (str, list)):
            normalized[field] = surface_list_items(raw_value)
        else:
            normalized.pop(field, None)
    if isinstance(normalized.get("methods"), list):
        clean_methods = sorted(
            {
                clean_method
                for item in normalized["methods"]
                if isinstance(item, str)
                and (clean_method := normalize_http_method(item))
            }
        )
        if clean_methods:
            normalized["methods"] = clean_methods
        else:
            normalized.pop("methods", None)
    if isinstance(normalized.get("params"), list):
        clean_params = sorted(
            {
                clean_param
                for item in normalized["params"]
                if isinstance(item, str)
                and (clean_param := normalize_parameter_name(item))
            }
        )
        if clean_params:
            normalized["params"] = clean_params
        else:
            normalized.pop("params", None)
    for field in ("module", "role", "username"):
        if field not in normalized:
            continue
        value = normalized[field]
        if isinstance(value, str):
            value = clean_edge_wrapped_token(value)
            if value and (
                field != "module" or any(char.isalnum() for char in value)
            ):
                normalized[field] = value
            else:
                normalized.pop(field, None)
        elif value is not None:
            normalized.pop(field, None)
    if "password" in normalized:
        password_value = normalized.get("password")
        if isinstance(password_value, str):
            normalized["password"] = normalize_secret_value(password_value)
        elif password_value is not None:
            normalized.pop("password", None)
    for attr_key, attr_value in list(normalized.items()):
        if str(attr_key).lower() in ("content_type", "content-type", "mime_type", "mime-type"):
            if attr_value is None:
                normalized.pop(attr_key, None)
            elif isinstance(attr_value, str):
                stripped = normalize_content_type_value(attr_value)
                if stripped:
                    normalized[attr_key] = stripped
                else:
                    normalized.pop(attr_key, None)
            else:
                normalized.pop(attr_key, None)
    for first_key, second_key in (("content_type", "content-type"), ("mime_type", "mime-type")):
        if first_key in normalized and second_key in normalized:
            normalized[first_key] = _merge_surface_attribute_values(
                first_key, normalized[first_key], normalized.pop(second_key)
            )
    for header_field in ("headers", "response_headers"):
        if header_field not in normalized:
            continue
        coerced = _coerce_header_map(normalized.get(header_field))
        if coerced:
            normalized[header_field] = coerced
        else:
            normalized.pop(header_field, None)
    flat_headers: dict[str, object] = {}
    for raw_key in list(normalized):
        if not isinstance(raw_key, str) or raw_key in (
            "headers",
            "response_headers",
            "response",
        ):
            continue
        if canonical_attribute_key(raw_key) is not None:
            continue
        if header_lookup_name(raw_key) in FLAT_ENTITY_HEADER_NAMES:
            flat_headers[raw_key] = normalized.pop(raw_key)
    if flat_headers:
        existing_headers = (
            normalized.get("headers")
            if isinstance(normalized.get("headers"), dict)
            else {}
        )
        normalized["headers"] = _merge_header_map(existing_headers, flat_headers)
    response_map = coerce_json_mapping(normalized.get("response"))
    if response_map is None:
        normalized.pop("response", None)
    else:
        normalized["response"] = response_map
    if isinstance(response_map, dict):
        cleaned_response: dict[str, object] = {}
        for response_key, raw_value in response_map.items():
            canonical_key = canonical_attribute_key(response_key)
            if canonical_key is None:
                clean_response_key = (
                    clean_edge_wrapped_token(str(response_key))
                    if isinstance(response_key, str)
                    else response_key
                )
                if clean_response_key:
                    cleaned_response[clean_response_key] = raw_value
                continue
            value = raw_value
            if canonical_key in ("content_type", "content-type", "mime_type", "mime-type"):
                if not isinstance(value, str):
                    continue
                value = normalize_content_type_value(value)
                if not value:
                    continue
            if canonical_key in cleaned_response:
                cleaned_response[canonical_key] = _merge_surface_attribute_values(
                    canonical_key, cleaned_response[canonical_key], value
                )
            else:
                cleaned_response[canonical_key] = value
        for first_key, second_key in (
            ("content_type", "content-type"),
            ("mime_type", "mime-type"),
        ):
            if first_key in cleaned_response and second_key in cleaned_response:
                cleaned_response[first_key] = _merge_surface_attribute_values(
                    first_key,
                    cleaned_response[first_key],
                    cleaned_response.pop(second_key),
                )
        for header_field in ("headers", "response_headers"):
            if header_field not in cleaned_response:
                continue
            coerced = _coerce_header_map(cleaned_response.get(header_field))
            if coerced:
                cleaned_response[header_field] = coerced
            else:
                cleaned_response.pop(header_field, None)
        if cleaned_response:
            normalized["response"] = cleaned_response
        else:
            normalized.pop("response", None)
    metadata_params = set(params_from_template_metadata(normalized)) | set(
        params_from_request_metadata(normalized)
    )
    if metadata_params:
        existing_params = normalized.get("params")
        merged_params = set(metadata_params)
        if isinstance(existing_params, list):
            merged_params.update(
                normalize_parameter_name(str(param))
                for param in existing_params
                if normalize_parameter_name(str(param))
            )
        normalized["params"] = sorted(merged_params)
    allow_methods = methods_from_allow_headers(normalized)
    if allow_methods:
        existing_methods = normalized.get("methods")
        merged_methods = set(allow_methods)
        if isinstance(existing_methods, list):
            merged_methods.update(
                normalize_http_method(item)
                for item in existing_methods
                if isinstance(item, str) and item.strip()
            )
        normalized["methods"] = sorted(merged_methods)
    html_methods, html_params = extract_html_surface(normalized)
    if html_methods:
        existing_methods = normalized.get("methods")
        merged_methods = set(html_methods)
        if isinstance(existing_methods, list):
            merged_methods.update(
                normalize_http_method(item)
                for item in existing_methods
                if isinstance(item, str) and item.strip()
            )
        normalized["methods"] = sorted(merged_methods)
    if html_params:
        existing_params = normalized.get("params")
        merged_params = set(html_params)
        if isinstance(existing_params, list):
            merged_params.update(
                normalize_parameter_name(str(param))
                for param in existing_params
                if normalize_parameter_name(str(param))
            )
        normalized["params"] = sorted(merged_params)
    verified = normalized.get("verified")
    if isinstance(verified, str):
        lowered = clean_edge_wrapped_token(verified).lower()
        if lowered in ("true", "yes", "1", "verified", "confirmed", "valid"):
            normalized["verified"] = True
        elif lowered in (
            "false",
            "no",
            "0",
            "unverified",
            "unconfirmed",
            "invalid",
        ):
            normalized["verified"] = False
        else:
            normalized.pop("verified", None)
    elif verified is None or not isinstance(verified, bool):
        normalized.pop("verified", None)
    return normalized


def _ensure_module_relation(
    conn: sqlite3.Connection, project_id: str, entity: Entity, source_fact_id: str | None
) -> None:
    if entity.entity_type != "endpoint":
        return
    module_name = entity.attributes.get("module")
    if not isinstance(module_name, str) or not module_name.strip():
        return
    if not any(char.isalnum() for char in module_name):
        return
    now = utcnow()
    row = conn.execute(
        "SELECT * FROM entities WHERE project_id = ? AND entity_type = 'module' AND name = ?",
        (project_id, module_name.strip()),
    ).fetchone()
    if row is None:
        module_id = _next_scoped_id(conn, "entity", "e", project_id)
        conn.execute(
            "INSERT INTO entities (id, project_id, entity_type, name, attributes, confidence,"
            " source_fact_id, created_at, updated_at) VALUES (?, ?, 'module', ?, ?, ?, ?, ?, ?)",
            (
                module_id,
                project_id,
                module_name.strip(),
                json.dumps({}),
                entity.confidence,
                source_fact_id,
                now,
                now,
            ),
        )
    else:
        module_id = row["id"]
    conn.execute(
        "INSERT OR IGNORE INTO entity_relations"
        " (project_id, from_entity_id, to_entity_id, relation_type, created_at)"
        " VALUES (?, ?, ?, 'belongs_to', ?)",
        (project_id, entity.id, module_id, now),
    )


def upsert_entity(
    conn: sqlite3.Connection, project_id: str, body: UpsertEntityRequest
) -> tuple[Entity, bool]:
    """Insert an entity or merge attributes into the existing one with the same type and name.

    Returns:
        The stored entity and whether it was newly created.
    """
    now = utcnow()
    clearable_fields = {
        "module",
        "role",
        "username",
        "content_type",
        "content-type",
        "mime_type",
        "mime-type",
        "verified",
    }
    clearable_blank: dict[str, bool] = {}
    if isinstance(body.attributes, dict):
        for raw_key, raw_value in body.attributes.items():
            field = canonical_attribute_key(raw_key)
            if field not in clearable_fields:
                continue
            if field in ("content_type", "content-type"):
                group = "content_type"
            elif field in ("mime_type", "mime-type"):
                group = "mime_type"
            else:
                group = field
            is_blank = raw_value is None or (
                isinstance(raw_value, str)
                and not clean_edge_wrapped_token(raw_value).strip()
            )
            clearable_blank[group] = clearable_blank.get(group, True) and is_blank
    clear_keys: set[str] = set()
    for field, all_blank in clearable_blank.items():
        if not all_blank:
            continue
        if field == "content_type":
            clear_keys.update(("content_type", "content-type"))
        elif field == "mime_type":
            clear_keys.update(("mime_type", "mime-type"))
        else:
            clear_keys.add(field)
    incoming_attributes = _normalize_surface_attributes(body.attributes)
    for clear_key in clear_keys:
        incoming_attributes.pop(clear_key, None)
    entity_name = strip_markdown_wrappers(body.name)
    while True:
        markdown_clean = strip_markdown_wrappers(entity_name)
        if markdown_clean != entity_name:
            entity_name = markdown_clean
            continue
        if (
            len(entity_name) >= 2
            and entity_name[0] in "<("
            and entity_name[-1] == URL_WRAPPER_PAIRS[entity_name[0]]
        ):
            inner_name = entity_name[1:-1].strip()
            if not inner_name:
                entity_name = ""
                break
            entity_name = inner_name
            continue
        break
    if not entity_name:
        raise HTTPException(422, "entity name must not be blank")
    if body.entity_type in ("module", "credential") and not any(
        char.isalnum() for char in entity_name
    ):
        raise HTTPException(422, "entity name must contain an alphanumeric character")
    if body.entity_type == "domain":
        entity_name = entity_name.lower().rstrip(".")
        if not entity_name:
            raise HTTPException(422, "domain name must not be blank")
        if ":" in entity_name:
            raise HTTPException(422, "domain name must not contain a colon")
        if any(ch.isspace() or ch in "[]/\\" for ch in entity_name):
            raise HTTPException(422, "domain name contains invalid characters")
        candidate = entity_name[2:] if entity_name.startswith("*.") else entity_name
        if not candidate or candidate == "*" or any(not label for label in candidate.split(".")):
            raise HTTPException(422, "domain name has invalid labels")
        wildcard_prefix = "*." if entity_name.startswith("*.") else ""
        encode_target = entity_name[2:] if wildcard_prefix else entity_name
        try:
            encoded_target = encode_target.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            encoded_target = encode_target
        entity_name = f"{wildcard_prefix}{encoded_target}" if wildcard_prefix else encoded_target
        normalized_candidate = entity_name[2:] if wildcard_prefix else entity_name
        if not _valid_dns_labels(normalized_candidate):
            raise HTTPException(422, "domain name contains invalid label characters")
    elif body.entity_type == "network":
        try:
            entity_name = str(ipaddress.ip_network(entity_name, strict=False))
        except ValueError as exc:
            raise HTTPException(422, "network name must be a valid CIDR range") from exc
    elif body.entity_type == "host":
        entity_name = entity_name.lower().rstrip(".") or entity_name.lower()
        if entity_name.startswith("[") and entity_name.endswith("]") and ":" in entity_name:
            entity_name = entity_name[1:-1]
        elif "[" in entity_name or "]" in entity_name:
            raise HTTPException(422, "host name has malformed brackets")
        try:
            entity_name = str(ipaddress.ip_address(entity_name))
        except ValueError:
            if ":" in entity_name:
                raise HTTPException(422, "host name is not a valid IPv6 address")
            if any(ch.isspace() or ch in "[]/\\" for ch in entity_name):
                raise HTTPException(422, "host name contains invalid characters")
            if any(not label for label in entity_name.split(".")):
                raise HTTPException(422, "host name has invalid labels")
            try:
                entity_name = entity_name.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                pass
            if not _valid_dns_labels(entity_name):
                raise HTTPException(422, "host name contains invalid label characters")
        if not entity_name or not entity_name.strip("."):
            raise HTTPException(422, "host name must not be blank")
    elif body.entity_type == "service":
        entity_name = re.sub(
            r"\s*/\s*", "/", re.sub(r"\s*:\s*", ":", entity_name.lower())
        ).rstrip("/")
        hostport, slash, proto = entity_name.partition("/")
        if proto and not re.fullmatch(r"[a-z][a-z0-9_-]{0,15}", proto):
            raise HTTPException(422, "service protocol is malformed")
        if ":" in hostport:
            host, _, port = hostport.rpartition(":")
            bracketed_v6 = host.startswith("[") and host.endswith("]")
            if bracketed_v6:
                try:
                    parsed = ipaddress.ip_address(host[1:-1])
                except ValueError as exc:
                    raise HTTPException(422, "service IPv6 host is malformed") from exc
                if parsed.version != 6:
                    raise HTTPException(422, "service bracketed host must be IPv6")
                host = f"[{parsed}]"
            elif ":" in host:
                raise HTTPException(422, "IPv6 service hosts must be bracketed")
            else:
                host = host.rstrip(".").lower()
                if not host:
                    raise HTTPException(422, "service host must not be blank")
                if any(ch.isspace() or ch in "[]/\\" for ch in host):
                    raise HTTPException(422, "service host contains invalid characters")
                if any(not label for label in host.split(".")):
                    raise HTTPException(422, "service host has invalid labels")
                try:
                    host = host.encode("idna").decode("ascii")
                except (UnicodeError, ValueError):
                    pass
                if not _valid_dns_labels(host):
                    raise HTTPException(422, "service host contains invalid label characters")
            if not port.isdigit():
                raise HTTPException(422, "service port must be between 1 and 65535")
            port_number = int(port)
            if not 1 <= port_number <= 65535:
                raise HTTPException(422, "service port must be between 1 and 65535")
            port = str(port_number)
            entity_name = f"{host}:{port}{slash}{proto}"
        else:
            host = hostport.rstrip(".").lower()
            if not host:
                raise HTTPException(422, "service host must not be blank")
            if any(ch.isspace() or ch in "[]/\\" for ch in host):
                raise HTTPException(422, "service host contains invalid characters")
            if any(not label for label in host.split(".")):
                raise HTTPException(422, "service host has invalid labels")
            try:
                host = host.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                pass
            if not _valid_dns_labels(host):
                raise HTTPException(422, "service host has invalid labels")
            entity_name = f"{host}{slash}{proto}"
        entity_name = entity_name.rstrip("/") or entity_name
    if body.entity_type == "endpoint":
        url_params = extract_url_params(entity_name)
        entity_name = normalize_endpoint_url(entity_name)
        if url_params:
            existing_params = incoming_attributes.get("params")
            merged_params = set(url_params)
            if isinstance(existing_params, list):
                merged_params.update(
                    clean_param
                    for p in existing_params
                    if isinstance(p, str)
                    and (clean_param := normalize_parameter_name(p))
                )
            incoming_attributes["params"] = sorted(merged_params)
        if not entity_name:
            raise HTTPException(422, "endpoint name must not be blank after normalization")
        if any(char.isspace() or ord(char) < 32 for char in entity_name):
            raise HTTPException(422, "endpoint URL must not contain whitespace or control characters")
    if body.entity_type == "endpoint" and entity_name.lower().startswith(("http://", "https://")):
        try:
            parsed_endpoint = urlsplit(entity_name)
            endpoint_port = parsed_endpoint.port
        except ValueError as exc:
            raise HTTPException(422, f"endpoint URL is malformed: {exc}") from exc
        if not parsed_endpoint.hostname:
            raise HTTPException(422, "endpoint URL host must not be blank")
        if ":" in parsed_endpoint.hostname:
            try:
                ipaddress.ip_address(parsed_endpoint.hostname)
            except ValueError as exc:
                raise HTTPException(422, "endpoint URL IPv6 host is malformed") from exc
        else:
            if not _valid_dns_labels(parsed_endpoint.hostname):
                raise HTTPException(422, "endpoint URL host has invalid labels")
        if endpoint_port is not None and not 1 <= endpoint_port <= 65535:
            raise HTTPException(422, "endpoint URL port must be between 1 and 65535")
    row = conn.execute(
        "SELECT * FROM entities WHERE project_id = ? AND entity_type = ? AND name = ?",
        (project_id, body.entity_type, entity_name),
    ).fetchone()
    if row is None and body.entity_type == "endpoint":
        base = entity_name.rstrip("/") or entity_name
        row = conn.execute(
            "SELECT * FROM entities WHERE project_id = ? AND entity_type = 'endpoint'"
            " AND (name = ? OR RTRIM(name, '/') = ?)"
            " ORDER BY created_at, id LIMIT 1",
            (project_id, entity_name, base),
        ).fetchone()
    if row is None:
        entity_id = _next_scoped_id(conn, "entity", "e", project_id)
        try:
            conn.execute(
                "INSERT INTO entities (id, project_id, entity_type, name, attributes, confidence,"
                " source_fact_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    entity_id,
                    project_id,
                    body.entity_type,
                    entity_name,
                    json.dumps(incoming_attributes, sort_keys=True),
                    body.confidence,
                    body.source_fact_id,
                    now,
                    now,
                ),
            )
            created_entity = get_entity_or_404(conn, project_id, entity_id)
            _ensure_module_relation(conn, project_id, created_entity, body.source_fact_id)
            return created_entity, True
        except sqlite3.IntegrityError:
            row = conn.execute(
                "SELECT * FROM entities WHERE project_id = ? AND entity_type = ? AND name = ?",
                (project_id, body.entity_type, entity_name),
            ).fetchone()
            if row is None:
                raise

    old_attributes = json.loads(row["attributes"])
    merged: dict[str, Any] = _normalize_surface_attributes(old_attributes)
    old_module_raw = merged.get("module")
    old_module = (
        old_module_raw.strip()
        if isinstance(old_module_raw, str) and old_module_raw.strip()
        else None
    )
    for key, value in incoming_attributes.items():
        if key in ("content_type", "content-type"):
            merged.pop("content-type" if key == "content_type" else "content_type", None)
        elif key in ("mime_type", "mime-type"):
            merged.pop("mime-type" if key == "mime_type" else "mime_type", None)
        if key in ("methods", "params") and isinstance(value, list) and isinstance(merged.get(key), list):
            merged[key] = sorted({str(item) for item in [*merged[key], *value] if str(item).strip()})
        elif key in ("headers", "response_headers") and isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge_header_map(merged[key], value)
        elif key == "response" and isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged_response = dict(merged[key])
            for subkey, subvalue in value.items():
                if subkey in ("content_type", "content-type"):
                    merged_response.pop(
                        "content-type" if subkey == "content_type" else "content_type",
                        None,
                    )
                elif subkey in ("mime_type", "mime-type"):
                    merged_response.pop(
                        "mime-type" if subkey == "mime_type" else "mime_type",
                        None,
                    )
                if (
                    subkey in ("headers", "response_headers")
                    and isinstance(subvalue, dict)
                    and isinstance(merged_response.get(subkey), dict)
                ):
                    merged_response[subkey] = _merge_header_map(
                        merged_response[subkey], subvalue
                    )
                else:
                    merged_response[subkey] = subvalue
            merged[key] = merged_response
        else:
            merged[key] = value
    for field in clear_keys:
        merged.pop(field, None)
    confidence = max(float(row["confidence"]), float(body.confidence))
    conn.execute(
        "UPDATE entities SET attributes = ?, confidence = ?,"
        " source_fact_id = COALESCE(?, source_fact_id), updated_at = ?"
        " WHERE project_id = ? AND id = ?",
        (
            json.dumps(merged, sort_keys=True),
            confidence,
            body.source_fact_id,
            now,
            project_id,
            row["id"],
        ),
    )
    updated_entity = get_entity_or_404(conn, project_id, row["id"])
    new_module_raw = merged.get("module")
    new_module = (
        new_module_raw.strip()
        if isinstance(new_module_raw, str) and new_module_raw.strip()
        else None
    )
    if body.entity_type == "endpoint" and old_module and old_module != new_module:
        old_module_row = conn.execute(
            "SELECT id FROM entities WHERE project_id = ? AND entity_type = 'module' AND name = ?",
            (project_id, old_module),
        ).fetchone()
        if old_module_row is not None:
            conn.execute(
                "DELETE FROM entity_relations WHERE project_id = ? AND from_entity_id = ?"
                " AND to_entity_id = ? AND relation_type = 'belongs_to'",
                (project_id, row["id"], old_module_row["id"]),
            )
    _ensure_module_relation(conn, project_id, updated_entity, body.source_fact_id)
    return updated_entity, False


def create_relation(
    conn: sqlite3.Connection,
    project_id: str,
    from_entity_id: str,
    to_entity_id: str,
    relation_type: str,
) -> EntityRelation:
    from_entity_id = clean_surface_token(from_entity_id)
    to_entity_id = clean_surface_token(to_entity_id)
    relation_type = normalize_relation_type(relation_type)
    if not relation_type or not any(char.isalnum() for char in relation_type):
        raise HTTPException(422, "relation_type must not be blank")
    from_entity = get_entity_or_404(conn, project_id, from_entity_id)
    to_entity = get_entity_or_404(conn, project_id, to_entity_id)
    from_entity_id = from_entity.id
    to_entity_id = to_entity.id
    conn.execute(
        "INSERT OR IGNORE INTO entity_relations"
        " (project_id, from_entity_id, to_entity_id, relation_type, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (project_id, from_entity_id, to_entity_id, relation_type, utcnow()),
    )
    row = conn.execute(
        "SELECT * FROM entity_relations WHERE project_id = ? AND from_entity_id = ?"
        " AND to_entity_id = ? AND relation_type = ?",
        (project_id, from_entity_id, to_entity_id, relation_type),
    ).fetchone()
    return EntityRelation(
        from_entity_id=row["from_entity_id"],
        to_entity_id=row["to_entity_id"],
        relation_type=row["relation_type"],
        created_at=row["created_at"],
    )


def _resolve_identity_id(conn: sqlite3.Connection, project_id: str, identity_id: str) -> str:
    identity_id = clean_surface_token(identity_id)
    if identity_id.casefold() == "anonymous":
        return "anonymous"
    credential = conn.execute(
        "SELECT id FROM entities WHERE project_id = ? AND entity_type = 'credential' AND id = ?",
        (project_id, identity_id),
    ).fetchone()
    if credential is not None:
        return credential["id"]
    credential = conn.execute(
        "SELECT id FROM entities WHERE project_id = ? AND entity_type = 'credential' AND name = ?",
        (project_id, identity_id),
    ).fetchone()
    if credential is not None:
        return credential["id"]
    target_folded = identity_id.casefold()
    folded_id_matches: list[str] = []
    exact_username_matches: list[str] = []
    folded_name_matches: list[str] = []
    folded_username_matches: list[str] = []
    for row in conn.execute(
        "SELECT id, name, attributes FROM entities WHERE project_id = ? AND entity_type = 'credential'"
        " ORDER BY length(id), id",
        (project_id,),
    ):
        attributes = json.loads(row["attributes"] or "{}")
        for clean_username in credential_username_aliases(row["name"], attributes):
            if clean_username == identity_id:
                exact_username_matches.append(row["id"])
            if clean_username.casefold() == target_folded:
                folded_username_matches.append(row["id"])
        if isinstance(row["id"], str) and row["id"].casefold() == target_folded:
            folded_id_matches.append(row["id"])
        if (
            isinstance(row["name"], str)
            and clean_surface_token(row["name"]).casefold() == target_folded
        ):
            folded_name_matches.append(row["id"])
    for matches in (
        folded_id_matches,
        exact_username_matches,
        folded_name_matches,
        folded_username_matches,
    ):
        if len(matches) == 1:
            return matches[0]
    return identity_id


def seed_coverage(
    conn: sqlite3.Connection, project_id: str, cells: list[SeedCoverageItem]
) -> list[CoverageCell]:
    """Add untested cells; existing cells keep their status but take the max priority."""
    now = utcnow()
    resolved_cells: dict[
        tuple[str, str, str, str, str], tuple[SeedCoverageItem, str, str]
    ] = {}
    validated_targets: dict[str, Entity] = {}
    resolved_identity_cache: dict[str, str] = {}
    for cell in cells:
        target_entity = validated_targets.get(cell.target_entity_id)
        if target_entity is None:
            target_entity = get_entity_or_404(
                conn, project_id, cell.target_entity_id
            )
            validated_targets[cell.target_entity_id] = target_entity
        target_entity_id = target_entity.id
        cached_identity = resolved_identity_cache.get(cell.identity_id)
        if cached_identity is None:
            cached_identity = _resolve_identity_id(conn, project_id, cell.identity_id)
            resolved_identity_cache[cell.identity_id] = cached_identity
        identity_id = cached_identity
        cell_key = (
            target_entity_id,
            cell.technique,
            identity_id,
            cell.http_method,
            cell.parameter,
        )
        existing = resolved_cells.get(cell_key)
        if existing is None or cell.priority > existing[0].priority:
            resolved_cells[cell_key] = (cell, identity_id, target_entity_id)
    for cell, identity_id, target_entity_id in resolved_cells.values():
        conn.execute(
            "INSERT INTO coverage_cells"
            " (project_id, target_entity_id, technique, identity_id, http_method, parameter,"
            " status, priority, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, 'untested', ?, ?)"
            " ON CONFLICT (project_id, target_entity_id, technique, identity_id, http_method, parameter)"
            " DO UPDATE SET priority = MAX(coverage_cells.priority, excluded.priority),"
            " updated_at = excluded.updated_at",
            (
                project_id,
                target_entity_id,
                cell.technique,
                identity_id,
                cell.http_method,
                cell.parameter,
                cell.priority,
                now,
            ),
        )
    return [
        get_coverage_cell(
            conn,
            project_id,
            target_entity_id,
            cell.technique,
            identity_id,
            cell.http_method,
            cell.parameter,
        )
        for cell, identity_id, target_entity_id in resolved_cells.values()
    ]


def get_coverage_cell(
    conn: sqlite3.Connection,
    project_id: str,
    target_entity_id: str,
    technique: str,
    identity_id: str = "anonymous",
    http_method: str = "",
    parameter: str = "",
) -> CoverageCell:
    row = conn.execute(
        "SELECT * FROM coverage_cells WHERE project_id = ? AND target_entity_id = ?"
        " AND technique = ? AND identity_id = ? AND http_method = ? AND parameter = ?",
        (project_id, target_entity_id, technique, identity_id, http_method, parameter),
    ).fetchone()
    if row is None:
        raise HTTPException(
            404,
            f"Coverage cell {target_entity_id}/{technique}/{identity_id}/{http_method}/{parameter} not found",
        )
    return _coverage_from_row(row)


def _is_monotonic_downgrade(
    previous: str, incoming: str, verification: str | None = None
) -> bool:
    """Prevent conclusive coverage verdicts from being downgraded by stale writes.

    An explicit verified contradiction (verification=contradicted/false_positive) is
    permitted so the supervisor/verifier can correct a false-positive vulnerability claim.
    """
    if verification in ("contradicted", "false_positive") and incoming == "not_vulnerable":
        return False
    if previous == "vulnerable" and incoming != "vulnerable":
        return True
    if previous == "not_vulnerable" and incoming not in ("vulnerable", "not_vulnerable"):
        return True
    return False


def update_coverage(
    conn: sqlite3.Connection,
    project_id: str,
    target_entity_id: str,
    technique: str,
    body: UpdateCoverageRequest,
) -> CoverageCell:
    target_entity_id = clean_surface_token(target_entity_id)
    technique = normalize_technique_id(technique)
    if not technique or not any(char.isalnum() for char in technique):
        raise HTTPException(422, "technique must not be blank")
    target_entity = get_entity_or_404(conn, project_id, target_entity_id)
    target_entity_id = target_entity.id
    now = utcnow()
    identity_id = body.identity_id.strip()
    http_method = normalize_http_method(body.http_method)
    parameter = body.parameter.strip()
    identity_id = _resolve_identity_id(conn, project_id, identity_id)
    existing = conn.execute(
        "SELECT * FROM coverage_cells WHERE project_id = ? AND target_entity_id = ?"
        " AND technique = ? AND identity_id = ? AND http_method = ? AND parameter = ?",
        (project_id, target_entity_id, technique, identity_id, http_method, parameter),
    ).fetchone()
    existing_verification = (
        existing["verification"]
        if existing is not None and _row_has(existing, "verification")
        else None
    )
    verification_input = body.verification or existing_verification
    if existing is not None and _is_monotonic_downgrade(
        existing["status"], body.status, verification_input
    ):
        return _coverage_from_row(existing)

    existing_evidence: list[str] = []
    if existing is not None and _row_has(existing, "evidence_ids"):
        try:
            parsed_evidence = json.loads(existing["evidence_ids"] or "[]")
            if isinstance(parsed_evidence, list):
                existing_evidence = [str(item) for item in parsed_evidence if isinstance(item, str)]
        except (TypeError, ValueError):
            existing_evidence = []
    merged_evidence = list(existing_evidence)
    if body.evidence_ids is not None:
        for evidence_id in body.evidence_ids:
            if evidence_id not in merged_evidence:
                merged_evidence.append(evidence_id)

    existing_conditions: dict[str, Any] = {}
    if existing is not None and _row_has(existing, "scope_conditions"):
        try:
            parsed_conditions = json.loads(existing["scope_conditions"] or "{}")
            if isinstance(parsed_conditions, dict):
                existing_conditions = parsed_conditions
        except (TypeError, ValueError):
            existing_conditions = {}
    merged_conditions = dict(existing_conditions)
    if body.scope_conditions:
        merged_conditions.update(body.scope_conditions)

    previous_attempts = (
        int(existing["attempts"]) if existing is not None and _row_has(existing, "attempts") else 0
    )
    attempt_increment = 0
    previous_status = existing["status"] if existing is not None else None
    if body.status == "testing":
        if previous_status != "testing":
            attempt_increment = 1
    elif body.status in ("vulnerable", "not_vulnerable", "error"):
        if previous_status not in ("testing", body.status):
            attempt_increment = 1
    attempts = previous_attempts + attempt_increment

    if body.confidence is not None:
        confidence = float(body.confidence)
    elif existing is not None and _row_has(existing, "confidence"):
        confidence = float(existing["confidence"])
    elif body.status in ("vulnerable", "not_vulnerable"):
        confidence = 0.8 if merged_evidence else 0.5
    else:
        confidence = 0.0

    if body.verification is not None:
        verification = body.verification
    elif existing_verification:
        verification = existing_verification
    elif merged_evidence and body.status in ("vulnerable", "not_vulnerable"):
        verification = "supported"
    else:
        verification = "unverified"
    if (
        body.verification is None
        and merged_evidence
        and verification == "unverified"
        and body.status in ("vulnerable", "not_vulnerable")
    ):
        verification = "supported"

    conn.execute(
        "INSERT INTO coverage_cells (project_id, target_entity_id, technique, identity_id,"
        " http_method, parameter, status, priority, worker_name, result_summary,"
        " source_fact_id, confidence, attempts, verification, evidence_ids,"
        " scope_conditions, updated_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, COALESCE(?, 0.5), ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT (project_id, target_entity_id, technique, identity_id, http_method, parameter)"
        " DO UPDATE SET"
        " status = excluded.status,"
        " priority = COALESCE(?, coverage_cells.priority),"
        " worker_name = COALESCE(excluded.worker_name, coverage_cells.worker_name),"
        " result_summary = COALESCE(excluded.result_summary, coverage_cells.result_summary),"
        " source_fact_id = COALESCE(excluded.source_fact_id, coverage_cells.source_fact_id),"
        " confidence = excluded.confidence,"
        " attempts = excluded.attempts,"
        " verification = excluded.verification,"
        " evidence_ids = excluded.evidence_ids,"
        " scope_conditions = excluded.scope_conditions,"
        " updated_at = excluded.updated_at"
        " WHERE NOT ("
        "   (coverage_cells.status = 'vulnerable' AND excluded.status != 'vulnerable'"
        "     AND excluded.verification NOT IN ('contradicted', 'false_positive'))"
        "   OR (coverage_cells.status = 'not_vulnerable' AND excluded.status NOT IN ('vulnerable', 'not_vulnerable'))"
        " )",
        (
            project_id,
            target_entity_id,
            technique,
            identity_id,
            http_method,
            parameter,
            body.status,
            body.priority,
            body.worker_name,
            body.result_summary,
            body.source_fact_id,
            confidence,
            attempts,
            verification,
            json.dumps(merged_evidence),
            json.dumps(merged_conditions, sort_keys=True),
            now,
            body.priority,
        ),
    )
    return get_coverage_cell(
        conn, project_id, target_entity_id, technique, identity_id, http_method, parameter
    )

def get_system_state(conn: sqlite3.Connection, project_id: str) -> SystemState:
    entities = conn.execute(
        "SELECT * FROM entities WHERE project_id = ? ORDER BY created_at, length(id), id", (project_id,)
    ).fetchall()
    relations = conn.execute(
        "SELECT * FROM entity_relations WHERE project_id = ?"
        " ORDER BY created_at, length(from_entity_id), from_entity_id,"
        " length(to_entity_id), to_entity_id, relation_type",
        (project_id,),
    ).fetchall()
    coverage = conn.execute(
        "SELECT * FROM coverage_cells WHERE project_id = ?"
        " ORDER BY length(target_entity_id), target_entity_id, technique, identity_id,"
        " http_method, parameter",
        (project_id,),
    ).fetchall()
    return SystemState(
        entities=[_entity_from_row(row) for row in entities],
        relations=[
            EntityRelation(
                from_entity_id=row["from_entity_id"],
                to_entity_id=row["to_entity_id"],
                relation_type=row["relation_type"],
                created_at=row["created_at"],
            )
            for row in relations
        ],
        coverage=[_coverage_from_row(row) for row in coverage],
    )


def get_coverage_summary(conn: sqlite3.Connection, project_id: str) -> CoverageSummary:
    counts = dict.fromkeys(COVERAGE_STATUSES, 0)
    rows = conn.execute(
        "SELECT status, COUNT(*) AS n FROM coverage_cells WHERE project_id = ? GROUP BY status",
        (project_id,),
    ).fetchall()
    for row in rows:
        counts[row["status"]] = row["n"]
    return CoverageSummary(total=sum(counts.values()), **counts)


def get_coverage_gaps(conn: sqlite3.Connection, project_id: str, limit: int) -> list[CoverageCell]:
    rows = conn.execute(
        "SELECT * FROM coverage_cells WHERE project_id = ? AND status = 'untested'"
        " ORDER BY priority DESC, updated_at, length(target_entity_id), target_entity_id,"
        " technique, identity_id, http_method, parameter LIMIT ?",
        (project_id, limit),
    ).fetchall()
    return [_coverage_from_row(row) for row in rows]


def get_coverage_basis(conn: sqlite3.Connection, project_id: str) -> CoverageBasis:
    row = conn.execute(
        "SELECT 1 FROM project_inventory WHERE project_id = ?", (project_id,)
    ).fetchone()
    return "inventory" if row is not None else "discovered"


def import_inventory(
    conn: sqlite3.Connection, project_id: str, body: ImportInventoryRequest
) -> ImportInventoryResponse:
    """Seed System State and fine-grained coverage cells from an external attack-surface inventory."""
    entities_created = 0
    cells_to_seed: list[SeedCoverageItem] = []

    def _add(entity_type: str, name: str, attributes: dict[str, Any] | None = None) -> Entity:
        nonlocal entities_created
        entity, created = upsert_entity(
            conn,
            project_id,
            UpsertEntityRequest(
                entity_type=entity_type,  # type: ignore[arg-type]
                name=name,
                attributes=attributes or {},
                confidence=1.0,
                source_fact_id="origin",
            ),
        )
        if created:
            entities_created += 1
        return entity

    module_ids: dict[str, str] = {}
    for mod_name in body.modules:
        if mod_name.strip():
            mod = _add("module", mod_name.strip())
            module_ids[mod.name] = mod.id

    for host in body.hosts:
        if host.strip():
            ent = _add("host", host.strip())
            cells_to_seed.extend(SeedCoverageItem.model_validate(c) for c in coverage_seed(ent.id, "host", 1.0))

    for domain in body.domains:
        if domain.strip():
            ent = _add("domain", domain.strip().lower())
            cells_to_seed.extend(SeedCoverageItem.model_validate(c) for c in coverage_seed(ent.id, "domain", 1.0))

    for network in body.networks:
        if network.strip():
            ent = _add("network", network.strip())
            cells_to_seed.extend(SeedCoverageItem.model_validate(c) for c in coverage_seed(ent.id, "network", 1.0))

    for service in body.services:
        if service.strip():
            ent = _add("service", service.strip())
            cells_to_seed.extend(SeedCoverageItem.model_validate(c) for c in coverage_seed(ent.id, "service", 1.0))

    cred_entities: dict[str, Entity] = {}
    for cred in body.credentials:
        attrs = dict(cred.attributes)
        if cred.role:
            attrs["role"] = cred.role
        ent = _add("credential", cred.name.strip(), attrs)
        if ent.id in cred_entities:
            cred_entities[ent.id] = ent
            continue
        cred_entities[ent.id] = ent
        cells_to_seed.extend(SeedCoverageItem.model_validate(c) for c in coverage_seed(ent.id, "credential", 1.0))

    endpoint_records: dict[str, tuple[Entity, list[str], list[str]]] = {}
    for ep in body.endpoints:
        url = normalize_endpoint_url(ep.url)
        if not url:
            raise HTTPException(422, "inventory endpoint url must not be blank after normalization")
        methods = sorted(
            {
                clean_method
                for m in ep.methods
                if (clean_method := normalize_http_method(m))
            }
        )
        url_params = extract_url_params(ep.url)
        params = sorted(
            {
                normalize_parameter_name(p)
                for p in ep.params
                if normalize_parameter_name(p)
            }
            | set(url_params)
        )
        attrs = _normalize_surface_attributes(dict(ep.attributes))
        attr_methods = attrs.get("methods")
        if isinstance(attr_methods, list):
            methods = sorted(
                set(methods)
                | {
                    clean_method
                    for method in attr_methods
                    if (clean_method := normalize_http_method(str(method)))
                }
            )
        attr_params = attrs.get("params")
        if isinstance(attr_params, list):
            params = sorted(
                set(params)
                | {
                    normalize_parameter_name(str(param))
                    for param in attr_params
                    if normalize_parameter_name(str(param))
                }
            )
        if methods:
            attrs["methods"] = methods
        if params:
            attrs["params"] = params
        if ep.module and ep.module.strip():
            attrs["module"] = strip_markdown_wrappers(ep.module)
        normalized_endpoint_attrs = _normalize_surface_attributes(attrs)
        module_name = normalized_endpoint_attrs.get("module")
        if isinstance(module_name, str) and module_name.strip():
            clean_module_name = module_name.strip()
            if clean_module_name not in module_ids:
                mod = _add("module", clean_module_name)
                module_ids[mod.name] = mod.id
        ent = _add("endpoint", url, attrs)
        ent_methods = ent.attributes.get("methods")
        if isinstance(ent_methods, list):
            methods = sorted(
                set(methods)
                | {
                    clean_method
                    for method in ent_methods
                    if (clean_method := normalize_http_method(str(method)))
                }
            )
        ent_params = ent.attributes.get("params")
        if isinstance(ent_params, list):
            params = sorted(
                set(params)
                | {
                    normalize_parameter_name(str(param))
                    for param in ent_params
                    if normalize_parameter_name(str(param))
                }
            )
        existing_record = endpoint_records.get(ent.id)
        if existing_record is None:
            endpoint_records[ent.id] = (ent, methods, params)
        else:
            _, known_methods, known_params = existing_record
            endpoint_records[ent.id] = (
                ent,
                sorted(set(known_methods) | set(methods)),
                sorted(set(known_params) | set(params)),
            )

    # Include any pre-existing credentials/endpoints so cross-seeding is complete
    existing_state = get_system_state(conn, project_id)
    all_cred_ids = sorted({e.id for e in existing_state.entities if e.entity_type == "credential"})

    for ep_ent, methods, params in endpoint_records.values():
        if is_static_asset(ep_ent.name, ep_ent.attributes):
            cells_to_seed.extend(
                SeedCoverageItem.model_validate(c)
                for c in coverage_seed(ep_ent.id, "endpoint", 1.0)
                if str(c["technique"]) == "web/content_discovery"
            )
            continue
        if methods or params:
            # Fine-grained cells for parameterized/method techniques + base cells for others
            surface = endpoint_surface_seed(ep_ent.id, methods=methods, params=params, identity_id="anonymous")
            cells_to_seed.extend(SeedCoverageItem.model_validate(c) for c in surface)
            covered_techs = {str(c["technique"]) for c in surface}
            for base in coverage_seed(ep_ent.id, "endpoint", 1.0):
                if str(base["technique"]) not in covered_techs:
                    cells_to_seed.append(SeedCoverageItem.model_validate(base))
        else:
            cells_to_seed.extend(SeedCoverageItem.model_validate(c) for c in coverage_seed(ep_ent.id, "endpoint", 1.0))
        for cred_id in all_cred_ids:
            if methods or params:
                surface = endpoint_surface_seed(ep_ent.id, methods=methods, params=params, identity_id=cred_id)
                cells_to_seed.extend(SeedCoverageItem.model_validate(c) for c in surface)
                covered_techs = {str(c["technique"]) for c in surface}
                for base in authenticated_coverage_seed(ep_ent.id, cred_id):
                    if str(base["technique"]) not in covered_techs and base["http_method"] == "" and base["parameter"] == "":
                        cells_to_seed.append(SeedCoverageItem.model_validate(base))
            else:
                cells_to_seed.extend(
                    SeedCoverageItem.model_validate(c) for c in authenticated_coverage_seed(ep_ent.id, cred_id)
                )

    # Also cross-seed any newly imported credentials onto pre-existing endpoints
    new_ep_ids = set(endpoint_records)
    for ep in existing_state.entities:
        if ep.entity_type != "endpoint" or ep.id in new_ep_ids or is_static_asset(ep.name, ep.attributes):
            continue
        ep_methods = ep.attributes.get("methods") if isinstance(ep.attributes.get("methods"), list) else None
        ep_params = ep.attributes.get("params") if isinstance(ep.attributes.get("params"), list) else None
        for cred in cred_entities.values():
            cells_to_seed.extend(
                SeedCoverageItem.model_validate(c)
                for c in authenticated_coverage_seed(ep.id, cred.id, methods=ep_methods, params=ep_params)
            )

    seeded = seed_coverage(conn, project_id, cells_to_seed) if cells_to_seed else []
    summary_meta = {
        "modules": len(module_ids),
        "endpoints": len(endpoint_records),
        "credentials": len(cred_entities),
    }
    conn.execute(
        "INSERT INTO project_inventory (project_id, imported_at, summary) VALUES (?, ?, ?)"
        " ON CONFLICT (project_id) DO UPDATE SET imported_at = excluded.imported_at,"
        " summary = excluded.summary",
        (project_id, utcnow(), json.dumps(summary_meta, sort_keys=True)),
    )
    return ImportInventoryResponse(
        entities_created=entities_created,
        cells_seeded=len(seeded),
        coverage_basis="inventory",
    )


def store_observation(
    conn: sqlite3.Connection,
    project_id: str,
    worker_name: str,
    intent_id: str | None,
    raw_text: str,
) -> Observation:
    observation_id = _next_scoped_id(conn, "observation", "o", project_id)
    conn.execute(
        "INSERT INTO observations (id, project_id, worker_name, intent_id, raw_text, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (observation_id, project_id, worker_name, intent_id, raw_text, utcnow()),
    )
    return get_observation_or_404(conn, project_id, observation_id)


def get_observation_or_404(
    conn: sqlite3.Connection, project_id: str, observation_id: str
) -> Observation:
    row = conn.execute(
        "SELECT * FROM observations WHERE project_id = ? AND id = ?",
        (project_id, observation_id),
    ).fetchone()
    if row is None:
        raise HTTPException(404, f"Observation {observation_id} not found")
    return _observation_from_row(row)


def mark_observation_processed(
    conn: sqlite3.Connection,
    project_id: str,
    observation_id: str,
    structured: dict[str, Any],
    innovations: list[dict[str, Any]],
) -> Observation:
    get_observation_or_404(conn, project_id, observation_id)
    conn.execute(
        "UPDATE observations SET structured = ?, innovations = ?, processed_at = ?"
        " WHERE project_id = ? AND id = ?",
        (json.dumps(structured), json.dumps(innovations), utcnow(), project_id, observation_id),
    )
    return get_observation_or_404(conn, project_id, observation_id)


def get_policy(conn: sqlite3.Connection, project_id: str) -> ProjectPolicy:
    row = conn.execute(
        "SELECT policy, version, updated_at FROM project_policies WHERE project_id = ?",
        (project_id,),
    ).fetchone()
    if row is None:
        return ProjectPolicy(policy=EngagementPolicy(), version=1)
    return ProjectPolicy(
        policy=EngagementPolicy.model_validate_json(row["policy"]),
        version=int(row["version"] or 1),
        updated_at=row["updated_at"],
    )


def put_policy(
    conn: sqlite3.Connection,
    project_id: str,
    policy: EngagementPolicy,
    *,
    author: str = "human",
    note: str = "",
) -> ProjectPolicy:
    row = conn.execute(
        "SELECT version FROM project_policies WHERE project_id = ?", (project_id,)
    ).fetchone()
    current_version = int(row["version"]) if row is not None and row["version"] else 0
    new_version = current_version + 1
    now = utcnow()
    conn.execute(
        "INSERT INTO project_policies (project_id, policy, version, updated_at)"
        " VALUES (?, ?, ?, ?)"
        " ON CONFLICT (project_id) DO UPDATE SET policy = excluded.policy,"
        " version = excluded.version, updated_at = excluded.updated_at",
        (project_id, policy.model_dump_json(), new_version, now),
    )
    conn.execute(
        "INSERT OR REPLACE INTO policy_history"
        " (project_id, version, policy, author, note, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (project_id, new_version, policy.model_dump_json(), author, note, now),
    )
    return get_policy(conn, project_id)


def list_policy_history(conn: sqlite3.Connection, project_id: str) -> list[PolicyVersionRecord]:
    rows = conn.execute(
        "SELECT version, policy, author, note, created_at FROM policy_history"
        " WHERE project_id = ? ORDER BY version DESC",
        (project_id,),
    ).fetchall()
    return [
        PolicyVersionRecord(
            version=int(row["version"]),
            policy=EngagementPolicy.model_validate_json(row["policy"]),
            author=row["author"] or "human",
            note=row["note"] or "",
            created_at=row["created_at"],
        )
        for row in rows
    ]


def store_evidence(
    conn: sqlite3.Connection,
    project_id: str,
    body: StoreEvidenceRequest,
) -> EvidenceArtifact:
    evidence_id = _next_scoped_id(conn, "evidence", "ev", project_id)
    target_entity_id = body.target_entity_id
    if target_entity_id:
        try:
            target_entity_id = get_entity_or_404(conn, project_id, target_entity_id).id
        except HTTPException:
            target_entity_id = None
    elif body.target_name:
        row = conn.execute(
            "SELECT id FROM entities WHERE project_id = ? AND name = ?"
            " ORDER BY length(id), id LIMIT 1",
            (project_id, body.target_name),
        ).fetchone()
        if row is None and body.target_name.strip().endswith("/"):
            row = conn.execute(
                "SELECT id FROM entities WHERE project_id = ? AND name = ?"
                " ORDER BY length(id), id LIMIT 1",
                (project_id, body.target_name.strip().rstrip("/")),
            ).fetchone()
        if row is not None:
            target_entity_id = row["id"]
    created_at = utcnow()
    conn.execute(
        "INSERT INTO evidence_artifacts"
        " (id, project_id, observation_id, fact_id, worker_name, kind, target_entity_id,"
        " target_name, technique, identity_id, http_method, parameter, verdict, request,"
        " response, summary, content_hash, tool, metadata, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            evidence_id,
            project_id,
            body.observation_id,
            body.fact_id,
            body.worker_name,
            body.kind or "http",
            target_entity_id,
            body.target_name,
            body.technique,
            body.identity_id,
            body.http_method,
            body.parameter,
            body.verdict,
            json.dumps(body.request, sort_keys=True),
            json.dumps(body.response, sort_keys=True),
            body.summary,
            body.content_hash,
            body.tool,
            json.dumps(body.metadata, sort_keys=True),
            created_at,
        ),
    )
    return get_evidence_or_404(conn, project_id, evidence_id)


def get_evidence_or_404(
    conn: sqlite3.Connection, project_id: str, evidence_id: str
) -> EvidenceArtifact:
    row = conn.execute(
        "SELECT * FROM evidence_artifacts WHERE project_id = ? AND id = ?",
        (project_id, evidence_id),
    ).fetchone()
    if row is None:
        raise HTTPException(404, f"Evidence {evidence_id} not found")
    return _evidence_from_row(row)


def list_evidence(
    conn: sqlite3.Connection,
    project_id: str,
    *,
    limit: int = 100,
    target_entity_id: str | None = None,
    technique: str | None = None,
) -> list[EvidenceArtifact]:
    sql = "SELECT * FROM evidence_artifacts WHERE project_id = ?"
    params: list[Any] = [project_id]
    if target_entity_id:
        sql += " AND target_entity_id = ?"
        params.append(target_entity_id)
    if technique:
        sql += " AND technique = ?"
        params.append(technique)
    sql += " ORDER BY created_at DESC, length(id) DESC, id DESC LIMIT ?"
    params.append(limit)
    return [_evidence_from_row(row) for row in conn.execute(sql, params).fetchall()]


def get_coverage_frontier(
    conn: sqlite3.Connection, project_id: str, policy: EngagementPolicy | None = None
) -> CoverageFrontier:
    state = get_system_state(conn, project_id)
    if policy is None:
        policy = get_policy(conn, project_id).policy
    return build_coverage_frontier(state, policy)


def _elapsed_seconds_since(created_at: str | None) -> float:
    if not created_at:
        return 0.0
    try:
        parsed = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return max(0.0, (datetime.now(timezone.utc) - parsed).total_seconds())


def get_budget_summary(
    conn: sqlite3.Connection, project_id: str, policy: EngagementPolicy | None = None
) -> BudgetSummary:
    if policy is None:
        policy = get_policy(conn, project_id).policy
    probes_used = 0
    tool_calls = 0
    tokens_used = 0
    prompt_tokens = 0
    completion_tokens = 0
    worker_runs = 0
    recorded_wall_ms = 0
    usage_row = conn.execute(
        "SELECT * FROM project_usage WHERE project_id = ?", (project_id,)
    ).fetchone()
    if usage_row is not None:
        prompt_tokens = int(usage_row["prompt_tokens"] or 0)
        completion_tokens = int(usage_row["completion_tokens"] or 0)
        tokens_used = int(usage_row["tokens_used"] or 0)
        tool_calls = int(usage_row["tool_calls"] or 0)
        worker_runs = int(usage_row["worker_runs"] or 0)
        recorded_wall_ms = int(usage_row["wall_ms"] or 0)
    if not tool_calls:
        evidence_rows = conn.execute(
            "SELECT COUNT(*) AS n FROM evidence_artifacts WHERE project_id = ?",
            (project_id,),
        ).fetchone()
        if evidence_rows is not None:
            tool_calls = int(evidence_rows["n"] or 0)
    coverage_rows = conn.execute(
        "SELECT attempts FROM coverage_cells WHERE project_id = ?", (project_id,)
    ).fetchall()
    for row in coverage_rows:
        try:
            probes_used += int(row["attempts"] or 0)
        except (KeyError, TypeError, ValueError):
            probes_used += 0
    project_row = conn.execute(
        "SELECT created_at FROM projects WHERE id = ?", (project_id,)
    ).fetchone()
    elapsed = _elapsed_seconds_since(project_row["created_at"] if project_row else None)
    remaining_probes = (
        max(0, policy.max_probes - probes_used) if policy.max_probes is not None else None
    )
    remaining_wall = (
        max(0.0, float(policy.max_wall_seconds) - elapsed)
        if policy.max_wall_seconds is not None
        else None
    )
    if tokens_used == 0 and (prompt_tokens or completion_tokens):
        tokens_used = prompt_tokens + completion_tokens
    remaining_tokens = (
        max(0, policy.max_tokens - tokens_used) if policy.max_tokens is not None else None
    )
    exhausted = False
    exhaustion_reason: str | None = None
    if policy.max_probes is not None and probes_used >= policy.max_probes:
        exhausted = True
        exhaustion_reason = "probe budget exhausted"
    elif policy.max_wall_seconds is not None and elapsed >= policy.max_wall_seconds:
        exhausted = True
        exhaustion_reason = "wall-clock budget exhausted"
    elif policy.max_tokens is not None and tokens_used >= policy.max_tokens:
        exhausted = True
        exhaustion_reason = "token budget exhausted"
    return BudgetSummary(
        mode=policy.mode,
        probes_used=probes_used,
        max_probes=policy.max_probes,
        remaining_probes=remaining_probes,
        elapsed_seconds=round(elapsed, 3),
        max_wall_seconds=policy.max_wall_seconds,
        remaining_wall_seconds=round(remaining_wall, 3) if remaining_wall is not None else None,
        tokens_used=tokens_used,
        max_tokens=policy.max_tokens,
        remaining_tokens=remaining_tokens,
        tool_calls=tool_calls,
        exhausted=exhausted,
        exhaustion_reason=exhaustion_reason,
    )


def record_usage(
    conn: sqlite3.Connection, project_id: str, body: RecordUsageRequest
) -> BudgetSummary:
    prompt_tokens = int(body.prompt_tokens or 0)
    completion_tokens = int(body.completion_tokens or 0)
    total_tokens = body.tokens_used
    if total_tokens is None:
        total_tokens = prompt_tokens + completion_tokens
    total_tokens = int(total_tokens or 0)
    tool_calls = int(body.tool_calls or 0)
    worker_runs = int(body.worker_runs or 0)
    wall_ms = int(body.wall_ms or 0)
    now = utcnow()
    conn.execute(
        "INSERT INTO project_usage"
        " (project_id, prompt_tokens, completion_tokens, tokens_used, tool_calls,"
        " worker_runs, wall_ms, updated_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT (project_id) DO UPDATE SET"
        " prompt_tokens = project_usage.prompt_tokens + excluded.prompt_tokens,"
        " completion_tokens = project_usage.completion_tokens + excluded.completion_tokens,"
        " tokens_used = project_usage.tokens_used + excluded.tokens_used,"
        " tool_calls = project_usage.tool_calls + excluded.tool_calls,"
        " worker_runs = project_usage.worker_runs + excluded.worker_runs,"
        " wall_ms = project_usage.wall_ms + excluded.wall_ms,"
        " updated_at = excluded.updated_at",
        (
            project_id,
            prompt_tokens,
            completion_tokens,
            total_tokens,
            tool_calls,
            worker_runs,
            wall_ms,
            now,
        ),
    )
    return get_budget_summary(conn, project_id)


def get_evaluation_report(
    conn: sqlite3.Connection,
    project_id: str,
    policy: EngagementPolicy | None = None,
    summary: CoverageSummary | None = None,
) -> EvaluationReport:
    if policy is None:
        policy = get_policy(conn, project_id).policy
    state = get_system_state(conn, project_id)
    if summary is None:
        summary = get_coverage_summary(conn, project_id)
    frontier = build_coverage_frontier(state, policy)
    budget = get_budget_summary(conn, project_id, policy)
    return evaluate_frontier(frontier, summary, budget, policy)


def get_supervisor_report(
    conn: sqlite3.Connection,
    project_id: str,
    policy: EngagementPolicy | None = None,
    *,
    policy_version: int | None = None,
) -> SupervisorReport:
    project_policy = get_policy(conn, project_id)
    if policy is None:
        policy = project_policy.policy
    state = get_system_state(conn, project_id)
    summary = get_coverage_summary(conn, project_id)
    frontier = build_coverage_frontier(state, policy)
    budget = get_budget_summary(conn, project_id, policy)
    evaluation = evaluate_frontier(frontier, summary, budget, policy)
    return build_supervisor_report(
        state,
        policy,
        frontier,
        budget,
        evaluation,
        policy_version=policy_version if policy_version is not None else project_policy.version,
    )


def recent_observations(conn: sqlite3.Connection, project_id: str, limit: int) -> list[Observation]:
    rows = conn.execute(
        "SELECT * FROM observations WHERE project_id = ?"
        " ORDER BY created_at DESC, length(id) DESC, id DESC LIMIT ?",
        (project_id, limit),
    ).fetchall()
    return [_observation_from_row(row) for row in rows]
