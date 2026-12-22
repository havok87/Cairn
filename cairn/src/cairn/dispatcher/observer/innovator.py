from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from cairn.dispatcher.observer.extractor import (
    EntityKey,
    EntityObservation,
    ExtractedObservation,
    RelationObservation,
    TechniqueResult,
    clean_edge_wrapped_token,
    clean_surface_token,
    credential_username_aliases,
    endpoint_canonical_key,
    strip_markdown_wrappers,
)
from cairn.server.state_models import SystemState

MIN_ENTITY_CONFIDENCE = 0.3
CLEARABLE_ATTRIBUTE_FIELDS = frozenset({
    "module",
    "role",
    "username",
    "content_type",
    "content-type",
    "mime_type",
    "mime-type",
    "verified",
})


def _is_clear_marker(attr_key: str, attr_value: object) -> bool:
    if attr_key not in CLEARABLE_ATTRIBUTE_FIELDS:
        return False
    return attr_value is None or (
        isinstance(attr_value, str)
        and not clean_edge_wrapped_token(attr_value).strip()
    )


def _has_valid_clearable_value(attr_key: str, attr_value: object) -> bool:
    if attr_key == "verified":
        return isinstance(attr_value, (bool, str)) and (
            not isinstance(attr_value, str)
            or bool(clean_edge_wrapped_token(attr_value).strip())
        )
    return isinstance(attr_value, str) and bool(
        clean_edge_wrapped_token(attr_value).strip()
    )


def _merge_header_maps(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = dict(existing)
    for header_name, header_value in incoming.items():
        clean_name = clean_surface_token(str(header_name))
        if not clean_name:
            continue
        clean_value = header_value.strip() if isinstance(header_value, str) else header_value
        if clean_value is None:
            continue
        lowered = clean_name.lower()
        for existing_name in list(merged):
            if str(existing_name).strip().lower() == lowered:
                merged.pop(existing_name)
        merged[clean_name] = clean_value
    return merged


@dataclass(slots=True)
class Innovation:
    kind: str
    entity_key: EntityKey | None = None
    entity_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class InnovationReport:
    innovations: list[Innovation] = field(default_factory=list)
    suppressed: list[str] = field(default_factory=list)


def detect_innovations(
    extracted: ExtractedObservation,
    state: SystemState,
    *,
    default_target_id: str | None = None,
    default_identity_id: str = "anonymous",
    default_http_method: str = "",
    default_parameter: str = "",
) -> InnovationReport:
    """Keep only what changes the state estimate.

    Repeats of known entities, attributes and relations are dropped. Coverage results are
    monotonic: a negative or failed result never overrides a recorded vulnerability, and an
    error never overrides a conclusive result.
    """
    report = InnovationReport()
    ids_by_key = {(e.entity_type, e.name): e.id for e in state.entities}
    keys_by_id = {e.id: (e.entity_type, e.name) for e in state.entities}
    attributes_by_key = {(e.entity_type, e.name): e.attributes for e in state.entities}
    for entity in state.entities:
        if entity.entity_type != "endpoint":
            continue
        alias_key = (entity.entity_type, endpoint_canonical_key(entity.name))
        ids_by_key.setdefault(alias_key, entity.id)
        attributes_by_key.setdefault(alias_key, entity.attributes)
    entity_ids = {e.id for e in state.entities}
    credential_ids_by_id_folded: dict[str, str] = {}
    credential_ids_by_name: dict[str, str] = {}
    credential_ids_by_name_folded: dict[str, str] = {}
    credential_ids_by_username: dict[str, str] = {}
    credential_ids_by_username_folded: dict[str, str] = {}
    ambiguous: dict[str, set[str]] = {
        "name": set(),
        "name_folded": set(),
        "username": set(),
        "username_folded": set(),
    }

    def _register(key_kind: str, key: str, entity_id: str) -> None:
        mapping = {
            "name": credential_ids_by_name,
            "name_folded": credential_ids_by_name_folded,
            "username": credential_ids_by_username,
            "username_folded": credential_ids_by_username_folded,
        }[key_kind]
        if key in mapping:
            ambiguous[key_kind].add(key)
        else:
            mapping[key] = entity_id

    for entity in state.entities:
        if entity.entity_type != "credential":
            continue
        credential_ids_by_id_folded[entity.id.casefold()] = entity.id
        clean_name = clean_surface_token(entity.name)
        _register("name", clean_name, entity.id)
        _register("name_folded", clean_name.casefold(), entity.id)
        for clean_username in credential_username_aliases(
            entity.name, entity.attributes
        ):
            _register("username", clean_username, entity.id)
            _register("username_folded", clean_username.casefold(), entity.id)
    for key_kind, values in ambiguous.items():
        mapping = {
            "name": credential_ids_by_name,
            "name_folded": credential_ids_by_name_folded,
            "username": credential_ids_by_username,
            "username_folded": credential_ids_by_username_folded,
        }[key_kind]
        for key in values:
            mapping.pop(key, None)

    observed_keys = _detect_entities(extracted.entities, ids_by_key, attributes_by_key, report)
    observed_aliases = _observed_endpoint_aliases(observed_keys)
    _detect_relations(
        extracted.relations,
        state,
        ids_by_key,
        observed_keys,
        observed_aliases,
        report,
    )
    status_by_cell: dict[tuple[object, str, str, str, str], str] = {
        (c.target_entity_id, c.technique, c.identity_id, c.http_method, c.parameter): c.status
        for c in state.coverage
    }
    for result in extracted.techniques:
        target = _resolve_target(
            result,
            ids_by_key,
            keys_by_id,
            observed_keys,
            observed_aliases,
            default_target_id,
        )
        if target is None:
            report.suppressed.append(f"technique {result.technique}: unresolved target")
            continue
        identity_id = result.identity_id or default_identity_id
        if identity_id.casefold() == "anonymous":
            identity_id = "anonymous"
        elif identity_id not in entity_ids:
            folded_identity = identity_id.casefold()
            identity_id = (
                credential_ids_by_id_folded.get(folded_identity)
                or credential_ids_by_name.get(identity_id)
                or credential_ids_by_username.get(identity_id)
                or credential_ids_by_name_folded.get(folded_identity)
                or credential_ids_by_username_folded.get(folded_identity)
                or identity_id
            )
        http_method = result.http_method if result.http_method is not None else default_http_method
        parameter = result.parameter if result.parameter is not None else default_parameter
        _detect_coverage(result, target, identity_id, http_method, parameter, status_by_cell, report)
    return report


def _detect_entities(
    entities: list[EntityObservation],
    ids_by_key: dict[EntityKey, str],
    attributes_by_key: dict[EntityKey, dict[str, Any]],
    report: InnovationReport,
) -> set[EntityKey]:
    merged: dict[EntityKey, EntityObservation] = {}
    for entity in entities:
        if entity.confidence < MIN_ENTITY_CONFIDENCE:
            report.suppressed.append(f"entity {entity.key}: confidence {entity.confidence}")
            continue
        existing = merged.get(entity.key)
        if existing is None:
            merged[entity.key] = EntityObservation(
                entity.entity_type, entity.name, dict(entity.attributes), entity.confidence
            )
        else:
            for attr_key, attr_value in entity.attributes.items():
                if (
                    attr_key in ("methods", "params")
                    and isinstance(attr_value, list)
                    and isinstance(existing.attributes.get(attr_key), list)
                ):
                    existing.attributes[attr_key] = sorted(
                        {
                            strip_markdown_wrappers(item)
                            for item in [*existing.attributes[attr_key], *attr_value]
                            if isinstance(item, str) and item.strip()
                        }
                    )
                elif (
                    attr_key in ("headers", "response_headers")
                    and isinstance(attr_value, dict)
                    and isinstance(existing.attributes.get(attr_key), dict)
                ):
                    existing.attributes[attr_key] = _merge_header_maps(
                        existing.attributes[attr_key], attr_value
                    )
                elif (
                    attr_key == "response"
                    and isinstance(attr_value, dict)
                    and isinstance(existing.attributes.get(attr_key), dict)
                ):
                    merged_response = dict(existing.attributes[attr_key])
                    for subkey, subvalue in attr_value.items():
                        if (
                            subkey in ("headers", "response_headers")
                            and isinstance(subvalue, dict)
                            and isinstance(merged_response.get(subkey), dict)
                        ):
                            merged_response[subkey] = _merge_header_maps(
                                merged_response[subkey], subvalue
                            )
                        elif subkey in CLEARABLE_ATTRIBUTE_FIELDS:
                            if not _has_valid_clearable_value(subkey, merged_response.get(subkey)):
                                merged_response[subkey] = subvalue
                        else:
                            merged_response[subkey] = subvalue
                    existing.attributes[attr_key] = merged_response
                elif attr_key in CLEARABLE_ATTRIBUTE_FIELDS:
                    if not _has_valid_clearable_value(
                        attr_key, existing.attributes.get(attr_key)
                    ):
                        existing.attributes[attr_key] = attr_value
                else:
                    existing.attributes[attr_key] = attr_value
            existing.confidence = max(existing.confidence, entity.confidence)

    for key, entity in merged.items():
        lookup_key: EntityKey | None = key if key in attributes_by_key else None
        if lookup_key is None and key[0] == "endpoint":
            canonical = ("endpoint", endpoint_canonical_key(key[1]))
            if canonical in attributes_by_key:
                lookup_key = canonical
        known_attributes = attributes_by_key[lookup_key] if lookup_key is not None else None
        details = {"attributes": entity.attributes, "confidence": entity.confidence}
        if known_attributes is None:
            report.innovations.append(Innovation("new_entity", key, None, details))
            continue
        diff = {
            k: v
            for k, v in entity.attributes.items()
            if not (
                k not in known_attributes and _is_clear_marker(k, v)
            )
            and known_attributes.get(k) != v
        }
        if diff:
            details["attributes"] = diff
            report.innovations.append(
                Innovation("attribute_update", key, ids_by_key[lookup_key], details)
            )
    return set(merged)


def _observed_endpoint_aliases(
    observed_keys: set[EntityKey],
) -> dict[EntityKey, EntityKey]:
    aliases: dict[EntityKey, EntityKey] = {}
    for key in observed_keys:
        if key[0] == "endpoint":
            aliases.setdefault(("endpoint", endpoint_canonical_key(key[1])), key)
    return aliases


def _match_entity_key(
    key: EntityKey,
    ids_by_key: dict[EntityKey, str],
    observed_keys: set[EntityKey],
    observed_aliases: dict[EntityKey, EntityKey],
) -> EntityKey | None:
    if key in observed_keys or key in ids_by_key:
        return key
    if key[0] == "endpoint":
        canonical = ("endpoint", endpoint_canonical_key(key[1]))
        if canonical in observed_aliases:
            return observed_aliases[canonical]
        if canonical in ids_by_key:
            return canonical
    return None


def _detect_relations(
    relations: list[RelationObservation],
    state: SystemState,
    ids_by_key: dict[EntityKey, str],
    observed_keys: set[EntityKey],
    observed_aliases: dict[EntityKey, EntityKey],
    report: InnovationReport,
) -> None:
    existing = {(r.from_entity_id, r.to_entity_id, r.relation_type) for r in state.relations}
    seen: set[tuple[EntityKey, EntityKey, str]] = set()
    for relation in relations:
        source = _match_entity_key(
            relation.source, ids_by_key, observed_keys, observed_aliases
        )
        target = _match_entity_key(
            relation.target, ids_by_key, observed_keys, observed_aliases
        )
        signature = (relation.source, relation.target, relation.relation_type)
        if source is None or target is None:
            report.suppressed.append(f"relation {signature}: endpoint entity unknown")
            continue
        matched_signature = (source, target, relation.relation_type)
        if matched_signature in seen:
            continue
        seen.add(matched_signature)
        source_id = ids_by_key.get(source)
        target_id = ids_by_key.get(target)
        if (source_id, target_id, relation.relation_type) in existing:
            continue
        report.innovations.append(
            Innovation(
                "new_relation",
                details={
                    "from": list(source),
                    "to": list(target),
                    "relation_type": relation.relation_type,
                },
            )
        )


def _resolve_target(
    result: TechniqueResult,
    ids_by_key: dict[EntityKey, str],
    keys_by_id: dict[str, EntityKey],
    observed_keys: set[EntityKey],
    observed_aliases: dict[EntityKey, EntityKey],
    default_target_id: str | None,
) -> tuple[EntityKey, str | None] | None:
    if result.target_id is not None and result.target_id in keys_by_id:
        return keys_by_id[result.target_id], result.target_id
    if result.target_id is not None:
        raw_target = result.target_id.casefold()
        folded_id_matches = [
            (key, entity_id)
            for entity_id, key in keys_by_id.items()
            if entity_id.casefold() == raw_target
        ]
        if len(folded_id_matches) == 1:
            return folded_id_matches[0]
        raw_canonical = endpoint_canonical_key(result.target_id).casefold()

        def name_matches(key: EntityKey) -> bool:
            if key[1].casefold() == raw_target:
                return True
            return (
                key[0] == "endpoint"
                and endpoint_canonical_key(key[1]).casefold() == raw_canonical
            )

        key_matches = [
            (key, entity_id)
            for entity_id, key in keys_by_id.items()
            if name_matches(key)
        ]
        if len(key_matches) == 1:
            return key_matches[0]
        observed_matches = [
            (key, ids_by_key.get(key)) for key in observed_keys if name_matches(key)
        ]
        if len(observed_matches) == 1:
            return observed_matches[0]
    if result.target_key is not None:
        matched = _match_entity_key(
            result.target_key, ids_by_key, observed_keys, observed_aliases
        )
        if matched is not None:
            return matched, ids_by_key.get(matched)
    if default_target_id is not None and default_target_id in keys_by_id:
        return keys_by_id[default_target_id], default_target_id
    return None


def _detect_coverage(
    result: TechniqueResult,
    target: tuple[EntityKey, str | None],
    identity_id: str,
    http_method: str,
    parameter: str,
    status_by_cell: dict[tuple[object, str, str, str, str], str],
    report: InnovationReport,
) -> None:
    key, entity_id = target
    cell_target: object = entity_id if entity_id else key
    previous = status_by_cell.get(
        (cell_target, result.technique, identity_id, http_method, parameter)
    )
    scope_parts = [identity_id]
    if http_method:
        scope_parts.append(http_method)
    if parameter:
        scope_parts.append(f"param={parameter}")
    label = f"technique {result.technique} on {key} ({', '.join(scope_parts)})"
    status = result.result
    verification = result.verification or ""
    downgraded_discovery = False
    details = result.details
    if result.technique == "web/content_discovery" and status == "vulnerable":
        status = "not_vulnerable"
        downgraded_discovery = True
        verification = "unverified"
        note = "Content discovery reports coverage/surface, not a vulnerability verdict."
        details = f"{details} [{note}]" if details else note
        report.suppressed.append(
            f"{label}: content_discovery vulnerable claim downgraded to not_vulnerable"
        )
    verified_correction = verification in ("contradicted", "false_positive")
    if previous == "vulnerable":
        if status != "vulnerable":
            if not (verified_correction and status == "not_vulnerable"):
                report.suppressed.append(f"{label}: {status} does not override vulnerable")
                return
    if previous == "not_vulnerable" and status != "vulnerable":
        if status == "error":
            report.suppressed.append(f"{label}: error does not override not_vulnerable")
        return
    if not verification:
        verification = "claimed" if status == "vulnerable" else "unverified"
    kind = "new_vulnerability" if status == "vulnerable" else "coverage_update"
    innovation_details: dict[str, object] = {
        "technique": result.technique,
        "identity_id": identity_id,
        "http_method": http_method,
        "parameter": parameter,
        "status": status,
        "details": details,
        "verification": verification,
        "scope_conditions": dict(result.scope_conditions or {}),
    }
    if downgraded_discovery:
        innovation_details["downgraded_from"] = "vulnerable"
    if verified_correction and previous == "vulnerable":
        innovation_details["downgraded_from"] = "vulnerable"
    report.innovations.append(
        Innovation(
            kind,
            key,
            entity_id,
            innovation_details,
        )
    )
    status_by_cell[(cell_target, result.technique, identity_id, http_method, parameter)] = (
        status
    )
