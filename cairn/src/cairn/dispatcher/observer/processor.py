from __future__ import annotations

import logging
from dataclasses import dataclass, field

from cairn.dispatcher.controller.techniques import (
    authenticated_coverage_seed,
    chaining_seed,
    coverage_seed,
    endpoint_surface_seed,
)
from cairn.dispatcher.observer.extractor import (
    EntityKey,
    ExtractedObservation,
    endpoint_canonical_key,
    extract_observation,
    is_static_asset,
)
from cairn.dispatcher.observer.innovator import Innovation, detect_innovations
from cairn.dispatcher.protocol.client import CairnClient

LOG = logging.getLogger(__name__)


@dataclass(slots=True)
class ObservationResult:
    observation_id: str
    extracted: ExtractedObservation
    innovations: list[Innovation]
    suppressed: list[str]
    new_entity_ids: list[str] = field(default_factory=list)


def process_worker_output(
    client: CairnClient,
    project_id: str,
    worker_name: str,
    raw_text: str,
    *,
    intent_id: str | None = None,
    fact_id: str | None = None,
    default_target_id: str | None = None,
    default_identity_id: str = "anonymous",
    default_http_method: str = "",
    default_parameter: str = "",
) -> ObservationResult:
    """Run the Observer: store raw output, extract, keep innovations, update System State."""
    observation = client.store_observation(project_id, worker_name, intent_id, raw_text)
    extracted = extract_observation(raw_text)
    state = client.get_system_state(project_id)
    report = detect_innovations(
        extracted,
        state,
        default_target_id=default_target_id,
        default_identity_id=default_identity_id,
        default_http_method=default_http_method,
        default_parameter=default_parameter,
    )
    ids_by_key: dict[EntityKey, str] = {(e.entity_type, e.name): e.id for e in state.entities}
    for entity in state.entities:
        if entity.entity_type == "endpoint":
            ids_by_key.setdefault(
                (entity.entity_type, endpoint_canonical_key(entity.name)), entity.id
            )

    result = ObservationResult(observation.id, extracted, report.innovations, report.suppressed)
    from_exploit = any(technique.technique.startswith("exploit/") for technique in extracted.techniques)
    from_finding = from_exploit or any(technique.result == "vulnerable" for technique in extracted.techniques)
    for innovation in report.innovations:
        _apply(
            client,
            project_id,
            worker_name,
            fact_id,
            innovation,
            ids_by_key,
            result,
            from_exploit=from_exploit,
            from_finding=from_finding,
        )

    structured = extracted.to_dict()
    structured["suppressed"] = report.suppressed
    client.mark_observation_processed(
        project_id, observation.id, structured, [i.to_dict() for i in report.innovations]
    )
    LOG.info(
        "observer processed project=%s observation=%s innovations=%s suppressed=%s new_entities=%s",
        project_id,
        observation.id,
        len(report.innovations),
        len(report.suppressed),
        len(result.new_entity_ids),
    )
    return result


def _lookup_entity_id(
    ids_by_key: dict[EntityKey, str], key: EntityKey
) -> str | None:
    entity_id = ids_by_key.get(key)
    if entity_id is None and key[0] == "endpoint":
        entity_id = ids_by_key.get((key[0], endpoint_canonical_key(key[1])))
    return entity_id


def _apply(
    client: CairnClient,
    project_id: str,
    worker_name: str,
    fact_id: str | None,
    innovation: Innovation,
    ids_by_key: dict[EntityKey, str],
    result: ObservationResult,
    *,
    from_exploit: bool = False,
    from_finding: bool = False,
) -> None:
    if innovation.kind in ("new_entity", "attribute_update"):
        assert innovation.entity_key is not None
        entity_type, name = innovation.entity_key
        confidence = float(innovation.details["confidence"])
        attributes = dict(innovation.details["attributes"])
        if innovation.kind == "new_entity" and entity_type in ("endpoint", "service") and from_finding:
            attributes.setdefault("discovery_source", "exploit" if from_exploit else "finding")
        entity, created = client.upsert_entity(
            project_id,
            entity_type,
            name,
            attributes,
            confidence=confidence,
            source_fact_id=fact_id,
        )
        ids_by_key[innovation.entity_key] = entity.id
        innovation.entity_id = entity.id
        if created:
            result.new_entity_ids.append(entity.id)
            if entity_type == "endpoint":
                methods = entity.attributes.get("methods") if isinstance(entity.attributes.get("methods"), list) else None
                params = entity.attributes.get("params") if isinstance(entity.attributes.get("params"), list) else None
                if is_static_asset(entity.name, entity.attributes):
                    # Static assets are not meaningful targets for injection/authz/credential
                    # probes; only allow content discovery (e.g. links embedded in JS).
                    seed = [
                        c for c in coverage_seed(entity.id, entity_type, confidence)
                        if str(c["technique"]) == "web/content_discovery"
                    ]
                else:
                    surface = endpoint_surface_seed(
                        entity.id, methods=methods, params=params, identity_id="anonymous", confidence=confidence
                    )
                    covered_techs = {str(c["technique"]) for c in surface}
                    seed = [
                        c for c in coverage_seed(entity.id, entity_type, confidence)
                        if str(c["technique"]) not in covered_techs
                    ]
                    seed.extend(surface)
                    latest = client.get_system_state(project_id)
                    for other in latest.entities:
                        if other.entity_type == "credential":
                            seed.extend(
                                authenticated_coverage_seed(
                                    entity.id, other.id, confidence, methods=methods, params=params
                                )
                            )
            elif entity_type == "credential":
                seed = coverage_seed(entity.id, entity_type, confidence)
                latest = client.get_system_state(project_id)
                for other in latest.entities:
                    if other.entity_type == "endpoint" and not is_static_asset(other.name, other.attributes):
                        ep_methods = other.attributes.get("methods") if isinstance(other.attributes.get("methods"), list) else None
                        ep_params = other.attributes.get("params") if isinstance(other.attributes.get("params"), list) else None
                        seed.extend(
                            authenticated_coverage_seed(
                                other.id, entity.id, confidence, methods=ep_methods, params=ep_params
                            )
                        )
            else:
                seed = coverage_seed(entity.id, entity_type, confidence)
            if seed:
                client.seed_coverage(project_id, seed)
        elif entity_type == "endpoint":
            methods = entity.attributes.get("methods") if isinstance(entity.attributes.get("methods"), list) else None
            params = entity.attributes.get("params") if isinstance(entity.attributes.get("params"), list) else None
            changed_attributes = innovation.details.get("attributes") or {}
            content_metadata_changed = any(
                str(key).lower()
                in {
                    "content_type",
                    "content-type",
                    "mime_type",
                    "mime-type",
                    "headers",
                    "response_headers",
                    "response",
                }
                for key in changed_attributes
            )
            if (
                methods or params or content_metadata_changed
            ) and not is_static_asset(entity.name, entity.attributes):
                latest = client.get_system_state(project_id)
                surface = endpoint_surface_seed(
                    entity.id, methods=methods, params=params, identity_id="anonymous", confidence=entity.confidence
                )
                covered_techs = {str(c["technique"]) for c in surface}
                seed = [
                    c
                    for c in coverage_seed(entity.id, entity_type, entity.confidence)
                    if str(c["technique"]) not in covered_techs
                ]
                seed.extend(surface)
                for other in latest.entities:
                    if other.entity_type == "credential":
                        seed.extend(
                            authenticated_coverage_seed(
                                entity.id,
                                other.id,
                                entity.confidence,
                                methods=methods,
                                params=params,
                            )
                        )
                if seed:
                    client.seed_coverage(project_id, seed)
        return
    if innovation.kind == "new_relation":
        source = _lookup_entity_id(ids_by_key, tuple(innovation.details["from"]))
        target = _lookup_entity_id(ids_by_key, tuple(innovation.details["to"]))
        if source is None or target is None:
            LOG.warning(
                "observer relation endpoint lookup failed project=%s relation=%s",
                project_id,
                innovation.details,
            )
            return
        client.create_relation(project_id, source, target, innovation.details["relation_type"])
        return
    entity_id = innovation.entity_id
    if entity_id is None:
        assert innovation.entity_key is not None
        entity_id = _lookup_entity_id(ids_by_key, innovation.entity_key)
        if entity_id is None:
            LOG.warning(
                "observer coverage endpoint lookup failed project=%s key=%s",
                project_id,
                innovation.entity_key,
            )
            return
        innovation.entity_id = entity_id
    identity_id = str(innovation.details.get("identity_id") or "anonymous")
    http_method = str(innovation.details.get("http_method") or "")
    parameter = str(innovation.details.get("parameter") or "")
    client.update_coverage(
        project_id,
        entity_id,
        innovation.details["technique"],
        innovation.details["status"],
        identity_id=identity_id,
        http_method=http_method,
        parameter=parameter,
        worker_name=worker_name,
        result_summary=innovation.details["details"] or None,
        source_fact_id=fact_id,
    )
    if innovation.kind == "new_vulnerability":
        follow_ons = chaining_seed(
            entity_id,
            innovation.details["technique"],
            identity_id=identity_id,
            http_method=http_method,
            parameter=parameter,
        )
        if follow_ons:
            client.seed_coverage(project_id, follow_ons)

