from __future__ import annotations

import json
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
    normalize_endpoint_url,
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
    stored_evidence: list[tuple[object, str]] = []
    deduped_evidence: dict[str, object] = {}
    for evidence in extracted.evidence:
        fingerprint = evidence.content_hash or json.dumps(
            {"request": evidence.request, "response": evidence.response},
            sort_keys=True,
            default=str,
        )
        existing = deduped_evidence.get(fingerprint)
        if existing is None:
            deduped_evidence[fingerprint] = evidence
            continue
        for field_name in (
            "kind",
            "summary",
            "tool",
            "verdict",
            "target_entity_id",
            "target_name",
            "technique",
            "identity_id",
            "http_method",
            "parameter",
            "content_hash",
        ):
            if not getattr(existing, field_name, None) and getattr(evidence, field_name, None):
                setattr(existing, field_name, getattr(evidence, field_name))
        if isinstance(existing.metadata, dict) and isinstance(evidence.metadata, dict):
            existing.metadata = {**existing.metadata, **evidence.metadata}
        if len(str(evidence.summary or "")) > len(str(existing.summary or "")):
            existing.summary = evidence.summary
    for evidence in deduped_evidence.values():
        payload = {
            "observation_id": observation.id,
            "fact_id": fact_id,
            "worker_name": worker_name,
            "kind": evidence.kind,
            "target_entity_id": evidence.target_entity_id or default_target_id,
            "target_name": evidence.target_name,
            "technique": evidence.technique,
            "identity_id": evidence.identity_id or default_identity_id,
            "http_method": evidence.http_method or default_http_method,
            "parameter": evidence.parameter or default_parameter,
            "verdict": evidence.verdict,
            "request": evidence.request,
            "response": evidence.response,
            "summary": evidence.summary,
            "content_hash": evidence.content_hash,
            "tool": evidence.tool,
            "metadata": evidence.metadata,
        }
        try:
            stored = client.store_evidence(project_id, payload)
            stored_evidence.append((evidence, stored.id))
        except Exception:
            LOG.warning(
                "observer evidence store failed project=%s observation=%s",
                project_id,
                observation.id,
                exc_info=True,
            )
    if stored_evidence:
        usage_recorder = getattr(client, "record_usage", None)
        if callable(usage_recorder):
            try:
                usage_recorder(project_id, tool_calls=len(stored_evidence))
            except Exception:
                LOG.debug(
                    "observer usage tool_calls record failed project=%s observation=%s",
                    project_id,
                    observation.id,
                    exc_info=True,
                )
    names_by_id = {entity.id: entity.name for entity in state.entities}
    from_exploit = any(technique.technique.startswith("exploit/") for technique in extracted.techniques)
    from_finding = from_exploit or any(technique.result == "vulnerable" for technique in extracted.techniques)
    for innovation in report.innovations:
        evidence_ids: list[str] = []
        if innovation.kind in ("coverage_update", "new_vulnerability"):
            technique = innovation.details.get("technique")
            identity_id = innovation.details.get("identity_id")
            http_method = innovation.details.get("http_method")
            parameter = innovation.details.get("parameter")
            target_ids: set[str] = set()
            if innovation.entity_id:
                target_ids.add(str(innovation.entity_id))
            target_name = ""
            if innovation.entity_key is not None:
                target_name = str(innovation.entity_key[1])
            if innovation.entity_id and innovation.entity_id in names_by_id:
                target_name = names_by_id[innovation.entity_id]
            scored_evidence: list[tuple[int, str]] = []
            for evidence, evidence_id in stored_evidence:
                score = _evidence_match_score(
                    evidence,
                    technique=technique,
                    identity_id=identity_id,
                    http_method=http_method,
                    parameter=parameter,
                    target_name=target_name,
                    target_ids=target_ids,
                )
                if score > 0:
                    scored_evidence.append((score, evidence_id))
            if scored_evidence:
                best_score = max(score for score, _ in scored_evidence)
                evidence_ids = [
                    evidence_id
                    for score, evidence_id in scored_evidence
                    if score == best_score
                ]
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
            evidence_ids=evidence_ids,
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


def _canonical_scope_url(value: object) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = value.strip()
    if not cleaned.startswith(("http://", "https://", "/")):
        return ""
    return endpoint_canonical_key(normalize_endpoint_url(cleaned))


def _evidence_match_score(
    evidence: object,
    *,
    technique: object,
    identity_id: object,
    http_method: object,
    parameter: object,
    target_name: str,
    target_ids: set[str],
) -> int:
    evidence_technique = getattr(evidence, "technique", None)
    if evidence_technique and evidence_technique != technique:
        return 0
    evidence_identity = getattr(evidence, "identity_id", None)
    if evidence_identity and identity_id:
        if str(evidence_identity).casefold() == "anonymous" and str(identity_id).casefold() != "anonymous":
            return 0
        if str(evidence_identity).casefold() != str(identity_id).casefold():
            return 0
    evidence_method = getattr(evidence, "http_method", "")
    if evidence_method and http_method and evidence_method != http_method:
        return 0
    evidence_parameter = getattr(evidence, "parameter", "")
    if evidence_parameter and parameter and evidence_parameter != parameter:
        return 0
    base_score = 0
    if evidence_technique and evidence_technique == technique:
        base_score += 4
    target_entity_id = getattr(evidence, "target_entity_id", None)
    if target_entity_id and str(target_entity_id) in target_ids:
        base_score += 3
    evidence_target_name = getattr(evidence, "target_name", None)
    canonical_target = _canonical_scope_url(target_name)
    if evidence_target_name and canonical_target:
        if _canonical_scope_url(evidence_target_name) == canonical_target:
            base_score += 3
    request_payload = getattr(evidence, "request", None)
    if isinstance(request_payload, dict):
        request_url = request_payload.get("url") or request_payload.get("path")
        if request_url and canonical_target and _canonical_scope_url(request_url) == canonical_target:
            base_score += 2
    if base_score == 0:
        return 0
    score = base_score
    if evidence_method and evidence_method == http_method:
        score += 1
    if evidence_parameter and evidence_parameter == parameter:
        score += 1
    if evidence_identity and identity_id and str(evidence_identity).casefold() == str(identity_id).casefold():
        score += 1
    return score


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
    evidence_ids: list[str] | None = None,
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
    matched_evidence_ids = list(evidence_ids or [])
    verification = innovation.details.get("verification") or "unverified"
    if matched_evidence_ids and verification in ("unverified", "claimed"):
        verification = "supported"
    confidence = None
    if innovation.details.get("status") in ("vulnerable", "not_vulnerable"):
        confidence = 0.85 if matched_evidence_ids else 0.5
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
        confidence=confidence,
        verification=verification,
        evidence_ids=matched_evidence_ids or None,
        scope_conditions=innovation.details.get("scope_conditions") or None,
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

