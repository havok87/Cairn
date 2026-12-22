from __future__ import annotations

import json
import re
from importlib import resources
from typing import Any

from cairn.dispatcher.observer.extractor import clean_surface_token, credential_username_aliases
from cairn.server.state_models import (
    BudgetSummary,
    CoverageFrontier,
    CoverageSummary,
    EngagementPolicy,
    Entity,
    SystemState,
)

MAX_PROBE_HINTS = 25
MAX_HINT_CHARS = 1000
MAX_TARGET_RESULTS = 25
MAX_RESULT_SUMMARY_CHARS = 400
MAX_RELATED_ENTITIES = 50
MAX_PROMPT_CREDENTIALS = 50
MAX_PROMPT_ATTRIBUTE_CHARS = 2000
MAX_PROMPT_ATTRIBUTE_ITEMS = 50


def load_prompt(group: str, name: str) -> str:
    return resources.files("cairn.dispatcher.prompts").joinpath(group).joinpath(name).read_text(encoding="utf-8")


def render_prompt(template: str, replacements: dict[str, str]) -> str:
    if not replacements:
        return template
    pattern = re.compile(
        r"\{(?:" + "|".join(re.escape(key) for key in sorted(replacements)) + r")\}"
    )
    return pattern.sub(lambda match: replacements[match.group(0)[1:-1]], template)


def format_fact_ids(fact_ids: list[str]) -> str:
    return format_json_block(fact_ids)


def format_open_intents(intents: list[dict[str, Any]]) -> str:
    return format_json_block(intents)


def format_hints(hints: list[dict[str, Any]]) -> str:
    return format_json_block(hints)


def format_json_block(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2)


def _truncate_text(value: str | None, limit: int = MAX_RESULT_SUMMARY_CHARS) -> str | None:
    if value is None or len(value) <= limit:
        return value
    return value[: limit - 1].rstrip() + "\u2026"


def normalize_hints(hints: list[str], *, limit: int = MAX_PROBE_HINTS) -> list[str]:
    """Trim, deduplicate and cap hints so prompt and planner see the same bounded guidance."""
    clean_hints: list[str] = []
    seen_hints: set[str] = set()
    for item in hints:
        if not isinstance(item, str):
            continue
        hint = _truncate_text(item.lstrip("\ufeff").strip(), MAX_HINT_CHARS)
        key = hint.casefold()
        if not hint or key in seen_hints:
            continue
        seen_hints.add(key)
        clean_hints.append(hint)
        if len(clean_hints) >= limit:
            break
    return clean_hints


def _bound_prompt_attributes(value: Any, *, depth: int = 0) -> Any:
    """Bound large nested attribute values so prompts stay compact."""
    if isinstance(value, str):
        return _truncate_text(value, MAX_PROMPT_ATTRIBUTE_CHARS)
    if depth >= 3:
        return value
    if isinstance(value, dict):
        bounded: dict[str, Any] = {}
        for key, item in list(value.items())[:MAX_PROMPT_ATTRIBUTE_ITEMS]:
            bounded[str(key)] = _bound_prompt_attributes(item, depth=depth + 1)
        return bounded
    if isinstance(value, list):
        return [
            _bound_prompt_attributes(item, depth=depth + 1)
            for item in value[:MAX_PROMPT_ATTRIBUTE_ITEMS]
        ]
    return value


def probe_prompt_replacements(
    target: Entity,
    technique: str,
    guidance: str,
    state: SystemState,
    *,
    identity_id: str = "anonymous",
    http_method: str = "",
    parameter: str = "",
    hints: list[str] | None = None,
    origin: str = "",
    goal: str = "",
    policy: EngagementPolicy | None = None,
    summary: CoverageSummary | None = None,
    frontier: CoverageFrontier | None = None,
    budget: BudgetSummary | None = None,
) -> dict[str, str]:
    """Prompt context for one probe: target, scope, neighbours, credentials, and prior coverage."""
    neighbour_ids: dict[str, str] = {}
    for relation in state.relations:
        if relation.from_entity_id == target.id:
            neighbour_id = relation.to_entity_id
            label = relation.relation_type
        elif relation.to_entity_id == target.id:
            neighbour_id = relation.from_entity_id
            label = f"{relation.relation_type} (inverse)"
        else:
            continue
        existing_label = neighbour_ids.get(neighbour_id)
        if existing_label is None or (
            existing_label.startswith("discovered_from")
            and not label.startswith("discovered_from")
        ):
            neighbour_ids[neighbour_id] = label
    neighbours = [
        {
            "id": e.id,
            "type": e.entity_type,
            "name": e.name,
            "relation": neighbour_ids[e.id],
            "attributes": _bound_prompt_attributes(e.attributes),
        }
        for e in state.entities
        if e.id in neighbour_ids
    ]
    if len(neighbours) > MAX_RELATED_ENTITIES:
        neighbours.sort(
            key=lambda item: 1 if str(item["relation"]).startswith("discovered_from") else 0
        )
    neighbours = neighbours[:MAX_RELATED_ENTITIES]
    credential_entities = [e for e in state.entities if e.entity_type == "credential"]
    if len(credential_entities) > MAX_PROMPT_CREDENTIALS:
        verified = [
            e for e in credential_entities if e.attributes.get("verified") is not False
        ]
        unverified = [
            e for e in credential_entities if e.attributes.get("verified") is False
        ]
        credential_entities = (verified + unverified)[:MAX_PROMPT_CREDENTIALS]
    credentials = [
        {
            "id": e.id,
            "name": e.name,
            "attributes": _bound_prompt_attributes(e.attributes),
        }
        for e in credential_entities
    ]
    active_identity: dict[str, Any] = {"id": identity_id}
    if identity_id.casefold() != "anonymous":
        folded_identity = identity_id.casefold()
        cred = next((e for e in state.entities if e.id == identity_id), None)
        if cred is None:
            matches = [
                e
                for e in state.entities
                if e.entity_type == "credential"
                and (
                    clean_surface_token(e.name).casefold() == folded_identity
                    or any(
                        alias.casefold() == folded_identity
                        for alias in credential_username_aliases(
                            e.name, e.attributes
                        )
                    )
                )
            ]
            if len(matches) == 1:
                cred = matches[0]
        if cred is not None:
            active_identity = {
                "id": cred.id,
                "name": cred.name,
                "attributes": _bound_prompt_attributes(cred.attributes),
            }
    target_cells = [
        c
        for c in state.coverage
        if c.target_entity_id == target.id
        and not (
            c.technique == technique
            and c.identity_id == identity_id
            and c.http_method == http_method
            and c.parameter == parameter
        )
        and c.status != "untested"
    ]
    if len(target_cells) > MAX_TARGET_RESULTS:
        important = sorted(
            (
                (cell, index)
                for index, cell in enumerate(target_cells)
                if cell.status in ("vulnerable", "error")
            ),
            key=lambda item: (
                item[0].status == "vulnerable",
                item[0].updated_at,
                item[1],
            ),
            reverse=True,
        )
        important_ids = {
            id(cell)
            for cell, _ in important[:MAX_TARGET_RESULTS]
        }
        remaining = sorted(
            (
                (cell, index)
                for index, cell in enumerate(target_cells)
                if id(cell) not in important_ids
            ),
            key=lambda item: (item[0].updated_at, item[1]),
            reverse=True,
        )
        keep_ids = important_ids | {
            id(cell)
            for cell, _ in remaining[: max(0, MAX_TARGET_RESULTS - len(important_ids))]
        }
        target_cells = [c for c in target_cells if id(c) in keep_ids]
    tested = [
        {
            "technique": c.technique,
            "identity_id": c.identity_id,
            "http_method": c.http_method,
            "parameter": c.parameter,
            "status": c.status,
            "details": _truncate_text(c.result_summary),
        }
        for c in target_cells
    ]
    target_view = {"id": target.id, "type": target.entity_type, "name": target.name}
    target_text = format_json_block(
        {**target_view, "attributes": _bound_prompt_attributes(target.attributes)}
    )
    clean_hints = normalize_hints(hints or [])
    known = format_json_block(
        {
            "active_identity": active_identity,
            "active_scope": {
                "identity_id": identity_id,
                "http_method": http_method,
                "parameter": parameter,
            },
            "origin": origin,
            "goal": goal,
            "policy": policy.model_dump() if policy is not None else None,
            "coverage_summary": summary.model_dump() if summary is not None else None,
            "frontier": frontier.model_dump() if frontier is not None else None,
            "budget": budget.model_dump() if budget is not None else None,
            "hints": clean_hints,
            "known_credentials": credentials,
            "related_entities": neighbours,
            "results_on_target": tested,
        }
    )
    return {
        "target_json": json.dumps(target_view, ensure_ascii=False),
        "target": target_text,
        "technique": technique,
        "guidance": guidance,
        "known_state": known,
    }
