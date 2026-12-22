from __future__ import annotations

import json
from typing import Any

from cairn.dispatcher.observer.extractor import clean_edge_wrapped_token
from cairn.dispatcher.output_parser import (
    COMPACT_TECHNIQUE_SIGNAL_KEYS,
    extract_json_object,
    load_json_tolerant,
)


def parse_json_output(stdout: str) -> dict[str, Any]:
    return extract_json_object(stdout)


def _accepted_flag(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        cleaned = clean_edge_wrapped_token(value).lower()
        if cleaned in ("true", "yes", "1"):
            return True
        if cleaned in ("false", "no", "0"):
            return False
    return None


def _unwrap_wrapped_payload(payload: dict[str, Any]) -> tuple[bool | None, dict[str, Any] | None]:
    accepted = _accepted_flag(payload.get("accepted"))
    accepted_from_alias = False
    if accepted is None:
        for alias in ("ok", "success"):
            if alias in payload:
                alias_flag = _accepted_flag(payload.get(alias))
                if alias_flag is not None:
                    accepted = alias_flag
                    accepted_from_alias = True
                    break
    if accepted is False:
        return False, None
    if accepted is True:
        for key in ("data", "result", "response", "output", "payload"):
            candidate = payload.get(key)
            if isinstance(candidate, str):
                stripped_candidate = candidate.lstrip("\ufeff").strip()
                if stripped_candidate.startswith("{"):
                    try:
                        candidate = load_json_tolerant(stripped_candidate)
                    except json.JSONDecodeError:
                        candidate = None
            if isinstance(candidate, dict):
                return True, candidate
        if accepted_from_alias:
            return None, None
        raise ValueError("data must be an object")
    return None, None


def _is_dict(value: Any) -> bool:
    return isinstance(value, dict)


def _looks_like_reason_data(payload: dict[str, Any]) -> bool:
    if not isinstance(payload, dict):
        return False
    keys = set(payload)
    if keys == {"complete"}:
        complete = payload["complete"]
        return isinstance(complete, dict) and "from" in complete and "description" in complete
    if keys == {"intents"}:
        return isinstance(payload["intents"], list)
    if keys == {"intent"}:
        intent = payload["intent"]
        return isinstance(intent, dict) and "from" in intent and "description" in intent
    return False


def _looks_like_bootstrap_execute_data(payload: dict[str, Any]) -> bool:
    if not isinstance(payload, dict) or set(payload) != {"fact", "complete"}:
        return False
    return _is_dict(payload.get("fact")) and _is_dict(payload.get("complete"))


def _looks_like_bootstrap_conclude_data(payload: dict[str, Any]) -> bool:
    if not isinstance(payload, dict):
        return False
    keys = set(payload)
    if keys not in ({"fact"}, {"fact", "complete"}):
        return False
    return _is_dict(payload.get("fact"))


def _looks_like_explore_data(payload: dict[str, Any]) -> bool:
    return isinstance(payload, dict) and set(payload) == {"description"}


def validate_reason_payload(
    payload: dict[str, Any], open_intents_empty: bool, max_intents: int,
) -> tuple[str, dict[str, Any] | list[dict[str, Any]] | None]:
    accepted, data = _unwrap_wrapped_payload(payload)
    if accepted is False:
        return "rejected", None
    if accepted is None:
        if not _looks_like_reason_data(payload):
            raise ValueError("accepted must be true or false")
        data = payload
    if not isinstance(data, dict):
        raise ValueError("accepted must be true or false")
    complete = data.get("complete")
    intents = data.get("intents")
    # backward compat: accept singular "intent" key from LLMs
    if intents is None:
        singular = data.get("intent")
        if isinstance(singular, dict):
            intents = [singular]
    if complete is not None:
        if intents is not None:
            raise ValueError("complete and intents cannot coexist")
        if not isinstance(complete, dict) or "from" not in complete or "description" not in complete:
            raise ValueError("invalid complete payload")
        return "complete", complete
    if intents is not None:
        if not isinstance(intents, list):
            raise ValueError("intents must be an array")
        for i, intent in enumerate(intents):
            if not isinstance(intent, dict) or "from" not in intent or "description" not in intent:
                raise ValueError(f"invalid intent at index {i}")
        if not intents and open_intents_empty:
            raise ValueError("intents must not be empty when open_intents is empty")
        intents = intents[:max_intents]
        if not intents:
            return "noop", None
        return "intents", intents
    if open_intents_empty:
        raise ValueError("intents is required when open_intents is empty")
    return "noop", None


def validate_bootstrap_execute_payload(payload: dict[str, Any]) -> tuple[str, dict[str, str] | None]:
    accepted, data = _unwrap_wrapped_payload(payload)
    if accepted is False:
        return "rejected", None
    if accepted is None:
        if not _looks_like_bootstrap_execute_data(payload):
            raise ValueError("accepted must be true or false")
        data = payload
    if not isinstance(data, dict):
        raise ValueError("accepted must be true or false")

    fact = data.get("fact")
    if not isinstance(fact, dict):
        raise ValueError("fact is required")
    fact_description = fact.get("description")
    if not isinstance(fact_description, str) or not fact_description.strip():
        raise ValueError("fact.description is required")

    result = {"fact_description": fact_description.strip()}
    complete = data.get("complete")
    if complete is None:
        raise ValueError("complete is required")
    if not isinstance(complete, dict):
        raise ValueError("complete must be an object")
    complete_description = complete.get("description")
    if not isinstance(complete_description, str) or not complete_description.strip():
        raise ValueError("complete.description is required")
    result["complete_description"] = complete_description.strip()
    return "complete", result


def validate_bootstrap_conclude_payload(payload: dict[str, Any]) -> tuple[str, str | None]:
    accepted, data = _unwrap_wrapped_payload(payload)
    if accepted is False:
        return "rejected", None
    if accepted is None:
        if not _looks_like_bootstrap_conclude_data(payload):
            raise ValueError("accepted must be true or false")
        data = payload
    if not isinstance(data, dict):
        raise ValueError("accepted must be true or false")
    extra_keys = set(data) - {"fact", "complete"}
    if extra_keys:
        raise ValueError("unexpected keys in conclude payload")
    fact = data.get("fact")
    if not isinstance(fact, dict):
        raise ValueError("fact is required")
    fact_description = fact.get("description")
    if not isinstance(fact_description, str) or not fact_description.strip():
        raise ValueError("fact.description is required")
    return "fact", fact_description.strip()


def validate_explore_payload(payload: dict[str, Any]) -> tuple[str, str | None]:
    accepted, data = _unwrap_wrapped_payload(payload)
    if accepted is False:
        return "rejected", None
    if accepted is None:
        if not _looks_like_explore_data(payload):
            raise ValueError("accepted must be true or false")
        data = payload
    if not isinstance(data, dict):
        raise ValueError("accepted must be true or false")
    description = data.get("description")
    if not isinstance(description, str) or not description.strip():
        raise ValueError("description is required")
    return "fact", description.strip()


PROBE_STRUCTURED_KEYS = frozenset(
    {
        "techniques_applied",
        "techniquesApplied",
        "techniques",
        "technique_results",
        "technique_result",
        "techniqueResult",
        "entities",
        "entity",
        "hosts",
        "domains",
        "networks",
        "services",
        "endpoints",
        "urls",
        "ips",
        "credentials",
        "modules",
        "relations",
        "relationships",
        "edges",
        "follow_up_suggestions",
        "followUpSuggestions",
        "follow_ups",
        "followUps",
        "followups",
        "follow_up",
        "suggested_actions",
        "suggestedActions",
        "next_steps",
        "nextSteps",
        "next_actions",
        "nextActions",
        "recommendations",
    }
)


def _probe_description(data: dict[str, Any]) -> str | None:
    for key in ("description", "summary", "message"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def validate_probe_payload(payload: dict[str, Any]) -> tuple[str, str | None]:
    """Accept a wrapped probe result, or an unwrapped one carrying description plus findings."""
    accepted, data = _unwrap_wrapped_payload(payload)
    if accepted is False:
        return "rejected", None
    if accepted is None:
        compact_value = (
            payload.get("technique")
            or payload.get("technique_id")
            or payload.get("techniqueId")
        )
        has_compact_technique = isinstance(compact_value, (str, dict)) and (
            bool(COMPACT_TECHNIQUE_SIGNAL_KEYS & set(payload))
            or (
                isinstance(compact_value, dict)
                and bool(COMPACT_TECHNIQUE_SIGNAL_KEYS & set(compact_value))
            )
        )
        if _probe_description(payload) is None or not (
            PROBE_STRUCTURED_KEYS & set(payload) or has_compact_technique
        ):
            raise ValueError("accepted must be true or false")
        data = payload
    assert data is not None
    description = _probe_description(data)
    if description is None:
        raise ValueError("description is required")
    return "fact", description
