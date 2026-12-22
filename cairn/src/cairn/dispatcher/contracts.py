from __future__ import annotations

import json
import re
from typing import Any

from cairn.dispatcher.observer.extractor import coerce_accepted_flag, extract_description
from cairn.dispatcher.output_parser import (
    COMPACT_TECHNIQUE_SIGNAL_KEYS,
    PROBE_STRUCTURED_KEYS,
    extract_json_object,
    load_json_tolerant,
)


def parse_json_output(stdout: str) -> dict[str, Any]:
    return extract_json_object(stdout)


def _wrapper_candidate(payload: dict[str, Any], key: str) -> dict[str, Any] | None:
    candidate = payload.get(key)
    if isinstance(candidate, str):
        stripped_candidate = candidate.lstrip("\ufeff").strip()
        if stripped_candidate.startswith("{"):
            try:
                candidate = load_json_tolerant(stripped_candidate)
            except json.JSONDecodeError:
                candidate = None
    return candidate if isinstance(candidate, dict) else None


def _looks_like_probe_data(candidate: dict[str, Any]) -> bool:
    compact_value = (
        candidate.get("technique")
        or candidate.get("technique_id")
        or candidate.get("techniqueId")
    )
    has_compact_technique = isinstance(compact_value, (str, dict)) and (
        bool(COMPACT_TECHNIQUE_SIGNAL_KEYS & set(candidate))
        or (
            isinstance(compact_value, dict)
            and bool(COMPACT_TECHNIQUE_SIGNAL_KEYS & set(compact_value))
        )
    )
    return bool(PROBE_STRUCTURED_KEYS & set(candidate) or has_compact_technique)


def _unwrap_wrapped_payload(payload: dict[str, Any]) -> tuple[bool | None, dict[str, Any] | None]:
    accepted = coerce_accepted_flag(payload.get("accepted"))
    accepted_from_alias = False
    if accepted is None:
        for alias in ("ok", "success"):
            if alias in payload:
                alias_flag = coerce_accepted_flag(payload.get(alias))
                if alias_flag is not None:
                    accepted = alias_flag
                    accepted_from_alias = True
                    break
    if accepted is False:
        return False, None
    for key in (
        "data",
        "result",
        "response",
        "output",
        "payload",
        "finding",
        "observation",
    ):
        candidate = _wrapper_candidate(payload, key)
        if candidate is None:
            continue
        if accepted is True:
            return True, candidate
        if _looks_like_probe_data(candidate):
            return None, candidate
    if accepted is True:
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
    if not isinstance(payload, dict):
        return False
    if not {"fact", "complete"}.issubset(payload):
        return False
    return _is_dict(payload.get("fact")) and _is_dict(payload.get("complete"))


def _balanced_json_slice(text: str, start: int) -> str | None:
    if start >= len(text) or text[start] not in "[{":
        return None
    pairs = {"{": "}", "[": "]"}
    stack: list[str] = []
    in_string = False
    escaped = False
    index = start
    while index < len(text):
        char = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
        elif char in pairs:
            stack.append(pairs[char])
        elif char in ("}", "]"):
            if not stack or stack[-1] != char:
                return None
            stack.pop()
            if not stack:
                return text[start : index + 1]
        index += 1
    return None


def recover_bootstrap_structured_fields(text: str) -> dict[str, Any]:
    """Salvage structured arrays from slightly malformed bootstrap JSON text."""
    if not isinstance(text, str) or not text.strip():
        return {}
    recovered: dict[str, Any] = {}
    for key in (
        "techniques_applied",
        "techniquesApplied",
        "entities",
        "relations",
        "evidence",
        "artifacts",
        "follow_up_suggestions",
        "followUps",
    ):
        key_match = re.search(rf"""(?is)["']?{re.escape(key)}["']?\s*:\s*""", text)
        if key_match is None:
            continue
        start = key_match.end()
        while start < len(text) and text[start].isspace():
            start += 1
        if start >= len(text) or text[start] not in "[{":
            continue
        slice_text = _balanced_json_slice(text, start)
        if slice_text is None:
            continue
        try:
            parsed = load_json_tolerant(slice_text)
        except (json.JSONDecodeError, ValueError):
            continue
        if not isinstance(parsed, (list, dict)):
            continue
        canonical_key = {
            "techniquesApplied": "techniques_applied",
            "followUps": "follow_up_suggestions",
        }.get(key, key)
        recovered[canonical_key] = parsed
    return recovered


def recover_bootstrap_descriptions(
    text: str, *, require_complete: bool = True
) -> tuple[str, str | None] | None:
    """Recover fact/complete descriptions from slightly malformed bootstrap JSON text."""
    if not isinstance(text, str) or not text.strip():
        return None

    def _description_for(name: str) -> str | None:
        key_match = re.search(
            rf"""(?is)["']?{name}["']?\s*:\s*\{{""",
            text,
        )
        if key_match is None:
            return None
        tail = text[key_match.end() : key_match.end() + 200_000]
        description_match = re.search(
            r"""(?is)["']?(?:description|summary|details|detail|message)["']?\s*:\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""",
            tail,
        )
        if description_match is None:
            return None
        literal = description_match.group(1)
        value: Any = None
        try:
            value = json.loads(literal)
        except json.JSONDecodeError:
            try:
                value = load_json_tolerant(literal)
            except (json.JSONDecodeError, ValueError):
                return None
        if isinstance(value, str) and value.strip():
            return value.strip()
        return None

    fact_description = _description_for("fact")
    complete_description = _description_for("complete")
    if require_complete:
        if fact_description and complete_description:
            return fact_description, complete_description
        return None
    if fact_description or complete_description:
        return fact_description or "", complete_description
    return None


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
    if not isinstance(data, dict):
        raise ValueError("accepted must be true or false")

    fact = data.get("fact")
    if not isinstance(fact, dict):
        raise ValueError("fact is required")
    fact_description = extract_description(fact)
    if not fact_description:
        raise ValueError("fact.description is required")

    result = {"fact_description": fact_description}
    complete = data.get("complete")
    if complete is None:
        raise ValueError("complete is required")
    if not isinstance(complete, dict):
        raise ValueError("complete must be an object")
    complete_description = extract_description(complete)
    if not complete_description:
        raise ValueError("complete.description is required")
    result["complete_description"] = complete_description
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
    fact = data.get("fact")
    if not isinstance(fact, dict):
        raise ValueError("fact is required")
    fact_description = extract_description(fact)
    if not fact_description:
        raise ValueError("fact.description is required")
    return "fact", fact_description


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
    description = extract_description(data)
    if not description:
        raise ValueError("description is required")
    return "fact", description


def validate_probe_payload(payload: dict[str, Any]) -> tuple[str, str | None]:
    """Accept a wrapped probe result, or an unwrapped one carrying description plus findings."""
    accepted, data = _unwrap_wrapped_payload(payload)
    if accepted is False:
        return "rejected", None
    if accepted is None:
        if data is None:
            data = payload
        if not extract_description(data) or not _looks_like_probe_data(data):
            raise ValueError("accepted must be true or false")
    assert data is not None
    description = extract_description(data)
    if not description:
        raise ValueError("description is required")
    return "fact", description
