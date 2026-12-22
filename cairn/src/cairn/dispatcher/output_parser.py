from __future__ import annotations

import json
import re
from typing import Any


FENCED_BLOCK_RE = re.compile(
    r"(?P<fence>`{3,}|~{3,})(?:[ \t]*json)?[ \t]*\r?\n?(.*?)(?P=fence)",
    re.IGNORECASE | re.DOTALL,
)


STRONG_CONTRACT_HINT_KEYS = frozenset(
    {
        "accepted",
        "fact",
        "complete",
        "intent",
        "intents",
        "entities",
        "relations",
        "techniques_applied",
        "follow_up_suggestions",
        "follow_ups",
        "follow_up",
        "next_steps",
    }
)
WEAK_CONTRACT_HINT_KEYS = frozenset({"data", "description"})


def extract_json_object(text: str) -> dict[str, Any]:
    decoder = json.JSONDecoder()
    seen: set[str] = set()

    for candidate in _candidate_segments(text):
        segment = candidate.strip()
        if not segment or segment in seen:
            continue
        seen.add(segment)

        try:
            parsed = json.loads(segment)
        except json.JSONDecodeError:
            pass
        else:
            if isinstance(parsed, dict):
                return parsed

        first_dict: dict[str, Any] | None = None
        first_weak_contract: dict[str, Any] | None = None
        skip_until = 0
        for start in _object_start_positions(segment):
            if start < skip_until:
                continue
            try:
                parsed, end = decoder.raw_decode(segment[start:])
            except json.JSONDecodeError:
                continue
            if not isinstance(parsed, dict):
                continue
            skip_until = start + end
            keys = set(parsed)
            if keys & STRONG_CONTRACT_HINT_KEYS:
                return parsed
            if keys & WEAK_CONTRACT_HINT_KEYS and first_weak_contract is None:
                first_weak_contract = parsed
            if first_dict is None:
                first_dict = parsed
        if first_weak_contract is not None:
            return first_weak_contract
        if first_dict is not None:
            return first_dict

    raise ValueError("no JSON object found in output")


def _candidate_segments(text: str) -> list[str]:
    segments = [match.group(2).strip() for match in FENCED_BLOCK_RE.finditer(text)]
    segments.reverse()
    segments.append(text.strip())
    return segments


def _object_start_positions(text: str) -> list[int]:
    return [index for index, char in enumerate(text) if char == "{"]
