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
        "techniques_applied",
        "techniquesApplied",
        "techniques",
        "technique_results",
        "technique_result",
        "techniqueResult",
        "follow_up_suggestions",
        "followUpSuggestions",
        "follow_ups",
        "followUps",
        "follow_up",
        "next_steps",
        "nextSteps",
        "next_actions",
        "nextActions",
        "recommendations",
    }
)
WEAK_CONTRACT_HINT_KEYS = frozenset({"data", "description", "summary", "message"})
COMPACT_TECHNIQUE_SIGNAL_KEYS = frozenset({
    "result",
    "status",
    "outcome",
    "verdict",
    "vulnerable",
    "is_vulnerable",
    "isVulnerable",
    "exploited",
    "confirmed",
})


def extract_json_object(text: str, *, _depth: int = 0) -> dict[str, Any]:
    text = text.lstrip("\ufeff")
    decoder = json.JSONDecoder()
    seen: set[str] = set()
    stripped_text = text.strip()
    if _depth < 3 and stripped_text.startswith('"'):
        try:
            decoded = json.loads(stripped_text)
        except json.JSONDecodeError:
            decoded = None
        if (
            isinstance(decoded, str)
            and decoded.strip()
            and decoded.strip() != stripped_text
        ):
            return extract_json_object(decoded, _depth=_depth + 1)
    weak_candidate: dict[str, Any] | None = None
    fallback_candidate: dict[str, Any] | None = None

    for candidate in _candidate_segments(text):
        segment = candidate.lstrip("\ufeff").strip()
        if not segment or segment in seen:
            continue
        seen.add(segment)
        if _depth < 3 and segment.startswith('"'):
            try:
                decoded_segment = json.loads(segment)
            except json.JSONDecodeError:
                decoded_segment = None
            if (
                isinstance(decoded_segment, str)
                and decoded_segment.strip()
                and decoded_segment.strip() != segment
            ):
                try:
                    return extract_json_object(decoded_segment, _depth=_depth + 1)
                except ValueError:
                    pass

        segment_strong: dict[str, Any] | None = None
        segment_weak: dict[str, Any] | None = None
        segment_fallback: dict[str, Any] | None = None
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
            keys = set(parsed)
            if segment_fallback is None:
                segment_fallback = parsed
            compact_value = (
                parsed.get("technique")
                or parsed.get("technique_id")
                or parsed.get("techniqueId")
            )
            has_compact_technique = isinstance(compact_value, (str, dict)) and (
                bool(keys & COMPACT_TECHNIQUE_SIGNAL_KEYS)
                or (
                    isinstance(compact_value, dict)
                    and bool(set(compact_value) & COMPACT_TECHNIQUE_SIGNAL_KEYS)
                )
            )
            if keys & STRONG_CONTRACT_HINT_KEYS or has_compact_technique:
                skip_until = start + end
                segment_strong = parsed
            elif keys & WEAK_CONTRACT_HINT_KEYS and segment_weak is None:
                segment_weak = parsed
        if segment_strong is not None:
            return segment_strong
        if segment_weak is not None and weak_candidate is None:
            weak_candidate = segment_weak
        if segment_fallback is not None and fallback_candidate is None:
            fallback_candidate = segment_fallback

    if weak_candidate is not None:
        return weak_candidate
    if fallback_candidate is not None:
        return fallback_candidate
    raise ValueError("no JSON object found in output")


def _candidate_segments(text: str) -> list[str]:
    matches = list(FENCED_BLOCK_RE.finditer(text))
    segments: list[str] = []
    if matches:
        suffix = text[matches[-1].end() :].strip()
        if suffix:
            segments.append(suffix)
    segments.extend(match.group(2).strip() for match in reversed(matches))
    segments.append(text.strip())
    return segments


def _object_start_positions(text: str) -> list[int]:
    return [index for index, char in enumerate(text) if char == "{"]
