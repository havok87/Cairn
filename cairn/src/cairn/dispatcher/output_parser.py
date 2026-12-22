from __future__ import annotations

import ast
import json
import re
from typing import Any

import yaml


FENCED_BLOCK_RE = re.compile(
    r"(?P<fence>`{3,}|~{3,})[ \t]*(?:(?:jsonc?|json5|javascript|js|yaml|yml))?[ \t]*\r?\n?(.*?)(?P=fence)",
    re.IGNORECASE | re.DOTALL,
)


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
        "hostnames",
        "domains",
        "fqdns",
        "subdomains",
        "networks",
        "services",
        "endpoints",
        "routes",
        "urls",
        "ips",
        "credentials",
        "users",
        "accounts",
        "modules",
        "relations",
        "relationships",
        "edges",
        "evidence",
        "artifacts",
        "follow_up_suggestions",
        "followUpSuggestions",
        "follow_ups",
        "followUps",
        "followups",
        "follow_up",
        "next_steps",
        "nextSteps",
        "next_actions",
        "nextActions",
        "suggested_actions",
        "suggestedActions",
        "recommendations",
    }
)
STRONG_CONTRACT_HINT_KEYS = PROBE_STRUCTURED_KEYS | frozenset(
    {"accepted", "complete", "fact", "intent", "intents"}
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


def strip_trailing_json_commas(text: str) -> str:
    """Remove commas that directly precede closing object/array brackets outside strings."""
    output: list[str] = []
    in_string = False
    escaped = False
    for index, char in enumerate(text):
        if in_string:
            output.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
            output.append(char)
            continue
        if char == ",":
            lookahead = index + 1
            while lookahead < len(text) and text[lookahead].isspace():
                lookahead += 1
            if lookahead < len(text) and text[lookahead] in "}]":
                continue
        output.append(char)
    return "".join(output)


def strip_json_comments(text: str) -> str:
    """Remove line and block comments outside JSON strings."""
    output: list[str] = []
    in_string = False
    escaped = False
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if in_string:
            output.append(char)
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
            output.append(char)
            index += 1
            continue
        if char == "/" and index + 1 < length:
            next_char = text[index + 1]
            if next_char == "/":
                index += 2
                while index < length and text[index] not in "\r\n":
                    index += 1
                continue
            if next_char == "*":
                index += 2
                while index + 1 < length and not (
                    text[index] == "*" and text[index + 1] == "/"
                ):
                    index += 1
                index = index + 2 if index + 1 < length else index
                continue
        output.append(char)
        index += 1
    return "".join(output)


def escape_invalid_json_control_chars(text: str) -> str:
    """Escape raw control characters inside JSON strings while preserving valid escapes."""
    output: list[str] = []
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                output.append(char)
                escaped = False
                continue
            if char == "\\":
                output.append(char)
                escaped = True
                continue
            if char == '"':
                output.append(char)
                in_string = False
                continue
            if ord(char) < 32:
                output.append(json.dumps(char)[1:-1])
                continue
            output.append(char)
            continue
        if char == '"':
            in_string = True
        output.append(char)
    return "".join(output)


def load_json_tolerant(text: str) -> Any:
    """Parse JSON, retrying after comma/control-character sanitization and Python literals."""
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        commented = strip_json_comments(text)
        sanitized = strip_trailing_json_commas(commented)
        try:
            return json.loads(sanitized)
        except json.JSONDecodeError:
            pass
        escaped = escape_invalid_json_control_chars(sanitized)
        if escaped != sanitized:
            try:
                return json.loads(escaped)
            except json.JSONDecodeError:
                pass
        if len(sanitized) <= 2_000_000:
            try:
                return ast.literal_eval(sanitized)
            except (SyntaxError, ValueError, TypeError, MemoryError, RecursionError):
                pass
        raise exc


def _classify_parsed_object(
    parsed: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
    keys = set(parsed)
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
        return parsed, None, parsed
    if keys & WEAK_CONTRACT_HINT_KEYS:
        return None, parsed, parsed
    return None, None, parsed


def _scan_json_segment(
    segment: str, decoder: json.JSONDecoder
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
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
        strong, weak, fallback = _classify_parsed_object(parsed)
        if segment_fallback is None:
            segment_fallback = fallback
        if strong is not None:
            skip_until = start + end
            segment_strong = strong
        elif weak is not None and segment_weak is None:
            segment_weak = weak
    return segment_strong, segment_weak, segment_fallback


def _scan_python_literal_object(segment: str) -> dict[str, Any] | None:
    text = segment.strip()
    if not text.startswith("{") or not text.endswith("}") or len(text) > 2_000_000:
        return None
    try:
        parsed = ast.literal_eval(text)
    except (SyntaxError, ValueError, TypeError, MemoryError, RecursionError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _scan_yaml_object(segment: str) -> dict[str, Any] | None:
    text = segment.strip()
    if not text or len(text) > 1_000_000:
        return None
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    return parsed if isinstance(parsed, dict) else None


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
        variants = [segment]
        commented = strip_json_comments(segment)
        if commented != segment:
            variants.append(commented)
        sanitized = strip_trailing_json_commas(commented)
        if sanitized != commented and sanitized not in variants:
            variants.append(sanitized)
        escaped_variant = escape_invalid_json_control_chars(sanitized)
        if escaped_variant != sanitized and escaped_variant not in variants:
            variants.append(escaped_variant)
        for variant in variants:
            variant = variant.strip()
            if not variant:
                continue
            if _depth < 3 and variant.startswith('"'):
                try:
                    decoded_segment = json.loads(variant)
                except json.JSONDecodeError:
                    decoded_segment = None
                if (
                    isinstance(decoded_segment, str)
                    and decoded_segment.strip()
                    and decoded_segment.strip() != variant
                ):
                    try:
                        return extract_json_object(
                            decoded_segment, _depth=_depth + 1
                        )
                    except ValueError:
                        pass
            segment_strong, segment_weak, segment_fallback = _scan_json_segment(
                variant, decoder
            )
            if segment_strong is not None:
                return segment_strong
            if segment_weak is not None and weak_candidate is None:
                weak_candidate = segment_weak
            if segment_fallback is not None and fallback_candidate is None:
                fallback_candidate = segment_fallback
            python_object = _scan_python_literal_object(variant)
            if python_object is not None:
                strong, weak, fallback = _classify_parsed_object(python_object)
                if strong is not None:
                    return strong
                if weak is not None and weak_candidate is None:
                    weak_candidate = weak
                if fallback is not None and fallback_candidate is None:
                    fallback_candidate = fallback
            if not variant.lstrip().startswith(("{", "[")):
                yaml_object = _scan_yaml_object(variant)
                if yaml_object is not None:
                    strong, weak, fallback = _classify_parsed_object(yaml_object)
                    if strong is not None:
                        return strong
                    if weak is not None and weak_candidate is None:
                        weak_candidate = weak
                    if fallback is not None and fallback_candidate is None:
                        fallback_candidate = fallback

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
