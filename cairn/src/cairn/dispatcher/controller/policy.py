from __future__ import annotations

from fnmatch import fnmatchcase

from cairn.dispatcher.observer.extractor import normalize_endpoint_url
from cairn.server.state_models import EngagementPolicy


def _normalize_scope_pattern(pattern: str) -> str:
    lowered = pattern.lower()
    if lowered.startswith(("http://", "https://")):
        if not any(char in lowered for char in "*?["):
            return normalize_endpoint_url(pattern).lower()
        scheme, _, rest = lowered.partition("://")
        authority, slash, path = rest.partition("/")
        try:
            normalized_authority = (
                normalize_endpoint_url(f"{scheme}://{authority}/")
                .split("://", 1)[1]
                .rstrip("/")
            )
        except (IndexError, ValueError):
            normalized_authority = authority
        return f"{scheme}://{normalized_authority}{slash}{path}"
    return lowered


def technique_category(technique_id: str) -> str:
    return technique_id.split("/", 1)[0]


def in_scope(policy: EngagementPolicy, entity_name: str) -> bool:
    if not policy.scope:
        return True
    name = entity_name.lower()
    canonical_name = name.rstrip("/") or name
    for raw_pattern in policy.scope:
        pattern = _normalize_scope_pattern(raw_pattern)
        if fnmatchcase(name, pattern):
            return True
        canonical_pattern = pattern.rstrip("/") or pattern
        if fnmatchcase(canonical_name, canonical_pattern):
            return True
        if canonical_pattern.endswith("/*") and fnmatchcase(
            canonical_name + "/", canonical_pattern
        ):
            return True
    return False


def technique_allowed(policy: EngagementPolicy, technique_id: str) -> bool:
    if technique_id in policy.blocked_techniques:
        return False
    if policy.allowed_categories is None:
        return True
    return technique_category(technique_id) in policy.allowed_categories


def technique_weight(policy: EngagementPolicy, technique_id: str) -> float:
    """Multiplier from policy weights; an exact technique id wins over its category."""
    if technique_id in policy.weights:
        return policy.weights[technique_id]
    return policy.weights.get(technique_category(technique_id), 1.0)
