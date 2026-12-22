from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from cairn.dispatcher.controller.policy import in_scope, technique_allowed, technique_weight
from cairn.dispatcher.controller.techniques import DISCOVERY_TECHNIQUES, TECHNIQUE_REGISTRY
from cairn.dispatcher.observer.extractor import (
    IPV4_RE,
    TECHNIQUE_ALIASES,
    STATIC_ASSET_EXTENSIONS,
    URL_RE,
    _valid_dns_labels,
    endpoint_canonical_key,
    extract_url_params,
    credential_username_aliases,
    is_static_asset,
    normalize_endpoint_url,
    strip_url_wrappers,
)
from cairn.server.state_models import (
    BudgetSummary,
    CoverageCell,
    CoverageFrontier,
    EngagementPolicy,
    Entity,
)

HINT_BOOST = 1.5
IDENTITY_SCOPE_WEIGHT = 0.5
PENDING_ANONYMOUS_WEIGHT = 0.25
DISCOVERY_BOOST = 1.75
EXPLOIT_BOOST = 2.0
SERVICE_EXPLOIT_DISCOVERY_DEFER_WEIGHT = 0.05
TARGET_DIMINISHING = 0.5
CREDENTIAL_BOOST = 1.25
CREDENTIAL_TECHNIQUES = frozenset({
    "auth/default_credentials",
    "web/sqli",
    "vuln/known_cve",
    "auth/credential_reuse",
})
STATIC_ASSET_WEIGHT = 0.15
EXPLOIT_ENDPOINT_DISCOVERY_WEIGHT = 0.25
UNVERIFIED_IDENTITY_WEIGHT = 0.25
CIDR_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b")
IPV6_SERVICE_RE = re.compile(r"\[([0-9A-Fa-f:.]+)\]:(\d{1,5})\b")
IPV6_CIDR_RE = re.compile(r"(?<![0-9A-Za-z:])([0-9A-Fa-f:]+/\d{1,3})(?![0-9A-Za-z:])")
BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)\]")
BARE_IPV6_RE = re.compile(r"(?<![0-9A-Za-z:])([0-9A-Fa-f]*:[0-9A-Fa-f:]+)(?![0-9A-Za-z:])")
HOST_PORT_RE = re.compile(
    r"\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})"
    r"|(?:(?:[^\W_](?:[\w-]{0,61}[^\W_])?\.)+[^\W\d_]{2,63}))\.?:(\d{1,5})\b",
    re.IGNORECASE | re.UNICODE,
)
DOMAIN_RE = re.compile(
    r"\b(?:[^\W_](?:[\w-]{0,61}[^\W_])?\.)+[^\W\d_]{2,63}\b",
    re.UNICODE,
)
NON_DOMAIN_EXTENSIONS = frozenset({
    "bak", "cfg", "conf", "cpp", "css", "csv", "dll", "env", "exe", "gif", "gz", "htm", "html",
    "ini", "java", "jpeg", "jpg", "js", "json", "log", "md", "pdf", "php", "png", "py", "rb",
    "rs", "sh", "so", "sql", "svg", "tar", "toml", "ts", "txt", "xml", "yaml", "yml", "zip",
}) | frozenset(extension.lstrip(".") for extension in STATIC_ASSET_EXTENSIONS)

TECHNIQUE_HINT_ALIASES: dict[str, tuple[str, ...]] = {}
for _alias, _canonical in TECHNIQUE_ALIASES.items():
    _phrase = _alias.replace("_", " ").strip()
    if _phrase and _phrase not in TECHNIQUE_HINT_ALIASES.get(_canonical, ()):
        TECHNIQUE_HINT_ALIASES[_canonical] = (
            *TECHNIQUE_HINT_ALIASES.get(_canonical, ()),
            _phrase,
        )

ProbeKey = tuple[str, str, str, str, str]


@dataclass(frozen=True, slots=True)
class ProbeCommand:
    """One control command: apply a technique to a single entity under a specific scope."""

    target: Entity
    technique: str
    guidance: str
    priority: float
    identity_id: str = "anonymous"
    identity: Entity | None = None
    http_method: str = ""
    parameter: str = ""
    verification: bool = False

    @property
    def key(self) -> ProbeKey:
        return (self.target.id, self.technique, self.identity_id, self.http_method, self.parameter)

    @property
    def intent_description(self) -> str:
        qualifiers: list[str] = []
        if self.identity_id != "anonymous":
            qualifiers.append(f"as {self.identity_id}")
        if self.http_method:
            qualifiers.append(self.http_method)
        if self.parameter:
            qualifiers.append(f"param={self.parameter}")
        suffix = f" {' '.join(qualifiers)}" if qualifiers else ""
        phase = "verify" if self.verification else "probe"
        return f"[{phase} {self.technique}{suffix}] {self.target.entity_type} {self.target.name}"


def _endpoint_hosts(
    endpoints: list[Entity], policy: EngagementPolicy
) -> set[tuple[str, int | None]]:
    hosts: set[tuple[str, int | None]] = set()
    for entity in endpoints:
        if (
            entity.entity_type != "endpoint"
            or "://" not in entity.name
            or not in_scope(policy, entity.name)
        ):
            continue
        try:
            parsed = urlsplit(entity.name)
            hostname = _canonical_host(parsed.hostname or "")
            port = parsed.port
        except ValueError:
            continue
        if not hostname:
            continue
        if port is None:
            port = 443 if parsed.scheme.lower() == "https" else 80
        hosts.add((hostname, port))
    return hosts


def _service_is_covered(service_name: str, endpoint_hosts: set[tuple[str, int | None]]) -> bool:
    hostport, _, proto = service_name.lower().partition("/")
    proto = proto.strip()
    if proto and proto != "tcp":
        return False
    target = hostport.strip()
    if ":" not in target:
        return False
    host, _, raw_port = target.rpartition(":")
    try:
        port = int(raw_port)
    except ValueError:
        return False
    return (_canonical_host(host), port) in endpoint_hosts


def plan_probes(
    gaps: list[CoverageCell],
    entities: list[Entity],
    policy: EngagementPolicy,
    hints: list[str],
    in_flight: set[ProbeKey],
    limit: int,
    coverage: list[CoverageCell] | None = None,
    *,
    use_voi: bool = False,
    mode: str = "coverage",
    frontier: CoverageFrontier | None = None,
    budget: BudgetSummary | None = None,
) -> list[ProbeCommand]:
    """Rank untested coverage cells into probe commands.

    Score is the cell priority scaled by policy weight and boosted when a human hint mentions the
    entity, the technique or its category. With the full coverage map, a diminishing-returns
    factor spreads probes across techniques, and authenticated variants are deferred until the
    anonymous baseline for the same target/technique is concluded. Cells outside scope, blocked
    by policy, scored zero or already in flight are skipped.
    """
    if limit <= 0:
        return []
    if budget is not None and budget.exhausted:
        return []
    attempted_by_technique: dict[str, int] = {}
    attempted_by_target: dict[str, int] = {}
    pending_anonymous: set[tuple[str, str, str, str]] = set()
    by_id = {entity.id: entity for entity in entities}
    if coverage is not None:
        for cell in coverage:
            target_entity = by_id.get(cell.target_entity_id)
            if (
                target_entity is None
                or not in_scope(policy, target_entity.name)
                or not technique_allowed(policy, cell.technique)
                or technique_weight(policy, cell.technique) <= 0
            ):
                continue
            if cell.status in ("queued", "testing"):
                if cell.identity_id == "anonymous":
                    pending_anonymous.add(
                        (cell.target_entity_id, cell.technique, cell.http_method, cell.parameter)
                    )
                continue
            if cell.status == "untested":
                if cell.identity_id == "anonymous":
                    pending_anonymous.add(
                        (cell.target_entity_id, cell.technique, cell.http_method, cell.parameter)
                    )
                continue
            attempted_by_technique[cell.technique] = attempted_by_technique.get(cell.technique, 0) + 1
            attempted_by_target[cell.target_entity_id] = attempted_by_target.get(cell.target_entity_id, 0) + 1
    has_credentials = any(entity.entity_type == "credential" for entity in entities)
    endpoint_hosts = _endpoint_hosts(entities, policy)
    discovery_unfinished = False
    if coverage is not None:
        for cell in coverage:
            if cell.technique not in DISCOVERY_TECHNIQUES or cell.status not in (
                "untested",
                "queued",
                "testing",
            ):
                continue
            discovery_entity = by_id.get(cell.target_entity_id)
            if discovery_entity is None:
                continue
            if cell.technique == "web/content_discovery" and (
                is_static_asset(discovery_entity.name, discovery_entity.attributes)
                or discovery_entity.attributes.get("discovery_source") in ("exploit", "finding")
                or (
                    discovery_entity.entity_type == "service"
                    and _service_is_covered(discovery_entity.name, endpoint_hosts)
                )
            ):
                continue
            if (
                in_scope(policy, discovery_entity.name)
                and technique_allowed(policy, cell.technique)
                and technique_weight(policy, cell.technique) > 0
            ):
                discovery_unfinished = True
                break
    hint_text = "\n".join(hints).lower()
    commands: list[ProbeCommand] = []
    for cell in gaps:
        entity = by_id.get(cell.target_entity_id)
        key = (entity.id, cell.technique, cell.identity_id, cell.http_method, cell.parameter) if entity else None
        if entity is None or key in in_flight:
            continue
        if not in_scope(policy, entity.name) or not technique_allowed(policy, cell.technique):
            continue
        if (
            entity.entity_type == "service"
            and cell.technique == "web/content_discovery"
            and _service_is_covered(entity.name, endpoint_hosts)
        ):
            continue
        score = cell.priority * technique_weight(policy, cell.technique)
        score *= _hint_boost(
            hint_text,
            entity,
            cell.technique,
            http_method=cell.http_method,
            parameter=cell.parameter,
        )
        if (
            is_static_asset(entity.name, entity.attributes)
            and cell.technique != "web/content_discovery"
            and not cell.technique.startswith("exploit/")
        ):
            score *= STATIC_ASSET_WEIGHT
        if (
            cell.technique == "web/content_discovery"
            and entity.attributes.get("discovery_source") in ("exploit", "finding")
        ):
            score *= EXPLOIT_ENDPOINT_DISCOVERY_WEIGHT
        if cell.identity_id != "anonymous":
            identity_entity = by_id.get(cell.identity_id)
            if (
                identity_entity is not None
                and identity_entity.attributes.get("verified") is False
            ):
                score *= UNVERIFIED_IDENTITY_WEIGHT
        if cell.technique.startswith("exploit/"):
            if entity.entity_type == "service" and discovery_unfinished:
                score *= SERVICE_EXPLOIT_DISCOVERY_DEFER_WEIGHT
            score *= EXPLOIT_BOOST
        elif coverage is not None:
            score /= 1.0 + attempted_by_technique.get(cell.technique, 0)
            score /= 1.0 + TARGET_DIMINISHING * attempted_by_target.get(cell.target_entity_id, 0)
            if (
                not has_credentials
                and cell.identity_id == "anonymous"
                and cell.technique in CREDENTIAL_TECHNIQUES
            ):
                score *= CREDENTIAL_BOOST
            if cell.identity_id == "anonymous" and cell.technique in DISCOVERY_TECHNIQUES:
                score *= DISCOVERY_BOOST
            if cell.identity_id != "anonymous":
                score *= IDENTITY_SCOPE_WEIGHT
                if (
                    cell.target_entity_id,
                    cell.technique,
                    cell.http_method,
                    cell.parameter,
                ) in pending_anonymous:
                    score *= PENDING_ANONYMOUS_WEIGHT
        if use_voi:
            effective_mode = mode or getattr(policy, "mode", "coverage")
            if effective_mode in ("goal", "hybrid"):
                if cell.technique.startswith("exploit/"):
                    score *= 2.0
                elif cell.technique in (
                    "auth/default_credentials",
                    "auth/credential_reuse",
                    "web/authz_bypass",
                ):
                    score *= 1.5
                elif cell.technique in (
                    "web/command_injection",
                    "web/sqli",
                    "web/path_traversal",
                    "web/ssrf",
                    "web/xss",
                ):
                    score *= 1.2
                if entity.attributes.get("discovery_source") in ("exploit", "finding"):
                    score *= 1.5
            if frontier is not None:
                def _dimension_gap(mapping: dict, key: str) -> float:
                    dimension = mapping.get(key)
                    if dimension is None or dimension.total == 0:
                        return 0.0
                    return max(0.0, 1.0 - dimension.coverage_ratio)

                frontier_gap = (
                    _dimension_gap(frontier.by_technique, cell.technique)
                    + _dimension_gap(frontier.by_identity, cell.identity_id or "anonymous")
                    + _dimension_gap(frontier.by_method, cell.http_method or "*")
                    + _dimension_gap(frontier.by_parameter, cell.parameter or "*")
                ) / 4.0
                score *= 1.0 + 0.35 * frontier_gap
        if score <= 0:
            continue
        identity = by_id.get(cell.identity_id) if cell.identity_id != "anonymous" else None
        is_verification = cell.status == "vulnerable"
        guidance = _guidance(cell.technique)
        if is_verification:
            guidance = (
                f"Verification pass for a previously reported vulnerability. Re-test the exact "
                f"target/identity/scope, confirm or contradict the finding, and return concrete "
                f"request/response evidence. {guidance}"
            )
        commands.append(
            ProbeCommand(
                entity,
                cell.technique,
                guidance,
                score,
                identity_id=cell.identity_id,
                identity=identity,
                http_method=cell.http_method,
                parameter=cell.parameter,
                verification=is_verification,
            )
        )
    commands.sort(
        key=lambda c: (
            -c.priority,
            len(c.target.id),
            c.target.id,
            c.technique,
            len(c.identity_id),
            c.identity_id,
            c.http_method,
            c.parameter,
        )
    )
    return commands[:limit]


def _entity_mentioned_in_hint(hint_text: str, entity: Entity) -> bool:
    """Match an entity by full name, or an endpoint by its standalone URL path."""
    name = entity.name.lower()
    if name and re.search(
        rf"(?<![A-Za-z0-9_.%-]){re.escape(name)}"
        r"(?!(?:[A-Za-z0-9_-]|\.[A-Za-z0-9_-]|/[A-Za-z0-9_-]))",
        hint_text,
    ):
        return True
    entity_id = entity.id.lower()
    if entity_id and re.search(
        rf"(?<![A-Za-z0-9_]){re.escape(entity_id)}(?![A-Za-z0-9_])", hint_text
    ):
        return True
    canonical_name = name.rstrip("/")
    if canonical_name and canonical_name != name and re.search(
        rf"(?<![A-Za-z0-9_.%-]){re.escape(canonical_name)}"
        r"(?!(?:[A-Za-z0-9_-]|\.[A-Za-z0-9_-]|/[A-Za-z0-9_-]))",
        hint_text,
    ):
        return True
    if entity.entity_type == "service":
        hostport = name.split("/", 1)[0].strip()
        if hostport:
            alias = (
                rf"(?<![A-Za-z0-9_.:-]){re.escape(hostport)}"
                r"(?!(?:[A-Za-z0-9_-]|\.[A-Za-z0-9_-]|:))"
            )
            if re.search(alias, hint_text) is not None:
                return True
    if entity.entity_type == "credential":
        for username in credential_username_aliases(entity.name, entity.attributes):
            alias = rf"(?<![A-Za-z0-9_]){re.escape(username.lower())}(?![A-Za-z0-9_])"
            if re.search(alias, hint_text) is not None:
                return True
    if entity.entity_type != "endpoint":
        return False
    try:
        path = urlsplit(entity.name).path.lower()
    except ValueError:
        return False
    canonical_path = path.rstrip("/") or "/"
    if canonical_path == "/":
        return False
    alias = (
        rf"(?<![A-Za-z0-9_.%-]){re.escape(canonical_path)}/?"
        r"(?!(?:[A-Za-z0-9_-]|\.[A-Za-z0-9_-]))"
    )
    return re.search(alias, hint_text) is not None


def _hint_boost(
    hint_text: str,
    entity: Entity,
    technique: str,
    *,
    http_method: str = "",
    parameter: str = "",
) -> float:
    if not hint_text:
        return 1.0
    category = technique.split("/", 1)[0]
    short_technique = technique.rsplit("/", 1)[-1]
    spaced_technique = short_technique.replace("_", " ")
    hyphen_technique = short_technique.replace("_", "-")
    registry_entry = TECHNIQUE_REGISTRY.get(technique)
    display_name = registry_entry.name.lower() if registry_entry is not None else ""
    alias_phrases = TECHNIQUE_HINT_ALIASES.get(technique, ())
    method_mentioned = bool(http_method) and re.search(
        rf"(?<![A-Za-z0-9_]){re.escape(http_method.lower())}(?![A-Za-z0-9_])",
        hint_text,
    ) is not None
    parameter_mentioned = bool(parameter) and re.search(
        rf"(?<![A-Za-z0-9_-]){re.escape(parameter.lower())}(?![A-Za-z0-9_-])",
        hint_text,
    ) is not None
    module_name = entity.attributes.get("module") if entity.entity_type == "endpoint" else None
    module_mentioned = isinstance(module_name, str) and bool(module_name.strip()) and re.search(
        rf"(?<![A-Za-z0-9_-]){re.escape(module_name.strip().lower())}(?![A-Za-z0-9_-])",
        hint_text,
    ) is not None
    mentioned = (
        _entity_mentioned_in_hint(hint_text, entity)
        or method_mentioned
        or parameter_mentioned
        or module_mentioned
        or technique in hint_text
        or re.search(
            rf"(?<![A-Za-z0-9_]){re.escape(short_technique)}(?![A-Za-z0-9_])",
            hint_text,
        )
        is not None
        or (
            spaced_technique != short_technique
            and re.search(
                rf"(?<![A-Za-z0-9_]){re.escape(spaced_technique)}(?![A-Za-z0-9_])",
                hint_text,
            )
            is not None
        )
        or (
            hyphen_technique != short_technique
            and re.search(
                rf"(?<![A-Za-z0-9_]){re.escape(hyphen_technique)}(?![A-Za-z0-9_])",
                hint_text,
            )
            is not None
        )
        or (
            display_name
            and re.search(
                rf"(?<![A-Za-z0-9_]){re.escape(display_name)}(?![A-Za-z0-9_])",
                hint_text,
            )
            is not None
        )
        or any(
            re.search(
                rf"(?<![A-Za-z0-9_]){re.escape(phrase)}(?![A-Za-z0-9_])",
                hint_text,
            )
            is not None
            for phrase in alias_phrases
        )
        or re.search(rf"\b{re.escape(category)}\b", hint_text) is not None
    )
    return HINT_BOOST if mentioned else 1.0


def _guidance(technique: str) -> str:
    known = TECHNIQUE_REGISTRY.get(technique)
    if known is None:
        return f"Apply {technique} to the target."
    return known.guidance


def _canonical_host(host: str) -> str:
    cleaned = host.lower().strip("[]").rstrip(".")
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        try:
            return cleaned.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return cleaned


def _valid_origin_host(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return _valid_dns_labels(_canonical_host(host))


def _service_name(host: str, port: int) -> str:
    host = host.lower().rstrip(".")
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        parsed = None
    if parsed is not None:
        host = f"[{parsed}]" if parsed.version == 6 else str(parsed)
    else:
        try:
            host = host.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            pass
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
    return f"{host}:{port}/tcp"


def _valid_origin_endpoint_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    if not parsed.hostname:
        return False
    if ":" in parsed.hostname:
        try:
            ipaddress.ip_address(parsed.hostname)
        except ValueError:
            return False
    else:
        labels = parsed.hostname.split(".")
        if any(
            not label
            or not label.isascii()
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or any(not (ch.isalnum() or ch in "-_") for ch in label)
            for label in labels
        ):
            return False
    return port is None or (1 <= port <= 65535)


def origin_entities(origin: str) -> list[tuple[str, str]]:
    """Entities a human named in the project origin, used to seed an empty System State."""
    found: list[tuple[str, str]] = []
    for match in CIDR_RE.finditer(origin):
        try:
            found.append(("network", str(ipaddress.ip_network(match.group(0), strict=False))))
        except ValueError:
            continue
    remaining = CIDR_RE.sub(" ", origin)
    for match in IPV6_CIDR_RE.finditer(remaining):
        try:
            network = ipaddress.ip_network(match.group(1), strict=False)
        except ValueError:
            continue
        if network.version == 6:
            found.append(("network", str(network)))
    remaining = IPV6_CIDR_RE.sub(" ", remaining)
    seen_endpoints: set[str] = set()
    for match in URL_RE.finditer(remaining):
        raw_url = match.group(0)
        url = normalize_endpoint_url(raw_url)
        if not _valid_origin_endpoint_url(url):
            continue
        canonical = endpoint_canonical_key(url)
        if canonical not in seen_endpoints:
            seen_endpoints.add(canonical)
            found.append(("endpoint", url))
        try:
            parsed = urlsplit(strip_url_wrappers(raw_url))
            port = parsed.port
        except ValueError:
            parsed = None
            port = None
        if (
            parsed is not None
            and parsed.hostname
            and _valid_origin_host(parsed.hostname)
            and port is not None
            and 1 <= port <= 65535
        ):
            found.append(("service", _service_name(parsed.hostname, port)))
    remaining = URL_RE.sub(" ", remaining)
    for match in IPV6_SERVICE_RE.finditer(remaining):
        try:
            address = ipaddress.ip_address(match.group(1))
        except ValueError:
            continue
        if address.version != 6:
            continue
        host = str(address)
        port = int(match.group(2))
        if 1 <= port <= 65535:
            found.append(("service", _service_name(host, port)))
            found.append(("host", host))
    remaining = IPV6_SERVICE_RE.sub(" ", remaining)
    for match in BRACKETED_IPV6_RE.finditer(remaining):
        try:
            address = ipaddress.ip_address(match.group(1))
        except ValueError:
            continue
        if address.version == 6:
            found.append(("host", str(address)))
    remaining = BRACKETED_IPV6_RE.sub(" ", remaining)
    for match in HOST_PORT_RE.finditer(remaining):
        host = _canonical_host(match.group(1))
        if not _valid_origin_host(host):
            continue
        if not IPV4_RE.fullmatch(host) and host.rsplit(".", 1)[-1] in NON_DOMAIN_EXTENSIONS:
            continue
        port = int(match.group(2))
        if 1 <= port <= 65535:
            found.append(("service", f"{host}:{port}/tcp"))
    found.extend(
        ("host", _canonical_host(m.group(0))) for m in IPV4_RE.finditer(remaining)
    )
    remaining = IPV4_RE.sub(" ", remaining)
    for match in BARE_IPV6_RE.finditer(remaining):
        try:
            address = ipaddress.ip_address(match.group(1))
        except ValueError:
            continue
        if address.version == 6:
            found.append(("host", str(address)))
    remaining = BARE_IPV6_RE.sub(" ", remaining)
    for match in DOMAIN_RE.finditer(remaining):
        domain = match.group(0).lower()
        tld = domain.rsplit(".", 1)[-1]
        if tld in NON_DOMAIN_EXTENSIONS:
            continue
        try:
            domain = domain.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            pass
        if not _valid_dns_labels(domain):
            continue
        found.append(("domain", domain))
    return list(dict.fromkeys(found))


def origin_relations(
    origin: str,
) -> list[tuple[tuple[str, str], tuple[str, str], str]]:
    """Relations between entities a human named in the origin."""
    relations: list[tuple[tuple[str, str], tuple[str, str], str]] = []
    remaining = CIDR_RE.sub(" ", origin)
    first_url_by_canonical: dict[str, str] = {}
    for match in URL_RE.finditer(remaining):
        raw_url = match.group(0)
        name = normalize_endpoint_url(raw_url)
        if not _valid_origin_endpoint_url(name):
            continue
        target_name = first_url_by_canonical.setdefault(endpoint_canonical_key(name), name)
        try:
            parsed = urlsplit(strip_url_wrappers(raw_url))
            port = parsed.port
        except ValueError:
            parsed = None
            port = None
        if parsed is not None and parsed.hostname and port is not None and 1 <= port <= 65535:
            service = _service_name(parsed.hostname, port)
            relations.append((("endpoint", target_name), ("service", service), "served_by"))
    remaining = URL_RE.sub(" ", remaining)
    for match in IPV6_SERVICE_RE.finditer(remaining):
        try:
            address = ipaddress.ip_address(match.group(1))
        except ValueError:
            continue
        if address.version != 6:
            continue
        host = str(address)
        port = int(match.group(2))
        if not 1 <= port <= 65535:
            continue
        relations.append(
            (("service", _service_name(host, port)), ("host", host), "runs_on")
        )
    remaining = IPV6_SERVICE_RE.sub(" ", remaining)
    remaining = BRACKETED_IPV6_RE.sub(" ", remaining)
    for match in HOST_PORT_RE.finditer(remaining):
        host = _canonical_host(match.group(1))
        if not IPV4_RE.fullmatch(host) and host.rsplit(".", 1)[-1] in NON_DOMAIN_EXTENSIONS:
            continue
        port = int(match.group(2))
        if not 1 <= port <= 65535:
            continue
        service = ("service", f"{host}:{port}/tcp")
        target = ("host", host) if IPV4_RE.fullmatch(host) else ("domain", host)
        relations.append((service, target, "runs_on"))
    return list(dict.fromkeys(relations))


def origin_endpoint_attributes(origin: str) -> dict[str, dict[str, object]]:
    """Attributes (query parameter names) for endpoint URLs named in the origin."""
    attrs: dict[str, dict[str, object]] = {}
    first_name_by_canonical: dict[str, str] = {}
    for match in URL_RE.finditer(origin):
        raw_url = match.group(0)
        name = normalize_endpoint_url(raw_url)
        if not _valid_origin_endpoint_url(name):
            continue
        canonical = endpoint_canonical_key(name)
        target = first_name_by_canonical.setdefault(canonical, name)
        params = extract_url_params(raw_url)
        if not params:
            continue
        merged = set(attrs.get(target, {}).get("params", []))  # type: ignore[arg-type]
        merged.update(params)
        attrs.setdefault(target, {})["params"] = sorted(merged)
    return attrs
