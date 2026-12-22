from __future__ import annotations

import base64
import binascii
import hashlib
import html
import ipaddress
import json
import math
import posixpath
import re

import yaml
from dataclasses import asdict, dataclass, field
from typing import Any

from urllib.parse import parse_qs, unquote, urljoin, urlsplit

from cairn.dispatcher.output_parser import (
    COMPACT_TECHNIQUE_SIGNAL_KEYS,
    PROBE_STRUCTURED_KEYS,
    extract_json_object,
    load_json_tolerant,
)

ENTITY_TYPES = frozenset({"host", "service", "endpoint", "credential", "domain", "network", "module"})
RESULT_ALIASES: dict[str, str] = {
    "vulnerable": "vulnerable",
    "vuln": "vulnerable",
    "exploitable": "vulnerable",
    "not_vulnerable": "not_vulnerable",
    "not vulnerable": "not_vulnerable",
    "safe": "not_vulnerable",
    "negative": "not_vulnerable",
    "error": "error",
    "inconclusive": "error",
    "pass": "not_vulnerable",
    "passed": "not_vulnerable",
    "clean": "not_vulnerable",
    "confirmed": "vulnerable",
    "exploited": "vulnerable",
    "no_finding": "not_vulnerable",
    "no_vulnerability": "not_vulnerable",
    "no_issue": "not_vulnerable",
    "no_issues": "not_vulnerable",
    "not_exploitable": "not_vulnerable",
    "false_positive": "not_vulnerable",
    "vulnerability_found": "vulnerable",
    "vuln_found": "vulnerable",
    "confirmed_vulnerability": "vulnerable",
    "positive": "vulnerable",
    "true_positive": "vulnerable",
    "negative": "not_vulnerable",
    "yes": "vulnerable",
    "true": "vulnerable",
    "1": "vulnerable",
    "no": "not_vulnerable",
    "false": "not_vulnerable",
    "0": "not_vulnerable",
    "not_vuln": "not_vulnerable",
    "no_vuln": "not_vulnerable",
    "no_vulns": "not_vulnerable",
    "no_vulnerabilities": "not_vulnerable",
    "notvulnerable": "not_vulnerable",
    "notexploitable": "not_vulnerable",
    "noissues": "not_vulnerable",
    "nofinding": "not_vulnerable",
    "falsepositive": "not_vulnerable",
    "vulnerabilityfound": "vulnerable",
    "vulnerability_confirmed": "vulnerable",
    "vulnerability_detected": "vulnerable",
    "vulnerabilityconfirmed": "vulnerable",
    "vulnerabilitydetected": "vulnerable",
    "no_vulnerability_found": "not_vulnerable",
    "no_vulnerabilities_found": "not_vulnerable",
    "novulnerabilityfound": "not_vulnerable",
    "novulnerabilitiesfound": "not_vulnerable",
    "no_exploit": "not_vulnerable",
    "unknown": "error",
    "unconfirmed": "error",
    "n/a": "error",
    "not_applicable": "error",
    "skipped": "error",
}
TEXT_FALLBACK_CONFIDENCE = 0.5
CONFIDENCE_WORDS = {
    "very_high": 1.0,
    "certain": 1.0,
    "definite": 1.0,
    "critical": 1.0,
    "high": 1.0,
    "likely": 0.9,
    "probable": 0.9,
    "medium": 0.7,
    "moderate": 0.7,
    "possible": 0.7,
    "low": 0.4,
    "unlikely": 0.4,
    "very_low": 0.2,
}
MAX_EXTRACTED_FOLLOW_UPS = 25
MAX_EXTRACTED_FOLLOW_UP_CHARS = 1000
MAX_EXTRACTED_WARNINGS = 50
IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)\]")
BARE_IPV6_RE = re.compile(r"(?<![0-9A-Za-z:.])([0-9A-Fa-f]*:[0-9A-Fa-f:]+)(?![0-9A-Za-z:.])")
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>`]+", re.IGNORECASE)

TECHNIQUE_ALIASES: dict[str, str] = {
    "host_discovery": "recon/host_discovery",
    "port_scan": "recon/port_scan",
    "subdomain_enum": "recon/subdomain_enum",
    "service_version": "recon/service_version",
    "content_discovery": "web/content_discovery",
    "known_cve": "vuln/known_cve",
    "default_credentials": "auth/default_credentials",
    "authz_bypass": "web/authz_bypass",
    "sqli": "web/sqli",
    "command_injection": "web/command_injection",
    "path_traversal": "web/path_traversal",
    "ssrf": "web/ssrf",
    "xss": "web/xss",
    "credential_reuse": "auth/credential_reuse",
    "verify_and_extract": "exploit/verify_and_extract",
    "sql_injection": "web/sqli",
    "authorization_bypass": "web/authz_bypass",
    "os_command_injection": "web/command_injection",
    "server_side_request_forgery": "web/ssrf",
    "cross_site_scripting": "web/xss",
    "subdomain_enumeration": "recon/subdomain_enum",
    "service_fingerprint": "recon/service_version",
    "port_scanning": "recon/port_scan",
    "known_vulnerability_check": "vuln/known_cve",
    "rce": "web/command_injection",
    "lfi": "web/path_traversal",
    "cve": "vuln/known_cve",
    "authz": "web/authz_bypass",
    "directory_traversal": "web/path_traversal",
    "local_file_inclusion": "web/path_traversal",
    "remote_code_execution": "web/command_injection",
    "remote_command_execution": "web/command_injection",
    "code_injection": "web/command_injection",
    "broken_access_control": "web/authz_bypass",
    "access_control_bypass": "web/authz_bypass",
    "idor": "web/authz_bypass",
    "insecure_direct_object_reference": "web/authz_bypass",
    "weak_credentials": "auth/default_credentials",
    "default_credential": "auth/default_credentials",
    "default_password": "auth/default_credentials",
    "credential_stuffing": "auth/credential_reuse",
    "password_reuse": "auth/credential_reuse",
    "reused_credentials": "auth/credential_reuse",
    "directory_discovery": "web/content_discovery",
    "directory_enumeration": "web/content_discovery",
    "content_enumeration": "web/content_discovery",
    "path_discovery": "web/content_discovery",
    "dirbusting": "web/content_discovery",
    "known_vulnerability": "vuln/known_cve",
    "cve_check": "vuln/known_cve",
    "banner_grabbing": "recon/service_version",
    "version_detection": "recon/service_version",
}


ENTITY_TYPE_ALIASES: dict[str, str] = {
    "url": "endpoint",
    "urls": "endpoint",
    "uri": "endpoint",
    "uris": "endpoint",
    "http_endpoint": "endpoint",
    "web_endpoint": "endpoint",
    "endpoints": "endpoint",
    "route": "endpoint",
    "routes": "endpoint",
    "path": "endpoint",
    "paths": "endpoint",
    "link": "endpoint",
    "links": "endpoint",
    "api_route": "endpoint",
    "http_route": "endpoint",
    "endpoint_url": "endpoint",
    "url_path": "endpoint",
    "api_endpoint": "endpoint",
    "api_endpoints": "endpoint",
    "ip": "host",
    "ips": "host",
    "ip_address": "host",
    "ipv4": "host",
    "ipv6": "host",
    "hosts": "host",
    "hostname": "host",
    "hostnames": "host",
    "cidr": "network",
    "subnet": "network",
    "netblock": "network",
    "networks": "network",
    "cred": "credential",
    "creds": "credential",
    "credentials": "credential",
    "user": "credential",
    "users": "credential",
    "account": "credential",
    "accounts": "credential",
    "domain_name": "domain",
    "domains": "domain",
    "fqdn": "domain",
    "fqdns": "domain",
    "subdomain": "domain",
    "subdomains": "domain",
    "svc": "service",
    "services": "service",
    "modules": "module",
}


def camel_to_snake(value: str) -> str:
    separated = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z]{2,})", "_", value.strip())
    separated = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", separated)
    return separated.lower()


def normalize_relation_type(value: str) -> str:
    """Normalize a relation type by cleaning wrappers, punctuation, and separators."""
    cleaned = camel_to_snake(clean_edge_wrapped_token(value, "/[]{}"))
    return re.sub(r"[\s_-]+", "_", cleaned).strip("_/")


def normalize_entity_type(value: str) -> str:
    """Normalize an entity type alias or phrase to its canonical entity type."""
    cleaned = camel_to_snake(clean_edge_wrapped_token(value, "[]{}"))
    cleaned = re.sub(r"[\s-]+", "_", cleaned).strip("_")
    return ENTITY_TYPE_ALIASES.get(cleaned, cleaned)


def normalize_technique_id(value: str) -> str:
    """Normalize technique IDs and common aliases/phrases to canonical identifiers."""
    cleaned = re.sub(
        r"/+",
        "/",
        re.sub(
            r"\s*/\s*",
            "/",
            camel_to_snake(clean_edge_wrapped_token(value, "[]{}")),
        ),
    )
    cleaned = cleaned.strip("/").strip(".,;:!?")
    cleaned = re.sub(r"[\s-]+", "_", cleaned).strip(".,;:!?")
    if cleaned in TECHNIQUE_ALIASES:
        return TECHNIQUE_ALIASES[cleaned]
    if "/" in cleaned:
        _, _, suffix = cleaned.partition("/")
        if suffix in TECHNIQUE_ALIASES:
            return TECHNIQUE_ALIASES[suffix]
    else:
        for category in ("recon", "web", "vuln", "auth", "exploit"):
            prefix = f"{category}_"
            if cleaned.startswith(prefix):
                suffix = cleaned[len(prefix) :]
                alias = TECHNIQUE_ALIASES.get(suffix)
                if alias is not None and alias.startswith(f"{category}/"):
                    return alias
    return cleaned

def credential_username_aliases(name: str, attributes: object = None) -> list[str]:
    """Derive likely username aliases from credential metadata and a name:password name."""
    aliases: list[str] = []
    if isinstance(attributes, dict):
        for key in ("username", "user", "login"):
            username = attributes.get(key)
            if isinstance(username, str):
                cleaned = clean_edge_wrapped_token(username).strip()
                if cleaned and cleaned not in aliases:
                    aliases.append(cleaned)
    clean_name = clean_edge_wrapped_token(name)
    prefix, separator, _ = clean_name.partition(":")
    prefix = prefix.strip()
    if separator and prefix and prefix not in aliases:
        aliases.append(prefix)
    return aliases


EntityKey = tuple[str, str]

STATIC_ASSET_EXTENSIONS = (
    ".js", ".mjs", ".cjs", ".jsx", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".bmp", ".tif", ".tiff", ".heic", ".heif", ".woff",
    ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".m4v", ".m4a", ".mp3",
    ".wav", ".ogg", ".oga", ".opus", ".flac", ".aac", ".weba", ".webm",
    ".avi", ".mov", ".mpeg", ".mpg", ".ogv", ".3gp", ".avif", ".pdf",
    ".wasm", ".webmanifest", ".zip", ".gz", ".tgz", ".tar", ".rar", ".7z",
    ".m2ts", ".mts", ".flv", ".mkv", ".wmv", ".mid", ".midi", ".aif",
    ".aiff", ".caf", ".m3u8", ".mpd", ".swf", ".jxl", ".apng",
    ".scss", ".sass", ".less", ".jfif",
)


KNOWN_ATTRIBUTE_KEYS = frozenset({
    "methods", "params", "module", "headers", "response_headers", "response",
    "content_type", "content-type", "mime_type", "mime-type",
    "role", "username", "password", "verified",
})
FLAT_ENTITY_HEADER_NAMES = frozenset({
    "allow",
    "location",
    "content-location",
    "link",
    "refresh",
    "redirect",
    "redirect-url",
    "redirect-location",
    "access-control-allow-methods",
})
TYPE_SPECIFIC_NAME_KEYS = {
    "host": ("host",),
    "domain": ("domain",),
    "service": ("service",),
    "module": ("module",),
    "network": ("network",),
    "credential": ("credential",),
}
RESERVED_ENTITY_KEYS = frozenset({
    "type",
    "entity_type",
    "entitytype",
    "kind",
    "id",
    "entity_id",
    "entityid",
    "name",
    "value",
    "url",
    "path",
    "address",
    "hostname",
    "endpoint",
    "endpoint_url",
    "endpointurl",
    "base_url",
    "baseurl",
    "uri",
    "uri_path",
    "uripath",
    "host_name",
    "ip",
    "ip_address",
    "ipaddress",
    "cidr",
    "subnet",
    "confidence",
    "score",
    "attributes",
    "attrs",
    "metadata",
    "meta",
    "properties",
    "props",
    "host",
    "domain",
    "service",
    "module",
    "network",
    "credential",
})
ATTRIBUTE_KEY_ALIASES = {
    "contenttype": "content_type",
    "mediatype": "content_type",
    "media_type": "content_type",
    "mimetype": "mime_type",
    "mime": "mime_type",
    "responseheaders": "response_headers",
    "respheaders": "response_headers",
    "httpheaders": "headers",
    "requestheaders": "headers",
    "requestheader": "headers",
    "responseheader": "response_headers",
    "method": "methods",
    "methods": "methods",
    "http_method": "methods",
    "httpmethod": "methods",
    "httpmethods": "methods",
    "httpverbs": "methods",
    "requestmethod": "methods",
    "requestmethods": "methods",
    "supportedmethods": "methods",
    "allowedmethods": "methods",
    "verb": "methods",
    "verbs": "methods",
    "param": "params",
    "parameter": "params",
    "parameters": "params",
    "queryparams": "params",
    "queryparameters": "params",
    "urlparams": "params",
    "pathparams": "params",
    "routeparams": "params",
    "args": "params",
    "arguments": "params",
    "queryargs": "params",
    "querystring": "params",
    "queryparam": "params",
    "queryparameter": "params",
    "requestparam": "params",
    "requestparams": "params",
    "requestparameter": "params",
    "requestparameters": "params",
    "pathparam": "params",
    "pathparameters": "params",
    "routeparameter": "params",
    "routeparameters": "params",
    "paramnames": "params",
    "parameternames": "params",
    "role": "role",
    "roles": "role",
    "privilege": "role",
    "privileges": "role",
    "userrole": "role",
    "accountrole": "role",
    "modulename": "module",
    "component": "module",
    "header": "headers",
    "login": "username",
    "isverified": "verified",
    "verifiedflag": "verified",
    "verificationstatus": "verified",
    "verifiedstatus": "verified",
    "password": "password",
    "passwd": "password",
    "pwd": "password",
    "pass": "password",
    "secret": "password",
}


def canonical_attribute_key(raw_key: object) -> str | None:
    lowered = clean_edge_wrapped_token(str(raw_key)).lower()
    if lowered in KNOWN_ATTRIBUTE_KEYS:
        return lowered
    compact = "".join(char for char in lowered if char.isalnum())
    return ATTRIBUTE_KEY_ALIASES.get(compact)


def surface_list_items(value: object) -> list[str]:
    """Normalize string/list surface tokens, including descriptor mappings with names."""
    if isinstance(value, str):
        stripped_value = value.lstrip("\ufeff").strip()
        if stripped_value.startswith("["):
            try:
                parsed_list = load_json_tolerant(stripped_value)
            except json.JSONDecodeError:
                parsed_list = None
            if isinstance(parsed_list, list):
                return surface_list_items(parsed_list)
        return [
            clean_part
            for part in re.split(r"[,;\s&|]+", value)
            if (clean_part := clean_surface_token(part))
        ]
    if isinstance(value, list):
        cleaned_items: list[str] = []
        for item in value:
            if isinstance(item, str) and item.strip():
                clean_item = clean_surface_token(item)
                if clean_item:
                    cleaned_items.append(clean_item)
            elif isinstance(item, dict):
                candidate = next(
                    (
                        item.get(key)
                        for key in ("name", "key", "param", "parameter", "method", "verb", "value")
                        if isinstance(item.get(key), str) and item.get(key, "").strip()
                    ),
                    None,
                )
                if isinstance(candidate, str):
                    clean_item = clean_surface_token(candidate)
                    if clean_item:
                        cleaned_items.append(clean_item)
            elif isinstance(item, list):
                cleaned_items.extend(surface_list_items(item))
        return cleaned_items
    return []



def coerce_json_mapping(value: object) -> dict[str, Any] | None:
    """Return a dictionary value or decode a JSON object string, else None."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.lstrip("\ufeff").strip().startswith("{"):
        try:
            parsed = load_json_tolerant(value.lstrip("\ufeff").strip())
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _coerce_header_map(value: object) -> dict[str, object] | None:
    if isinstance(value, dict):
        return _normalize_header_mapping(value)
    if isinstance(value, list):
        return _parse_header_list(value)
    if isinstance(value, str):
        stripped_value = value.lstrip("\ufeff").strip()
        if stripped_value.startswith(("{", "[")):
            try:
                parsed_json = load_json_tolerant(stripped_value)
            except json.JSONDecodeError:
                parsed_json = None
            if isinstance(parsed_json, dict):
                return _normalize_header_mapping(parsed_json)
            if isinstance(parsed_json, list):
                return _parse_header_list(parsed_json)
        parsed_headers: dict[str, object] = {}
        for header_line in value.splitlines():
            if ":" not in header_line:
                continue
            header_name, header_value = header_line.split(":", 1)
            header_name = header_name.strip()
            if header_name:
                parsed_headers[header_name] = clean_header_value(header_value)
        if parsed_headers:
            return _normalize_header_mapping(parsed_headers)
    return None


def _append_observation_credential(
    observation: ExtractedObservation,
    known_entities: set[EntityKey],
    seen_relations: set[tuple[EntityKey, EntityKey, str]],
    username: str,
    password: str,
    source: EntityObservation,
    extra_relations: list[RelationObservation],
) -> None:
    username = username.strip()
    if not username or not password:
        return
    credential_key = ("credential", f"{username}:{password}")
    if credential_key not in known_entities:
        observation.entities.append(
            EntityObservation(
                "credential",
                credential_key[1],
                {"username": username, "password": password, "role": "user"},
                0.8,
            )
        )
        known_entities.add(credential_key)
    relation = RelationObservation(credential_key, source.key, "found_on")
    relation_key = (relation.source, relation.target, relation.relation_type)
    if relation_key not in seen_relations:
        seen_relations.add(relation_key)
        extra_relations.append(relation)


def _add_html_form_credentials(observation: ExtractedObservation) -> None:
    """Extract prefilled login form credentials and relate them to the host endpoint."""
    known_entities = {entity.key for entity in observation.entities}
    seen_relations = {
        (relation.source, relation.target, relation.relation_type)
        for relation in observation.relations
    }
    extra_relations: list[RelationObservation] = []
    form_pattern = re.compile(
        rf"<form\b({HTML_TAG_BODY})>(.*?)</form>", re.IGNORECASE | re.DOTALL
    )
    input_pattern = re.compile(
        rf"<\s*input\b({HTML_TAG_BODY})>", re.IGNORECASE
    )
    username_keys = {
        "user",
        "username",
        "user_name",
        "userid",
        "user_id",
        "login",
        "email",
        "email_address",
    }
    for entity in list(observation.entities):
        if entity.entity_type != "endpoint":
            continue
        for markup in _iter_html_markup(_html_markup_values(entity.attributes)):
            for form_match in form_pattern.finditer(markup):
                username = ""
                password = ""
                for input_match in input_pattern.finditer(form_match.group(2)):
                    input_attrs = _parse_html_attributes(input_match.group(1))
                    value = input_attrs.get("value", "").strip()
                    if not value:
                        continue
                    input_type = input_attrs.get("type", "").strip().lower()
                    input_name = input_attrs.get("name", "").strip()
                    normalized_name = camel_to_snake(
                        clean_edge_wrapped_token(input_name)
                    ).lower()
                    autocomplete = input_attrs.get("autocomplete", "").strip().lower()
                    if input_type == "password":
                        password = value
                    elif (
                        input_type == "email"
                        or normalized_name in username_keys
                        or any(
                            token in normalized_name
                            for token in ("user", "login", "email")
                        )
                        or autocomplete in ("username", "email")
                    ):
                        username = value
                if not username or not password:
                    continue
                _append_observation_credential(
                    observation,
                    known_entities,
                    seen_relations,
                    username,
                    password,
                    entity,
                    extra_relations,
                )
    observation.relations.extend(extra_relations)


def _add_header_credentials(observation: ExtractedObservation) -> None:
    """Extract credentials from Basic Authorization headers and relate them to endpoints."""
    known_entities = {entity.key for entity in observation.entities}
    seen_relations = {
        (relation.source, relation.target, relation.relation_type)
        for relation in observation.relations
    }
    extra_relations: list[RelationObservation] = []
    for entity in list(observation.entities):
        if entity.entity_type not in ("endpoint", "service"):
            continue
        authorization_values = list(
            _header_field_values(
                entity.attributes, {"authorization", "proxy-authorization"}
            )
        )
        for markup_text in _html_markup_values(entity.attributes):
            authorization_values.extend(
                match.group(1).strip()
                for match in re.finditer(
                    r"(?im)^\s*(?:proxy-)?authorization\s*:\s*(.+?)\s*$",
                    markup_text,
                )
            )
        for raw_value in authorization_values:
            cleaned_value = clean_edge_wrapped_token(raw_value).strip()
            match = re.match(r"(?is)^basic\s+(.+)$", cleaned_value)
            if match is None:
                continue
            token = re.sub(r"\s+", "", clean_edge_wrapped_token(match.group(1)))
            if not token:
                continue
            padded = token + "=" * (-len(token) % 4)
            try:
                decoded = base64.b64decode(padded, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                try:
                    standard = padded.replace("-", "+").replace("_", "/")
                    decoded = base64.b64decode(standard, validate=True).decode("utf-8")
                except (binascii.Error, UnicodeDecodeError, ValueError):
                    continue
            username, separator, password = decoded.partition(":")
            if not separator:
                continue
            _append_observation_credential(
                observation,
                known_entities,
                seen_relations,
                username,
                password,
                entity,
                extra_relations,
            )
    observation.relations.extend(extra_relations)


def _add_url_credentials(observation: ExtractedObservation) -> None:
    """Extract credentials embedded in endpoint URL userinfo and relate them to the endpoint."""
    known_entities = {entity.key for entity in observation.entities}
    seen_relations = {
        (relation.source, relation.target, relation.relation_type)
        for relation in observation.relations
    }
    extra_relations: list[RelationObservation] = []
    for entity in list(observation.entities):
        if entity.entity_type != "endpoint":
            continue
        try:
            parsed = urlsplit(entity.name)
        except ValueError:
            continue
        if parsed.username is None or parsed.password is None:
            continue
        username = unquote(parsed.username)
        password = unquote(parsed.password)
        if not username or not password:
            continue
        _append_observation_credential(
            observation,
            known_entities,
            seen_relations,
            username,
            password,
            entity,
            extra_relations,
        )
    observation.relations.extend(extra_relations)


def _add_structured_credentials(observation: ExtractedObservation) -> None:
    """Extract credential entities from nested auth/credential metadata mappings."""
    known_entities = {entity.key for entity in observation.entities}
    seen_relations = {
        (relation.source, relation.target, relation.relation_type)
        for relation in observation.relations
    }
    extra_relations: list[RelationObservation] = []
    auth_keys = {
        "auth",
        "authentication",
        "basicauth",
        "basicauthentication",
        "credentials",
        "credential",
        "authcredentials",
        "requestauth",
        "appauth",
    }

    def find_auth_mappings(mapping: object, depth: int) -> list[dict[str, object]]:
        found: list[dict[str, object]] = []
        if not isinstance(mapping, dict) or depth > 2:
            return found
        for raw_name, raw_value in mapping.items():
            normalized_key = "".join(
                char
                for char in camel_to_snake(clean_edge_wrapped_token(str(raw_name)))
                if char.isalnum()
            )
            if normalized_key in auth_keys:
                candidate = coerce_json_mapping(raw_value)
                if isinstance(candidate, dict):
                    found.append(candidate)
                elif isinstance(raw_value, list):
                    for item in raw_value:
                        candidate = coerce_json_mapping(item)
                        if isinstance(candidate, dict):
                            found.append(candidate)
            elif normalized_key in ("request", "response", "data", "payload"):
                nested = (
                    coerce_json_mapping(raw_value)
                    if isinstance(raw_value, str)
                    else raw_value
                )
                if isinstance(nested, dict):
                    found.extend(find_auth_mappings(nested, depth + 1))
        return found

    for entity in list(observation.entities):
        if entity.entity_type not in ("endpoint", "service"):
            continue
        for auth_mapping in find_auth_mappings(entity.attributes, 0):
            username = next(
                (
                    auth_mapping.get(key)
                    for key in ("username", "user", "login", "user_name", "userName")
                    if isinstance(auth_mapping.get(key), str)
                    and auth_mapping.get(key, "").strip()
                ),
                "",
            )
            password = next(
                (
                    auth_mapping.get(key)
                    for key in ("password", "pass", "passwd", "pwd", "secret")
                    if isinstance(auth_mapping.get(key), str)
                    and auth_mapping.get(key, "").strip()
                ),
                "",
            )
            if not isinstance(username, str) or not isinstance(password, str):
                continue
            username = clean_edge_wrapped_token(username).strip()
            password = normalize_secret_value(password)
            if not username or not password:
                continue
            _append_observation_credential(
                observation,
                known_entities,
                seen_relations,
                username,
                password,
                entity,
                extra_relations,
            )
    observation.relations.extend(extra_relations)


def _merge_surface_attribute_values(
    canonical_key: str, existing: Any, incoming: Any
) -> Any:
    if canonical_key in ("methods", "params"):
        return [*surface_list_items(existing), *surface_list_items(incoming)]
    if canonical_key in ("headers", "response_headers"):
        existing_map = _coerce_header_map(existing)
        incoming_map = _coerce_header_map(incoming)
        if existing_map is not None and incoming_map is not None:
            existing_value = existing_map or {}
            incoming_value = incoming_map
            merged = dict(existing_value)
            for header_name, header_value in incoming_value.items():
                clean_name = str(header_name).strip()
                if not clean_name:
                    continue
                clean_value = clean_header_value(header_value)
                lowered = clean_name.lower()
                for existing_name in list(merged):
                    if str(existing_name).strip().lower() == lowered:
                        merged.pop(existing_name)
                merged[clean_name] = clean_value
            return merged
        if incoming_map is not None:
            return incoming_map
        return existing
    if canonical_key in ("module", "role", "username", "content_type", "content-type", "mime_type", "mime-type", "verified"):
        if canonical_key == "verified":
            valid_existing = isinstance(existing, (bool, str)) and (
                not isinstance(existing, str)
                or bool(strip_markdown_wrappers(existing).strip())
            )
        else:
            valid_existing = isinstance(existing, str) and bool(
                strip_markdown_wrappers(existing).strip()
            )
        return existing if valid_existing else incoming
    if canonical_key == "response":
        if isinstance(incoming, dict) and not isinstance(existing, dict):
            return incoming
        if not (isinstance(existing, dict) and isinstance(incoming, dict)):
            return existing
        merged_response = dict(existing)
        for subkey, subvalue in incoming.items():
            if subkey in ("headers", "response_headers"):
                existing_map = _coerce_header_map(merged_response.get(subkey)) or {}
                incoming_map = _coerce_header_map(subvalue)
                if incoming_map is not None:
                    merged_headers = dict(existing_map)
                    for header_name, header_value in incoming_map.items():
                        clean_name = str(header_name).strip()
                        if not clean_name:
                            continue
                        clean_value = (
                            clean_header_value(header_value)
                        )
                        lowered = clean_name.lower()
                        for existing_name in list(merged_headers):
                            if str(existing_name).strip().lower() == lowered:
                                merged_headers.pop(existing_name)
                        merged_headers[clean_name] = clean_value
                    merged_response[subkey] = merged_headers
                else:
                    merged_response[subkey] = subvalue
            else:
                merged_response[subkey] = subvalue
        return merged_response
    return existing

STATIC_CONTENT_TYPE_PREFIXES = (
    "image/", "audio/", "video/", "font/", "text/css", "application/javascript",
    "text/javascript", "application/x-javascript", "text/ecmascript",
    "application/ecmascript",
    "application/wasm", "application/pdf", "application/font",
    "application/x-font", "application/vnd.ms-fontobject",
    "application/vnd.ms-opentype",
    "application/manifest+json", "application/zip", "application/gzip", "application/x-tar",
    "application/x-gzip", "application/x-7z-compressed",
    "application/vnd.rar", "application/x-rar",
    "application/vnd.apple.mpegurl", "application/x-mpegurl",
    "application/dash+xml", "application/x-shockwave-flash",
    "text/x-scss", "text/x-sass", "text/less",
)


def _content_type_values(
    attributes: dict[str, object], *, depth: int = 0
) -> list[object]:
    content_type_keys = ("content_type", "content-type", "mime_type", "mime-type")
    nested_keys = ("headers", "response_headers", "response", "data", "payload")
    candidates: list[object] = []
    for key, value in attributes.items():
        canonical_key = canonical_attribute_key(key)
        if canonical_key in content_type_keys:
            candidates.append(value)
            continue
        if depth < 4 and canonical_key in nested_keys:
            nested = coerce_json_mapping(value) if isinstance(value, str) else value
            if isinstance(nested, dict):
                candidates.extend(_content_type_values(nested, depth=depth + 1))
            elif isinstance(nested, list):
                for item in nested:
                    if not isinstance(item, str) or ":" not in item:
                        continue
                    header_name, header_value = item.split(":", 1)
                    if canonical_attribute_key(header_name.strip()) in content_type_keys:
                        candidates.append(clean_header_value(header_value))
    return candidates


def _has_static_content_type(attributes: dict[str, object] | None) -> bool:
    if not attributes:
        return False
    for value in _content_type_values(attributes):
        values = value if isinstance(value, list) else [value]
        for item in values:
            if not isinstance(item, str):
                continue
            content_type = normalize_content_type_value(item).split(";", 1)[0].strip().lower()
            if content_type.startswith(STATIC_CONTENT_TYPE_PREFIXES):
                return True
    return False


def _params_from_request_value(value: object) -> set[str]:
    params: set[str] = set()
    if isinstance(value, str):
        stripped = value.lstrip("\ufeff").strip()
        if not stripped:
            return params
        if stripped.startswith(("{", "[")):
            try:
                decoded = load_json_tolerant(stripped)
            except (json.JSONDecodeError, ValueError):
                return params
            if decoded is not None:
                return _params_from_request_value(decoded)
        if stripped.lower().startswith(("http://", "https://", "/")):
            return set(extract_url_params(stripped))
        if "?" in stripped or "=" in stripped or "&" in stripped or ";" in stripped:
            query_text = stripped.lstrip("/")
            if not query_text.startswith("?"):
                query_text = "?" + query_text
            return set(extract_url_params(f"https://local/{query_text}"))
        for token in re.split(r"[,;\s]+", stripped):
            cleaned = normalize_parameter_name(token)
            if cleaned:
                params.add(cleaned)
        return params
    if isinstance(value, dict):
        for key in value:
            cleaned = normalize_parameter_name(str(key))
            if cleaned:
                params.add(cleaned)
        return params
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                candidate_name = next(
                    (
                        item.get(key)
                        for key in ("name", "key", "param", "parameter")
                        if isinstance(item.get(key), str) and item.get(key, "").strip()
                    ),
                    None,
                )
                if isinstance(candidate_name, str):
                    cleaned = normalize_parameter_name(candidate_name)
                    if cleaned:
                        params.add(cleaned)
                    continue
            params.update(_params_from_request_value(item))
    return params


HTML_MARKUP_KEYS = frozenset({
    "body",
    "bodytext",
    "html",
    "htmlbody",
    "content",
    "data",
    "payload",
    "text",
    "responsebody",
    "responsehtml",
    "responsetext",
    "responsedata",
    "rawbody",
    "rawhtml",
    "page",
    "pagecontent",
    "markup",
    "document",
    "documentbody",
})
HTML_TAG_BODY = r"""(?:[^>"']|"[^"]*"|'[^']*')*"""
HTML_ATTR_PATTERN = re.compile(
    r"""(?:^|\s)([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))""",
    re.IGNORECASE,
)
CSP_URL_DIRECTIVES = frozenset(
    {
        "default-src",
        "script-src",
        "script-src-elem",
        "script-src-attr",
        "style-src",
        "style-src-elem",
        "style-src-attr",
        "img-src",
        "connect-src",
        "font-src",
        "media-src",
        "object-src",
        "frame-src",
        "child-src",
        "worker-src",
        "manifest-src",
        "form-action",
        "frame-ancestors",
        "navigate-to",
        "prefetch-src",
        "report-uri",
    }
)


def _html_markup_values(attributes: dict[str, object]) -> list[str]:
    markup_values: list[str] = []

    def collect(mapping: object, depth: int) -> None:
        if not isinstance(mapping, dict) or depth > 2:
            return
        for raw_name, raw_value in mapping.items():
            normalized_key = "".join(
                char
                for char in camel_to_snake(clean_edge_wrapped_token(str(raw_name)))
                if char.isalnum()
            )
            if normalized_key in ("response", "request", "data", "payload"):
                nested = (
                    coerce_json_mapping(raw_value)
                    if isinstance(raw_value, str)
                    else raw_value
                )
                if isinstance(nested, dict):
                    collect(nested, depth + 1)
                    continue
            if normalized_key not in HTML_MARKUP_KEYS:
                continue
            if isinstance(raw_value, str):
                markup_values.append(raw_value)
            elif isinstance(raw_value, list):
                markup_values.extend(
                    item for item in raw_value if isinstance(item, str)
                )

    collect(attributes, 0)
    return markup_values


def _srcset_urls(value: str) -> list[str]:
    """Parse srcset URL candidates without splitting embedded data-URI commas."""
    urls: list[str] = []
    for match in re.finditer(
        r"(?:^|,)\s*(data:[^\s]+|[^\s,]+)(?:\s+[^,]+)?(?=,|$)", value
    ):
        candidate = match.group(1).strip()
        if candidate and not candidate.lower().startswith(("data:", "blob:")):
            urls.append(candidate)
    return urls


def _strip_html_comments(markup: str) -> str:
    return re.sub(r"<!--.*?-->", " ", markup, flags=re.DOTALL)


def _iter_html_markup(markup_values: list[str], depth: int = 0):
    """Yield markup strings plus embedded iframe srcdoc documents recursively."""
    for raw_markup in markup_values:
        markup = _strip_html_comments(raw_markup)
        yield markup
        if depth >= 2 or "srcdoc" not in markup.lower():
            continue
        for frame_match in re.finditer(
            rf"<\s*(iframe|frame)\b({HTML_TAG_BODY})>", markup, re.IGNORECASE
        ):
            frame_attrs = _parse_html_attributes(frame_match.group(2))
            srcdoc = frame_attrs.get("srcdoc", "").strip()
            if srcdoc:
                yield from _iter_html_markup([srcdoc], depth + 1)


def _parse_html_attributes(attribute_text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for match in HTML_ATTR_PATTERN.finditer(attribute_text):
        value = next(
            (group for group in match.groups()[1:] if group is not None),
            "",
        )
        parsed[match.group(1).lower()] = html.unescape(value)
    return parsed


def extract_html_surface(attributes: dict[str, object]) -> tuple[list[str], list[str]]:
    """Extract form methods and input parameter names from HTML response bodies."""
    methods: set[str] = set()
    params: set[str] = set()
    tag_pattern = re.compile(
        rf"<\s*(form|button|input|select|textarea)\b({HTML_TAG_BODY})>",
        re.IGNORECASE,
    )
    for raw_markup in _iter_html_markup(_html_markup_values(attributes)):
        markup = _strip_html_comments(raw_markup)
        if "<" not in markup:
            continue
        for tag_match in tag_pattern.finditer(markup):
            tag_name = tag_match.group(1).lower()
            tag_attributes = _parse_html_attributes(tag_match.group(2))
            if tag_name == "form":
                raw_method = tag_attributes.get("method", "") or tag_attributes.get(
                    "data-method", ""
                )
                if raw_method.strip():
                    methods.update(_method_tokens(raw_method))
                else:
                    methods.add("GET")
            else:
                if tag_name in ("button", "input"):
                    raw_form_method = tag_attributes.get("formmethod", "") or tag_attributes.get(
                        "data-method", ""
                    )
                    if raw_form_method.strip():
                        methods.update(_method_tokens(raw_form_method))
                raw_name = tag_attributes.get("name", "")
                lowered_name = raw_name.strip().lower()
                if lowered_name in ("_method", "x-http-method-override"):
                    raw_value = tag_attributes.get("value", "")
                    if raw_value.strip():
                        methods.update(_method_tokens(raw_value))
                    continue
                clean_param = normalize_parameter_name(raw_name)
                if clean_param:
                    params.add(clean_param)
    return sorted(methods), sorted(params)


def extract_html_base(attributes: dict[str, object]) -> str:
    """Return the first HTML base href value found in markup values, if any."""
    base_pattern = re.compile(rf"<\s*base\b({HTML_TAG_BODY})>", re.IGNORECASE)
    for raw_markup in _iter_html_markup(_html_markup_values(attributes)):
        markup = _strip_html_comments(raw_markup)
        for base_match in base_pattern.finditer(markup):
            base_attrs = _parse_html_attributes(base_match.group(1))
            href = base_attrs.get("href", "").strip()
            if href:
                return href
    return ""


def extract_html_links(
    attributes: dict[str, object],
) -> list[tuple[str, list[str], list[str]]]:
    """Extract form actions and navigational links from HTML markup values."""
    links: list[tuple[str, list[str], list[str]]] = []
    form_pattern = re.compile(
        rf"<form\b({HTML_TAG_BODY})>(.*?)</form>", re.IGNORECASE | re.DOTALL
    )
    input_pattern = re.compile(
        rf"<\s*(input|select|textarea)\b({HTML_TAG_BODY})>", re.IGNORECASE
    )
    link_tag_pattern = re.compile(
        rf"<\s*(a|area|link|script|iframe|meta|embed|source|object|img|video|audio|track|button|input|blockquote|q|ins|del|use|image)\b({HTML_TAG_BODY})>",
        re.IGNORECASE,
    )
    for raw_markup in _iter_html_markup(_html_markup_values(attributes)):
        markup = _strip_html_comments(raw_markup)
        seen_forms: set[tuple[str, tuple[str, ...], tuple[str, ...]]] = set()
        closed_forms: list[tuple[int, int, list[str]]] = []
        for form_match in form_pattern.finditer(markup):
            form_attrs = _parse_html_attributes(form_match.group(1))
            action = form_attrs.get("action", "").strip()
            raw_method = form_attrs.get("method", "") or form_attrs.get("data-method", "")
            methods = _method_tokens(raw_method) if raw_method.strip() else {"GET"}
            params: set[str] = set()
            for input_match in input_pattern.finditer(form_match.group(2)):
                input_attrs = _parse_html_attributes(input_match.group(2))
                raw_name = input_attrs.get("name", "")
                if raw_name.strip().lower() in ("_method", "x-http-method-override"):
                    raw_value = input_attrs.get("value", "")
                    if raw_value.strip():
                        methods = set(methods)
                        methods.update(_method_tokens(raw_value))
                    continue
                clean_param = normalize_parameter_name(raw_name)
                if clean_param:
                    params.add(clean_param)
            form_methods = sorted(methods)
            closed_forms.append((form_match.start(), form_match.end(), form_methods))
            if not action:
                continue
            entry = (action, tuple(form_methods), tuple(sorted(params)))
            if entry not in seen_forms:
                seen_forms.add(entry)
                links.append((action, list(entry[1]), list(entry[2])))
        seen_links: set[tuple[str, tuple[str, ...]]] = set()
        for unclosed_form in re.finditer(
            rf"<\s*form\b({HTML_TAG_BODY})>", markup, re.IGNORECASE
        ):
            if any(
                start <= unclosed_form.start() < end
                for start, end, _ in closed_forms
            ):
                continue
            form_attrs = _parse_html_attributes(unclosed_form.group(1))
            action = form_attrs.get("action", "").strip()
            if not action:
                continue
            raw_method = form_attrs.get("method", "") or form_attrs.get("data-method", "")
            methods = (
                sorted(_method_tokens(raw_method))
                if raw_method.strip()
                else ["GET"]
            )
            link_key = (action, tuple(methods))
            if link_key not in seen_links:
                seen_links.add(link_key)
                links.append((action, methods, []))
        for lazy_match in re.finditer(
            r"""(?is)\bdata-(src|href|url|srcset)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
            markup,
        ):
            lazy_value = html.unescape(
                next((group for group in lazy_match.groups()[1:] if group is not None), "")
            ).strip()
            if not lazy_value:
                continue
            lazy_targets = (
                _srcset_urls(lazy_value)
                if lazy_match.group(1).lower() == "srcset"
                else [lazy_value]
            )
            for lazy_target in lazy_targets:
                if not lazy_target or lazy_target.startswith(("#", "javascript:", "mailto:", "tel:")):
                    continue
                lazy_key = (lazy_target, ())
                if lazy_key not in seen_links:
                    seen_links.add(lazy_key)
                    links.append((lazy_target, [], []))
        for htmx_match in re.finditer(
            r"""(?is)\b(?:data-)?hx-(get|post|put|patch|delete|options|head)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
            markup,
        ):
            htmx_value = html.unescape(
                next((group for group in htmx_match.groups()[1:] if group is not None), "")
            ).strip()
            if not htmx_value:
                continue
            htmx_methods = [htmx_match.group(1).upper()]
            htmx_key = (htmx_value, tuple(htmx_methods))
            if htmx_key not in seen_links:
                seen_links.add(htmx_key)
                links.append((htmx_value, htmx_methods, []))
        for robots_match in re.finditer(
            r"(?im)^\s*(?:allow|disallow|sitemap)\s*:\s*(\S+)", markup
        ):
            robots_target = robots_match.group(1).strip()
            if not robots_target:
                continue
            if any(char in robots_target for char in "*$"):
                robots_target = re.split(r"[*$]", robots_target, maxsplit=1)[0].strip()
                if not robots_target or not robots_target.strip("/"):
                    continue
            link_key = (robots_target, ())
            if link_key not in seen_links:
                seen_links.add(link_key)
                links.append((robots_target, [], []))
        for loc_match in re.finditer(
            r"<(?:[A-Za-z0-9_]+:)?(?:loc|content_loc|thumbnail_loc)>\s*(.*?)\s*</(?:[A-Za-z0-9_]+:)?(?:loc|content_loc|thumbnail_loc)>",
            markup,
            re.IGNORECASE | re.DOTALL,
        ):
            raw_loc = loc_match.group(1).strip()
            cdata_match = re.fullmatch(
                r"<!\[CDATA\[(.*?)\]\]>", raw_loc, re.IGNORECASE | re.DOTALL
            )
            if cdata_match is not None:
                raw_loc = cdata_match.group(1).strip()
            target = html.unescape(raw_loc).strip()
            link_key = (target, ())
            if target and link_key not in seen_links:
                seen_links.add(link_key)
                links.append((target, [], []))
        for xml_text_link in re.finditer(
            r"<(?:[A-Za-z0-9_]+:)?link\b[^>]*>\s*([^<]+?)\s*</(?:[A-Za-z0-9_]+:)?link>",
            markup,
            re.IGNORECASE | re.DOTALL,
        ):
            target = html.unescape(xml_text_link.group(1)).strip()
            lowered_target = target.lower()
            if (
                not target
                or lowered_target.startswith(
                    ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                )
                or not target.startswith(("/", "./", "../", "//"))
                and not lowered_target.startswith(("http://", "https://"))
            ):
                continue
            link_key = (target, ())
            if link_key not in seen_links:
                seen_links.add(link_key)
                links.append((target, [], []))
        for tag_match in link_tag_pattern.finditer(markup):
            tag_name = tag_match.group(1).lower()
            tag_attrs = _parse_html_attributes(tag_match.group(2))
            link_methods: list[str] = []
            if tag_name == "meta":
                http_equiv = tag_attrs.get("http-equiv", "").strip().lower()
                meta_name = (
                    tag_attrs.get("property")
                    or tag_attrs.get("name")
                    or tag_attrs.get("itemprop")
                    or ""
                ).strip().lower()
                content = tag_attrs.get("content", "").strip()
                if http_equiv in (
                    "content-security-policy",
                    "content-security-policy-report-only",
                ):
                    for directive in content.split(";"):
                        tokens = directive.strip().split()
                        if not tokens or tokens[0].lower() not in CSP_URL_DIRECTIVES:
                            continue
                        for token in tokens[1:]:
                            csp_url = token.strip().strip("'\"")
                            lowered_csp = csp_url.lower()
                            if (
                                not csp_url
                                or csp_url == "*"
                                or lowered_csp in ("self", "none")
                                or lowered_csp.startswith(
                                    ("data:", "blob:", "javascript:", "about:", "file:")
                                )
                                or "*" in csp_url
                                or not csp_url.startswith(("./", "../", "/", "//"))
                                and not lowered_csp.startswith(("http://", "https://"))
                            ):
                                continue
                            links.append((csp_url, [], []))
                    continue
                if http_equiv in ("refresh", "location", "redirect"):
                    refresh_match = re.search(
                        r"(?i)url\s*=\s*['\"]?([^'\";\s>]+)",
                        content,
                    )
                    if refresh_match is not None:
                        target = refresh_match.group(1).strip("'\"").strip()
                    elif http_equiv == "refresh" and ";" in content:
                        target = content.rsplit(";", 1)[-1].strip().strip("'\"").strip()
                    else:
                        target = content.strip("'\"").strip()
                elif meta_name in (
                    "og:url",
                    "twitter:url",
                    "url",
                    "canonical",
                    "identifier-uri",
                    "og:image",
                    "og:image:url",
                    "og:image:secure_url",
                    "og:video",
                    "og:video:url",
                    "og:video:secure_url",
                    "og:audio",
                    "og:audio:url",
                    "og:audio:secure_url",
                    "twitter:image",
                    "twitter:image:src",
                    "twitter:player",
                    "twitter:player:stream",
                    "image",
                    "thumbnail",
                    "msapplication-config",
                ):
                    target = content
                else:
                    continue
            else:
                extra_targets: list[tuple[str, list[str]]] = []
                if tag_name == "object":
                    target = tag_attrs.get("data", "").strip()
                elif tag_name in (
                    "script",
                    "iframe",
                    "embed",
                    "source",
                    "img",
                    "video",
                    "audio",
                    "track",
                ):
                    target = (
                        tag_attrs.get("src")
                        or tag_attrs.get("href")
                        or tag_attrs.get("xlink:href")
                        or ""
                    ).strip()
                elif tag_name in ("button", "input"):
                    form_target = tag_attrs.get("formaction", "").strip()
                    image_src = (
                        tag_attrs.get("src", "").strip()
                        if tag_name == "input"
                        and tag_attrs.get("type", "").strip().lower() == "image"
                        else ""
                    )
                    target = form_target or image_src
                    if form_target and image_src and image_src != form_target:
                        extra_targets.append((image_src, []))
                    raw_button_method = tag_attrs.get("formmethod", "") or tag_attrs.get(
                        "data-method", ""
                    )
                    if form_target and raw_button_method:
                        link_methods = sorted(_method_tokens(raw_button_method))
                    elif form_target:
                        for form_start, form_end, form_methods in closed_forms:
                            if form_start <= tag_match.start() < form_end:
                                link_methods = list(form_methods)
                                break
                        else:
                            link_methods = ["GET"]
                elif tag_name in ("blockquote", "q", "ins", "del"):
                    target = tag_attrs.get("cite", "").strip()
                elif tag_name in ("use", "image"):
                    target = (
                        tag_attrs.get("href") or tag_attrs.get("xlink:href") or ""
                    ).strip()
                else:
                    target = (
                        tag_attrs.get("href") or tag_attrs.get("xlink:href") or ""
                    ).strip()
                if tag_name in ("a", "area") and tag_attrs.get("data-method"):
                    link_methods = sorted(_method_tokens(tag_attrs["data-method"]))
                if tag_name == "video":
                    poster = tag_attrs.get("poster", "").strip()
                    if poster:
                        extra_targets.append((poster, []))
                for srcset_key in ("srcset", "imagesrcset"):
                    for srcset_url in _srcset_urls(tag_attrs.get(srcset_key, "")):
                        extra_targets.append((srcset_url, []))
                if tag_name in ("a", "area"):
                    for ping_target in tag_attrs.get("ping", "").split():
                        ping_target = ping_target.strip()
                        if ping_target:
                            extra_targets.append((ping_target, []))
                for extra_target, extra_methods in extra_targets:
                    extra_key = (extra_target, tuple(extra_methods))
                    if extra_key not in seen_links:
                        seen_links.add(extra_key)
                        links.append((extra_target, extra_methods, []))
            link_key = (target, tuple(link_methods))
            if target and link_key not in seen_links:
                seen_links.add(link_key)
                links.append((target, link_methods, []))
        css_targets: list[str] = []
        for css_match in re.finditer(
            r"url\(\s*['\"]?([^'\")\s]+)['\"]?\s*\)", markup, re.IGNORECASE
        ):
            css_targets.append(html.unescape(css_match.group(1)).strip())
        for import_match in re.finditer(
            r"@import\s+['\"]([^'\"]+)['\"]", markup, re.IGNORECASE
        ):
            css_targets.append(html.unescape(import_match.group(1)).strip())
        for image_set_match in re.finditer(
            r"image-set\(([^()]*)\)", markup, re.IGNORECASE
        ):
            image_set_body = image_set_match.group(1)
            for candidate in re.findall(r"['\"]([^'\"]+)['\"]", image_set_body):
                css_targets.append(html.unescape(candidate).strip())
            for candidate in _srcset_urls(image_set_body):
                if candidate.lower().startswith("url("):
                    continue
                css_targets.append(html.unescape(candidate).strip())
        for css_target in css_targets:
            lowered_target = css_target.lower()
            if (
                not css_target
                or lowered_target.startswith(("data:", "javascript:", "about:", "#"))
                or any(ch.isspace() for ch in css_target)
            ):
                continue
            link_key = (css_target, ())
            if link_key not in seen_links:
                seen_links.add(link_key)
                links.append((css_target, [], []))
    return links

def params_from_template_metadata(attributes: dict[str, object]) -> list[str]:
    """Extract path parameter names from endpoint route/template metadata fields."""
    template_keys = {
        "pathtemplate",
        "routetemplate",
        "urltemplate",
        "uritemplate",
        "template",
        "route",
        "pathpattern",
        "routepattern",
    }
    params: set[str] = set()
    for raw_name, raw_value in attributes.items():
        normalized_key = "".join(
            char for char in camel_to_snake(clean_edge_wrapped_token(str(raw_name)))
            if char.isalnum()
        )
        if normalized_key in template_keys and isinstance(raw_value, str):
            params.update(extract_url_params(raw_value))
    return sorted(params)


def params_from_request_metadata(attributes: dict[str, object]) -> list[str]:
    """Extract query/path parameter names from nested request metadata."""
    request = coerce_json_mapping(attributes.get("request"))
    if not isinstance(request, dict):
        return []
    params: set[str] = set()
    url_keys = {"url", "uri", "endpoint", "requesturl", "targeturl", "urltemplate", "path"}
    query_keys = {
        "query",
        "querystring",
        "queryparams",
        "search",
        "searchparams",
        "urlquery",
        "requestquery",
    }
    body_keys = {
        "body",
        "json",
        "data",
        "form",
        "formdata",
        "formparams",
        "bodyparams",
        "postdata",
        "payload",
        "fields",
    }
    for raw_name, raw_value in request.items():
        normalized_key = "".join(
            char for char in camel_to_snake(clean_edge_wrapped_token(str(raw_name)))
            if char.isalnum()
        )
        if canonical_attribute_key(raw_name) == "params" or normalized_key in query_keys:
            if normalized_key in (
                "query",
                "graphql",
                "graphqlquery",
                "graphql_query",
            ) and isinstance(raw_value, str):
                continue
            params.update(_params_from_request_value(raw_value))
        elif normalized_key in body_keys or normalized_key == "variables":
            if normalized_key == "variables":
                params.update(_params_from_request_value(raw_value))
                continue
            body_value = (
                coerce_json_mapping(raw_value)
                if isinstance(raw_value, str)
                else raw_value
            )
            if (
                isinstance(body_value, dict)
                and "query" in body_value
                and set(body_value)
                <= {"query", "variables", "operationName", "extensions"}
            ):
                variables = body_value.get("variables")
                if isinstance(variables, dict):
                    params.update(_params_from_request_value(variables))
                continue
            params.update(_params_from_request_value(raw_value))
        elif normalized_key in url_keys and isinstance(raw_value, str):
            params.update(extract_url_params(raw_value))
    return sorted(params)


def clean_header_value(value: object) -> object:
    """Trim outer whitespace and a leading BOM from a header value while preserving type."""
    if isinstance(value, str):
        return value.lstrip("\ufeff").strip()
    return value


def header_lookup_name(value: object) -> str:
    normalized = camel_to_snake(clean_edge_wrapped_token(str(value)))
    return re.sub(r"[\s_-]+", "-", normalized).strip("-:.,;")


def _method_tokens(value: object) -> set[str]:
    methods: set[str] = set()
    values = value if isinstance(value, list) else [value]
    for item in values:
        if not isinstance(item, str):
            continue
        for token in re.split(r"[,\s;|/]+", item):
            method = normalize_http_method(token)
            if method and re.fullmatch(r"[A-Z][A-Z0-9_-]{0,31}", method):
                methods.add(method)
    return methods


def _allow_header_methods(headers: object) -> set[str]:
    methods: set[str] = set()
    if not isinstance(headers, dict):
        return methods
    for name, value in headers.items():
        if header_lookup_name(name) not in (
            "allow",
            "access-control-allow-methods",
            "x-http-method-override",
            "x-method-override",
            "x-http-method",
        ):
            continue
        methods.update(_method_tokens(value))
    return methods


def methods_from_allow_headers(attributes: dict[str, object]) -> list[str]:
    methods: set[str] = set()

    def collect(mapping: object, depth: int) -> None:
        if not isinstance(mapping, dict) or depth > 2:
            return
        for raw_name, raw_value in mapping.items():
            normalized_name = header_lookup_name(raw_name)
            if normalized_name in (
                "allow",
                "access-control-allow-methods",
                "x-http-method-override",
                "x-method-override",
                "x-http-method",
            ):
                methods.update(_method_tokens(raw_value))
            elif canonical_attribute_key(raw_name) == "methods":
                methods.update(_method_tokens(raw_value))
            elif normalized_name in (
                "route",
                "path",
                "endpoint",
                "uri",
                "url",
                "requestline",
                "request-line",
            ) and isinstance(raw_value, str):
                request_line_match = re.match(
                    r"^\s*([A-Za-z]{3,16})\s+[/\w]", raw_value
                )
                if request_line_match is not None:
                    methods.update(_method_tokens(request_line_match.group(1)))
        for field in ("headers", "response_headers"):
            methods.update(_allow_header_methods(mapping.get(field)))
        for field in ("response", "request", "data", "payload"):
            nested = coerce_json_mapping(mapping.get(field))
            if nested is not None:
                collect(nested, depth + 1)

    collect(attributes, 0)
    return sorted(methods)


def _header_field_values(
    attributes: dict[str, object], names: set[str], *, depth: int = 0
) -> list[str]:
    if depth > 2:
        return []
    normalized_names = {header_lookup_name(name) for name in names}
    values: list[str] = []
    for raw_name, raw_value in attributes.items():
        if header_lookup_name(raw_name) not in normalized_names:
            continue
        if isinstance(raw_value, str):
            values.append(raw_value)
        elif isinstance(raw_value, list):
            values.extend(item for item in raw_value if isinstance(item, str))
    for field in ("headers", "response_headers"):
        headers = attributes.get(field)
        if isinstance(headers, dict):
            for raw_name, raw_value in headers.items():
                if header_lookup_name(raw_name) not in normalized_names:
                    continue
                if isinstance(raw_value, str):
                    values.append(raw_value)
                elif isinstance(raw_value, list):
                    values.extend(item for item in raw_value if isinstance(item, str))
        elif isinstance(headers, list):
            for item in headers:
                if not isinstance(item, str) or ":" not in item:
                    continue
                raw_name, raw_value = item.split(":", 1)
                if header_lookup_name(raw_name) in normalized_names:
                    values.append(raw_value.strip())
    for nested_field in ("response", "request", "data", "payload"):
        nested = coerce_json_mapping(attributes.get(nested_field))
        if nested is not None:
            values.extend(_header_field_values(nested, names, depth=depth + 1))
    return values


def _add_header_discovered_endpoints(observation: ExtractedObservation) -> None:
    """Resolve redirect/link metadata into endpoint observations and provenance."""
    endpoints_by_key = {
        (entity.entity_type, endpoint_canonical_key(entity.name)): entity
        for entity in observation.entities
        if entity.entity_type == "endpoint"
    }
    seen_relations = {
        (relation.source, relation.target, relation.relation_type)
        for relation in observation.relations
    }
    extra: list[EntityObservation] = []
    for entity in list(observation.entities):
        candidates = [
            value.strip()
            for value in _header_field_values(
                entity.attributes,
                {
                    "location",
                    "content-location",
                    "redirect",
                    "redirect_url",
                    "redirect_location",
                    "x-original-url",
                    "x-rewrite-url",
                    "x-accel-redirect",
                    "x-sendfile",
                    "x-forwarded-path",
                    "x-forwarded-url",
                },
            )
        ]
        for link_value in _header_field_values(entity.attributes, {"link"}):
            candidates.extend(value.strip() for value in re.findall(r"<([^>]+)>", link_value))
        for refresh_value in _header_field_values(entity.attributes, {"refresh"}):
            refresh_match = re.search(r"(?i)\burl\s*=\s*(.+)$", refresh_value.strip())
            if refresh_match:
                candidates.append(refresh_match.group(1).strip().strip("\"'"))
        parent_url = (
            entity.name
            if entity.entity_type == "endpoint"
            and entity.name.lower().startswith(("http://", "https://", "/"))
            else ""
        )
        try:
            parent_header_host = (urlsplit(parent_url).hostname or "").lower() if parent_url else ""
        except ValueError:
            parent_header_host = ""
        for csp_value in _header_field_values(
            entity.attributes,
            {"content-security-policy", "content-security-policy-report-only"},
        ):
            for directive in csp_value.split(";"):
                tokens = directive.strip().split()
                if not tokens or tokens[0].lower() not in CSP_URL_DIRECTIVES:
                    continue
                for token in tokens[1:]:
                    csp_url = token.strip().strip("'\"")
                    lowered_csp = csp_url.lower()
                    if (
                        not csp_url
                        or csp_url == "*"
                        or lowered_csp in ("self", "none")
                        or lowered_csp.startswith(
                            ("data:", "blob:", "javascript:", "about:", "file:")
                        )
                        or "*" in csp_url
                        or "://" not in csp_url
                        and not csp_url.startswith("/")
                    ):
                        continue
                    if csp_url.lower().startswith(("http://", "https://")):
                        try:
                            csp_host = (urlsplit(csp_url).hostname or "").lower()
                        except ValueError:
                            continue
                        if parent_header_host and csp_host != parent_header_host:
                            continue
                    candidates.append(csp_url)
        for raw_url in candidates:
            cleaned_url = strip_url_wrappers(raw_url)
            if not cleaned_url or any(ch.isspace() for ch in cleaned_url):
                continue
            if cleaned_url.startswith("//"):
                if not parent_url:
                    continue
                resolved = urljoin(parent_url, cleaned_url)
                if not resolved.lower().startswith(("http://", "https://")):
                    continue
                cleaned_url = resolved
            elif cleaned_url.startswith("/") and parent_url:
                cleaned_url = urljoin(parent_url, cleaned_url)
            elif not cleaned_url.lower().startswith(("http://", "https://", "/")):
                if not parent_url:
                    continue
                resolved = urljoin(parent_url, cleaned_url)
                if not resolved.lower().startswith(("http://", "https://", "/")):
                    continue
                cleaned_url = resolved
            name = _canonical_entity_name("endpoint", cleaned_url)
            if name is None:
                continue
            key = ("endpoint", endpoint_canonical_key(name))
            params = extract_url_params(cleaned_url)
            known_endpoint = endpoints_by_key.get(key)
            if known_endpoint is not None:
                if params:
                    existing_params = known_endpoint.attributes.get("params")
                    merged_params = set(params)
                    if isinstance(existing_params, list):
                        merged_params.update(
                            item for item in existing_params if isinstance(item, str) and item
                        )
                    known_endpoint.attributes["params"] = sorted(merged_params)
                if known_endpoint.key != entity.key:
                    relation = RelationObservation(
                        known_endpoint.key, entity.key, "discovered_from"
                    )
                    relation_key = (relation.source, relation.target, relation.relation_type)
                    if relation_key not in seen_relations:
                        seen_relations.add(relation_key)
                        observation.relations.append(relation)
                continue
            attrs = {"params": params} if params else {}
            discovered = EntityObservation(
                "endpoint",
                name,
                attrs,
                max(entity.confidence, TEXT_FALLBACK_CONFIDENCE),
            )
            endpoints_by_key[key] = discovered
            extra.append(discovered)
            if discovered.key != entity.key:
                relation = RelationObservation(
                    discovered.key, entity.key, "discovered_from"
                )
                relation_key = (relation.source, relation.target, relation.relation_type)
                if relation_key not in seen_relations:
                    seen_relations.add(relation_key)
                    observation.relations.append(relation)
    observation.entities.extend(extra)


def _add_html_discovered_endpoints(observation: ExtractedObservation) -> None:
    """Resolve form actions and links in HTML bodies into endpoint observations."""
    endpoints_by_key = {
        (entity.entity_type, endpoint_canonical_key(entity.name)): entity
        for entity in observation.entities
        if entity.entity_type == "endpoint"
    }
    seen_relations = {
        (relation.source, relation.target, relation.relation_type)
        for relation in observation.relations
    }
    extra: list[EntityObservation] = []
    skipped_prefixes = (
        "#",
        "javascript:",
        "mailto:",
        "data:",
        "tel:",
        "about:",
        "blob:",
    )
    for entity in list(observation.entities):
        if entity.entity_type != "endpoint":
            continue
        parent_url = entity.name
        if not parent_url.lower().startswith(("http://", "https://", "/")):
            continue
        try:
            parent_host = (urlsplit(parent_url).hostname or "").lower()
        except ValueError:
            parent_host = ""
        base_href = extract_html_base(entity.attributes)
        resolution_base = (
            urljoin(parent_url, strip_url_wrappers(base_href))
            if base_href
            else parent_url
        )
        for raw_url, methods, params in extract_html_links(entity.attributes):
            cleaned = strip_url_wrappers(raw_url)
            lowered = cleaned.lower()
            if not cleaned or any(ch.isspace() for ch in cleaned):
                continue
            if lowered.startswith(skipped_prefixes):
                continue
            if lowered.startswith(("http://", "https://", "/")) or cleaned.startswith("//"):
                resolved = urljoin(resolution_base, cleaned) if cleaned.startswith("/") else cleaned
                if cleaned.startswith("//"):
                    resolved = urljoin(resolution_base, cleaned)
            else:
                resolved = urljoin(resolution_base, cleaned)
            if not resolved.lower().startswith(("http://", "https://", "/")):
                continue
            if parent_host and resolved.lower().startswith(("http://", "https://")):
                try:
                    resolved_host = (urlsplit(resolved).hostname or "").lower()
                except ValueError:
                    continue
                if resolved_host and resolved_host != parent_host:
                    continue
            name = _canonical_entity_name("endpoint", resolved)
            if name is None:
                continue
            if len(extra) >= 50:
                break
            url_params = extract_url_params(resolved)
            if url_params:
                params = sorted(set(params) | set(url_params))
            key = ("endpoint", endpoint_canonical_key(name))
            known_endpoint = endpoints_by_key.get(key)
            if known_endpoint is not None:
                if methods:
                    existing_methods = known_endpoint.attributes.get("methods")
                    merged_methods = set(methods)
                    if isinstance(existing_methods, list):
                        merged_methods.update(
                            normalize_http_method(item)
                            for item in existing_methods
                            if isinstance(item, str) and item.strip()
                        )
                    known_endpoint.attributes["methods"] = sorted(merged_methods)
                if params:
                    existing_params = known_endpoint.attributes.get("params")
                    merged_params = set(params)
                    if isinstance(existing_params, list):
                        merged_params.update(
                            normalize_parameter_name(str(item))
                            for item in existing_params
                            if isinstance(item, str) and item.strip()
                        )
                    known_endpoint.attributes["params"] = sorted(
                        param for param in merged_params if param
                    )
                if known_endpoint.key != entity.key:
                    relation = RelationObservation(
                        known_endpoint.key, entity.key, "discovered_from"
                    )
                    relation_key = (
                        relation.source,
                        relation.target,
                        relation.relation_type,
                    )
                    if relation_key not in seen_relations:
                        seen_relations.add(relation_key)
                        observation.relations.append(relation)
                continue
            attrs: dict[str, object] = {}
            if methods:
                attrs["methods"] = sorted(set(methods))
            if params:
                attrs["params"] = sorted(set(params))
            discovered = EntityObservation(
                "endpoint",
                name,
                attrs,
                max(entity.confidence, TEXT_FALLBACK_CONFIDENCE),
            )
            endpoints_by_key[key] = discovered
            extra.append(discovered)
            if discovered.key != entity.key:
                relation = RelationObservation(
                    discovered.key, entity.key, "discovered_from"
                )
                relation_key = (relation.source, relation.target, relation.relation_type)
                if relation_key not in seen_relations:
                    seen_relations.add(relation_key)
                    observation.relations.append(relation)
    observation.entities.extend(extra)


OPENAPI_METHOD_KEYS = frozenset(
    {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
)


def _iter_api_spec_mappings(value: object, depth: int = 0) -> list[dict[str, Any]]:
    """Collect JSON API-spec mappings from nested attributes or JSON strings."""
    if depth > 6:
        return []
    if isinstance(value, dict):
        found = [value]
        for nested in value.values():
            found.extend(_iter_api_spec_mappings(nested, depth + 1))
        return found
    if isinstance(value, list):
        found: list[dict[str, Any]] = []
        for nested in value[:25]:
            found.extend(_iter_api_spec_mappings(nested, depth + 1))
        return found
    if isinstance(value, str):
        stripped = value.lstrip("\ufeff").strip()
        if len(stripped) >= 2_000_000:
            return []
        if stripped.startswith(("{", "[")):
            try:
                parsed = load_json_tolerant(stripped)
            except json.JSONDecodeError:
                return []
        elif re.search(
            r"(?m)^\s*(?:openapi|swagger|paths|icons|entrypoints|files)\s*:",
            stripped,
        ):
            try:
                parsed = yaml.safe_load(stripped)
            except (yaml.YAMLError, RecursionError):
                return []
        else:
            return []
        if isinstance(parsed, dict):
            found = [parsed]
            for nested in parsed.values():
                found.extend(_iter_api_spec_mappings(nested, depth + 1))
            return found
        if isinstance(parsed, list):
            return _iter_api_spec_mappings(parsed, depth)
        return []
    return []


def _resolve_api_ref(
    value: object, root: object, seen: frozenset[str] = frozenset()
) -> object:
    if not isinstance(value, dict) or root is None:
        return value
    ref = value.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/") or ref in seen:
        return value
    current: object = root
    for raw_part in ref[2:].split("/"):
        token = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or token not in current:
            return value
        current = current[token]
    resolved = _resolve_api_ref(current, root, seen | {ref})
    return resolved if isinstance(resolved, dict) else value


def _schema_property_params(
    schema: object,
    root: object = None,
    depth: int = 2,
    seen: frozenset[str] = frozenset(),
) -> set[str]:
    schema = _resolve_api_ref(schema, root, seen)
    if not isinstance(schema, dict) or depth < 0:
        return set()
    params: set[str] = set()
    properties = schema.get("properties")
    if isinstance(properties, dict):
        for raw_name, raw_schema in properties.items():
            clean_param = normalize_parameter_name(str(raw_name))
            if clean_param:
                params.add(clean_param)
            params.update(
                _schema_property_params(raw_schema, root, depth - 1, seen)
            )
    items = schema.get("items")
    if isinstance(items, dict):
        params.update(_schema_property_params(items, root, depth - 1, seen))
    for combinator in ("allOf", "oneOf", "anyOf"):
        entries = schema.get(combinator)
        if isinstance(entries, list):
            for entry in entries[:10]:
                params.update(
                    _schema_property_params(entry, root, depth - 1, seen)
                )
    return params


def _api_operation_params(
    path_item: object, operation: object, root: object = None
) -> list[str]:
    params: set[str] = set()
    for container in (path_item, operation):
        if not isinstance(container, dict):
            continue
        raw_params = container.get("parameters")
        if not isinstance(raw_params, list):
            continue
        for parameter in raw_params:
            parameter = _resolve_api_ref(parameter, root)
            if not isinstance(parameter, dict):
                continue
            raw_name = parameter.get("name")
            if isinstance(raw_name, str):
                clean_param = normalize_parameter_name(raw_name)
                if clean_param:
                    params.add(clean_param)
            params.update(_schema_property_params(parameter.get("schema"), root))
    if isinstance(operation, dict):
        request_body = _resolve_api_ref(operation.get("requestBody"), root)
        if isinstance(request_body, dict):
            content = request_body.get("content")
            if isinstance(content, dict):
                for media in content.values():
                    media = _resolve_api_ref(media, root)
                    if not isinstance(media, dict):
                        continue
                    params.update(_schema_property_params(media.get("schema"), root))
    return sorted(params)


def _add_api_spec_endpoints(observation: ExtractedObservation) -> None:
    """Materialize endpoint operations from embedded OpenAPI/Swagger JSON specs."""
    endpoints_by_key = {
        (entity.entity_type, endpoint_canonical_key(entity.name)): entity
        for entity in observation.entities
        if entity.entity_type == "endpoint"
    }
    seen_relations = {
        (relation.source, relation.target, relation.relation_type)
        for relation in observation.relations
    }
    extra: list[EntityObservation] = []
    for entity in list(observation.entities):
        if entity.entity_type != "endpoint":
            continue
        parent_url = entity.name
        if not parent_url.lower().startswith(("http://", "https://")):
            continue
        try:
            parent_split = urlsplit(parent_url)
            parent_host = (parent_split.hostname or "").lower()
        except ValueError:
            continue
        if not parent_host:
            continue
        root_url = f"{parent_split.scheme}://{parent_split.netloc}"
        seen_specs: set[str] = set()
        for mapping in _iter_api_spec_mappings(entity.attributes):
            marker = mapping.get("openapi") or mapping.get("swagger")
            paths = mapping.get("paths")
            if not marker or not isinstance(paths, dict):
                continue
            spec_key = json.dumps(mapping, sort_keys=True, default=str)[:4000]
            if spec_key in seen_specs:
                continue
            seen_specs.add(spec_key)
            base_url = root_url
            servers = mapping.get("servers")
            if isinstance(servers, list):
                for server in servers:
                    if not isinstance(server, dict):
                        continue
                    raw_server = server.get("url")
                    if not isinstance(raw_server, str) or not raw_server.strip():
                        continue
                    server_variables = server.get("variables")
                    if isinstance(server_variables, dict):
                        for variable_name, variable_spec in server_variables.items():
                            if not isinstance(variable_spec, dict):
                                continue
                            default_value = variable_spec.get("default")
                            if isinstance(default_value, str):
                                raw_server = raw_server.replace(
                                    "{" + str(variable_name) + "}", default_value
                                )
                    if "{" in raw_server:
                        continue
                    cleaned_server = strip_url_wrappers(raw_server)
                    if cleaned_server.lower().startswith(("http://", "https://")):
                        try:
                            server_host = (urlsplit(cleaned_server).hostname or "").lower()
                        except ValueError:
                            continue
                        if server_host == parent_host:
                            base_url = cleaned_server.rstrip("/")
                            break
                    elif cleaned_server.startswith("/"):
                        base_url = urljoin(root_url + "/", cleaned_server).rstrip("/")
                        break
                    elif not cleaned_server.lower().startswith(
                        ("http://", "https://")
                    ) and "{" not in cleaned_server:
                        base_url = urljoin(root_url + "/", cleaned_server).rstrip("/")
                        break
            elif isinstance(mapping.get("host"), str) and mapping.get("host", "").strip():
                schemes = mapping.get("schemes")
                scheme = parent_split.scheme
                if isinstance(schemes, list) and schemes and isinstance(schemes[0], str):
                    candidate_scheme = schemes[0].strip().lower()
                    if candidate_scheme in ("http", "https"):
                        scheme = candidate_scheme
                base_path = mapping.get("basePath") if isinstance(mapping.get("basePath"), str) else ""
                base_url = f"{scheme}://{mapping['host'].strip()}{base_path}".rstrip("/")
            elif isinstance(mapping.get("basePath"), str) and mapping.get("basePath"):
                base_url = urljoin(root_url + "/", strip_url_wrappers(mapping["basePath"])).rstrip("/")
            for raw_path, path_item in paths.items():
                path_item = _resolve_api_ref(path_item, mapping)
                if not isinstance(raw_path, str) or not isinstance(path_item, dict):
                    continue
                clean_path = raw_path.strip()
                if not clean_path:
                    continue
                if clean_path.lower().startswith(("http://", "https://")):
                    full_url = clean_path
                else:
                    full_url = f"{base_url}/{clean_path.lstrip('/')}"
                try:
                    resolved_host = (urlsplit(full_url).hostname or "").lower()
                except ValueError:
                    continue
                if resolved_host != parent_host:
                    continue
                methods = sorted(
                    key.upper()
                    for key in path_item
                    if isinstance(key, str) and key.lower() in OPENAPI_METHOD_KEYS
                )
                if not methods:
                    continue
                params = set(extract_url_params(full_url))
                for method_key in path_item:
                    if isinstance(method_key, str) and method_key.lower() in OPENAPI_METHOD_KEYS:
                        params.update(
                            _api_operation_params(path_item, path_item[method_key], mapping)
                        )
                name = _canonical_entity_name("endpoint", full_url)
                if name is None:
                    continue
                if len(extra) >= 100:
                    break
                key = ("endpoint", endpoint_canonical_key(name))
                known_endpoint = endpoints_by_key.get(key)
                if known_endpoint is not None:
                    existing_methods = known_endpoint.attributes.get("methods")
                    merged_methods = set(methods)
                    if isinstance(existing_methods, list):
                        merged_methods.update(
                            normalize_http_method(item)
                            for item in existing_methods
                            if isinstance(item, str) and item.strip()
                        )
                    known_endpoint.attributes["methods"] = sorted(merged_methods)
                    if params:
                        existing_params = known_endpoint.attributes.get("params")
                        merged_params = set(params)
                        if isinstance(existing_params, list):
                            merged_params.update(
                                normalize_parameter_name(str(item))
                                for item in existing_params
                                if isinstance(item, str) and item.strip()
                            )
                        known_endpoint.attributes["params"] = sorted(
                            param for param in merged_params if param
                        )
                else:
                    attrs: dict[str, object] = {"methods": methods}
                    if params:
                        attrs["params"] = sorted(params)
                    discovered = EntityObservation(
                        "endpoint",
                        name,
                        attrs,
                        max(entity.confidence, TEXT_FALLBACK_CONFIDENCE),
                    )
                    endpoints_by_key[key] = discovered
                    extra.append(discovered)
                if key != entity.key:
                    relation = RelationObservation(key, entity.key, "discovered_from")
                    relation_key = (relation.source, relation.target, relation.relation_type)
                    if relation_key not in seen_relations:
                        seen_relations.add(relation_key)
                        observation.relations.append(relation)
    observation.entities.extend(extra)


def _add_json_asset_manifest_endpoints(observation: ExtractedObservation) -> None:
    """Materialize asset and web-app manifest URLs as endpoint observations."""
    endpoints_by_key = {
        (entity.entity_type, endpoint_canonical_key(entity.name)): entity
        for entity in observation.entities
        if entity.entity_type == "endpoint"
    }
    seen_relations = {
        (relation.source, relation.target, relation.relation_type)
        for relation in observation.relations
    }
    extra: list[EntityObservation] = []
    for entity in list(observation.entities):
        if entity.entity_type != "endpoint":
            continue
        parent_url = entity.name
        if not parent_url.lower().startswith(("http://", "https://")):
            continue
        try:
            parent_split = urlsplit(parent_url)
            parent_host = (parent_split.hostname or "").lower()
        except ValueError:
            continue
        if not parent_host:
            continue

        def collect_strings(value: object, depth: int = 2) -> list[str]:
            if depth < 0:
                return []
            if isinstance(value, str):
                return [value]
            if isinstance(value, dict):
                found: list[str] = []
                for item in value.values():
                    found.extend(collect_strings(item, depth - 1))
                return found
            if isinstance(value, list):
                found = []
                for item in value[:50]:
                    found.extend(collect_strings(item, depth - 1))
                return found
            return []

        seen_specs: set[str] = set()
        for mapping in _iter_api_spec_mappings(entity.attributes):
            manifest_targets: list[str] = []
            has_manifest_shape = False
            icons = mapping.get("icons")
            if isinstance(icons, list):
                has_manifest_shape = True
                for icon in icons:
                    if isinstance(icon, dict) and isinstance(icon.get("src"), str):
                        manifest_targets.append(icon["src"])
                    elif isinstance(icon, str):
                        manifest_targets.append(icon)
            for key in ("start_url", "scope", "launch_handler"):
                raw_value = mapping.get(key)
                if key in mapping:
                    has_manifest_shape = True
                if isinstance(raw_value, str):
                    manifest_targets.append(raw_value)
            for key in ("entrypoints", "assets"):
                if key in mapping:
                    has_manifest_shape = True
                    manifest_targets.extend(collect_strings(mapping.get(key)))
            files = mapping.get("files")
            if isinstance(files, dict):
                has_manifest_shape = True
                manifest_targets.extend(
                    str(key) for key in files if isinstance(key, str)
                )
                manifest_targets.extend(collect_strings(files))
            if not has_manifest_shape:
                continue
            spec_key = json.dumps(mapping, sort_keys=True, default=str)[:4000]
            if spec_key in seen_specs:
                continue
            seen_specs.add(spec_key)
            for raw_target in manifest_targets:
                cleaned = strip_url_wrappers(raw_target.strip())
                lowered = cleaned.lower()
                if (
                    not cleaned
                    or any(ch.isspace() for ch in cleaned)
                    or lowered.startswith(
                        ("data:", "javascript:", "mailto:", "tel:", "about:", "blob:", "#")
                    )
                ):
                    continue
                if lowered.startswith(("http://", "https://")):
                    resolved = cleaned
                else:
                    resolved = urljoin(parent_url, cleaned)
                try:
                    resolved_host = (urlsplit(resolved).hostname or "").lower()
                except ValueError:
                    continue
                if resolved_host != parent_host:
                    continue
                name = _canonical_entity_name("endpoint", resolved)
                if name is None:
                    continue
                if len(extra) >= 100:
                    break
                params = extract_url_params(resolved)
                key = ("endpoint", endpoint_canonical_key(name))
                known_endpoint = endpoints_by_key.get(key)
                if known_endpoint is not None:
                    existing_methods = known_endpoint.attributes.get("methods")
                    merged_methods = {"GET"}
                    if isinstance(existing_methods, list):
                        merged_methods.update(
                            normalize_http_method(item)
                            for item in existing_methods
                            if isinstance(item, str) and item.strip()
                        )
                    known_endpoint.attributes["methods"] = sorted(merged_methods)
                    if params:
                        existing_params = known_endpoint.attributes.get("params")
                        merged_params = set(params)
                        if isinstance(existing_params, list):
                            merged_params.update(
                                normalize_parameter_name(str(item))
                                for item in existing_params
                                if isinstance(item, str) and item.strip()
                            )
                        known_endpoint.attributes["params"] = sorted(
                            param for param in merged_params if param
                        )
                    relation_key = (key, entity.key, "discovered_from")
                    if key != entity.key and relation_key not in seen_relations:
                        seen_relations.add(relation_key)
                        observation.relations.append(
                            RelationObservation(key, entity.key, "discovered_from")
                        )
                    continue
                attrs: dict[str, object] = {"methods": ["GET"]}
                if params:
                    attrs["params"] = sorted(params)
                discovered = EntityObservation(
                    "endpoint",
                    name,
                    attrs,
                    max(entity.confidence, TEXT_FALLBACK_CONFIDENCE),
                )
                endpoints_by_key[key] = discovered
                extra.append(discovered)
                if discovered.key != entity.key:
                    relation = RelationObservation(key, entity.key, "discovered_from")
                    relation_key = (relation.source, relation.target, relation.relation_type)
                    if relation_key not in seen_relations:
                        seen_relations.add(relation_key)
                        observation.relations.append(relation)
    observation.entities.extend(extra)


def _add_endpoint_services(observation: ExtractedObservation) -> None:
    """Synthesize served_by service observations for endpoints with explicit ports."""
    known_entities = {entity.key for entity in observation.entities}
    seen_relations = {
        (relation.source, relation.target, relation.relation_type)
        for relation in observation.relations
    }
    extra: list[EntityObservation] = []
    for entity in list(observation.entities):
        if entity.entity_type != "endpoint" or not entity.name.lower().startswith(
            ("http://", "https://")
        ):
            continue
        try:
            parsed = urlsplit(entity.name)
            host = parsed.hostname
            port = parsed.port
        except ValueError:
            continue
        if not host or port is None:
            continue
        cleaned_host = host.lower().rstrip(".")
        try:
            address = ipaddress.ip_address(cleaned_host)
        except ValueError:
            try:
                cleaned_host = cleaned_host.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                cleaned_host = host.lower()
        else:
            cleaned_host = f"[{address}]" if address.version == 6 else str(address)
        service_key = ("service", f"{cleaned_host}:{port}/tcp")
        if service_key not in known_entities:
            known_entities.add(service_key)
            service = EntityObservation(
                "service",
                service_key[1],
                {},
                max(entity.confidence, TEXT_FALLBACK_CONFIDENCE),
            )
            extra.append(service)
        relation_key = (entity.key, service_key, "served_by")
        if relation_key not in seen_relations:
            seen_relations.add(relation_key)
            observation.relations.append(
                RelationObservation(entity.key, service_key, "served_by")
            )
    observation.entities.extend(extra)


def _add_body_text_endpoints(observation: ExtractedObservation) -> None:
    """Discover absolute same-host URLs embedded in plain response text bodies."""
    endpoints_by_key = {
        (entity.entity_type, endpoint_canonical_key(entity.name)): entity
        for entity in observation.entities
        if entity.entity_type == "endpoint"
    }
    seen_relations = {
        (relation.source, relation.target, relation.relation_type)
        for relation in observation.relations
    }
    extra: list[EntityObservation] = []
    for entity in list(observation.entities):
        if entity.entity_type != "endpoint" or not entity.name.lower().startswith(
            ("http://", "https://")
        ):
            continue
        try:
            parent_host = (urlsplit(entity.name).hostname or "").lower()
        except ValueError:
            continue
        if not parent_host:
            continue
        body_methods: set[str] = set()
        for body_text in _html_markup_values(entity.attributes):
            if len(body_text) > 1_000_000:
                continue
            for method_header_match in re.finditer(
                r"(?im)^\s*(allow|access-control-allow-methods|x-http-method-override|x-method-override|x-http-method)\s*:\s*(.+?)\s*$",
                body_text,
            ):
                body_methods.update(_method_tokens(method_header_match.group(2)))
            formdata_fields: dict[str, set[str]] = {}
            for formdata_decl in re.finditer(
                r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*new\s+(?:FormData|URLSearchParams)\s*\(",
                body_text,
            ):
                form_var = formdata_decl.group(1)
                fields = formdata_fields.setdefault(form_var, set())
                for append_match in re.finditer(
                    rf"\b{re.escape(form_var)}\.append\s*\(\s*['\"]([A-Za-z_$][A-Za-z0-9_$]*)['\"]",
                    body_text,
                ):
                    clean_form_param = normalize_parameter_name(append_match.group(1))
                    if clean_form_param:
                        fields.add(clean_form_param)
            candidate_urls: list[tuple[str, str, list[str]]] = []
            for match in URL_RE.finditer(body_text):
                raw_url = match.group(0)
                candidate_urls.append(
                    (raw_url, normalize_endpoint_url(strip_url_wrappers(raw_url)), [])
                )
            for js_url_match in re.finditer(
                r"""(?ix)
                (?:\bfetch|\baxios\.(?:get|post|put|patch|delete|head|options)|\.open|\bnew\s+Request)\s*\(
                (?:\s*['"][A-Za-z]+['"]\s*,\s*)?
                \s*['"`]([^'"`\s]+)['"`]
                |\b(?:(?:window|document|top|self)\.)?location(?:\.href)?\s*=\s*['"`]([^'"`\s]+)['"`]
                """,
                body_text,
            ):
                raw_js = strip_url_wrappers(
                    next((group for group in js_url_match.groups() if group), "")
                )
                if "${" in raw_js:
                    def _template_param(match: re.Match[str]) -> str:
                        expression = match.group(1).strip()
                        identifiers = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", expression)
                        return "{" + (identifiers[-1] if identifiers else "param") + "}"

                    raw_js = re.sub(r"\$\{([^{}]*)\}", _template_param, raw_js)
                lowered_js = raw_js.lower()
                if (
                    not raw_js
                    or lowered_js.startswith(
                        ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                    )
                    or not raw_js.startswith(("./", "../", "/", "//"))
                    and not lowered_js.startswith(("http://", "https://"))
                ):
                    continue
                js_methods: list[str] = []
                js_config_params: list[str] = []
                after_call = ""
                call_text = js_url_match.group(0).lower()
                if "location" in call_text:
                    js_methods = ["GET"]
                else:
                    remaining = body_text[js_url_match.end() :]
                    boundary = min(
                        (
                            position
                            for separator in (";", "\n", "\r")
                            if (position := remaining.find(separator)) != -1
                        ),
                        default=500,
                    )
                    after_call = remaining[: min(boundary, 500)]
                    method_match = re.search(
                        r"(?i)method\s*:\s*['\"]([A-Za-z]+)['\"]", after_call
                    )
                    if method_match is not None:
                        normalized_method = normalize_http_method(method_match.group(1))
                        if normalized_method:
                            js_methods = [normalized_method]
                    if not js_methods:
                        override_match = re.search(
                            r"(?i)['\"]?x-(?:http-)?method(?:-override)?['\"]?\s*:\s*['\"]([A-Za-z]+)['\"]",
                            after_call,
                        )
                        if override_match is not None:
                            normalized_method = normalize_http_method(
                                override_match.group(1)
                            )
                            if normalized_method:
                                js_methods = [normalized_method]
                    if js_methods:
                        pass
                    elif "axios." in call_text:
                        axios_match = re.search(
                            r"axios\.(get|post|put|patch|delete|head|options)", call_text
                        )
                        if axios_match is not None:
                            js_methods = [axios_match.group(1).upper()]
                    elif ".open" in call_text:
                        open_match = re.search(
                            r"\.open\s*\(\s*['\"]([A-Za-z]+)['\"]", call_text
                        )
                        if open_match is not None:
                            normalized_method = normalize_http_method(
                                open_match.group(1)
                            )
                            if normalized_method:
                                js_methods = [normalized_method]
                if after_call:
                    for body_match in re.finditer(
                        r"(?is)\b(?:params|data|body)\s*:\s*(?:JSON\.stringify\s*\(\s*)?\{([^{}]*)\}",
                        after_call,
                    ):
                        for raw_param_name in re.findall(
                            r"(?:^|,)\s*['\"]?([A-Za-z_$][A-Za-z0-9_$]*)['\"]?\s*:",
                            body_match.group(1),
                        ):
                            clean_config_param = normalize_parameter_name(
                                raw_param_name
                            )
                            if clean_config_param:
                                js_config_params.append(clean_config_param)
                if after_call:
                    for search_params_match in re.finditer(
                        r"""(?is)new\s+URLSearchParams\s*\(\s*(?:\{([^{}]*)\}|(['\"])(.*?)\2)\s*\)""",
                        after_call,
                    ):
                        if search_params_match.group(1) is not None:
                            raw_search_params = re.findall(
                                r"(?:^|,)\s*['\"]?([A-Za-z_$][A-Za-z0-9_$]*)['\"]?\s*:",
                                search_params_match.group(1),
                            )
                        else:
                            raw_search_params = re.findall(
                                r"(?:^|[&;])(?:amp;)?([A-Za-z_][A-Za-z0-9_]*)\s*=",
                                search_params_match.group(3),
                            )
                        for raw_param_name in raw_search_params:
                            clean_config_param = normalize_parameter_name(
                                raw_param_name
                            )
                            if clean_config_param:
                                js_config_params.append(clean_config_param)
                if after_call and formdata_fields:
                    for form_body_match in re.finditer(
                        r"(?i)\bbody\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)",
                        after_call,
                    ):
                        fields = formdata_fields.get(form_body_match.group(1))
                        if fields:
                            js_config_params.extend(sorted(fields))
                if after_call and re.search(
                    r"axios\.(?:post|put|patch)", call_text
                ):
                    direct_data_match = re.match(
                        r"\s*,\s*\{([^{}]*)\}", after_call
                    )
                    if direct_data_match is not None:
                        for raw_param_name in re.findall(
                            r"(?:^|,)\s*['\"]?([A-Za-z_$][A-Za-z0-9_$]*)['\"]?\s*:",
                            direct_data_match.group(1),
                        ):
                            clean_config_param = normalize_parameter_name(
                                raw_param_name
                            )
                            if clean_config_param:
                                js_config_params.append(clean_config_param)
                if js_config_params:
                    separator = "&" if "?" in raw_js else "?"
                    raw_js = raw_js + separator + "&".join(
                        f"{name}=" for name in dict.fromkeys(js_config_params)
                    )
                resolved_js = urljoin(entity.name, raw_js)
                candidate_urls.append(
                    (raw_js, normalize_endpoint_url(resolved_js), js_methods)
                )
            for window_open_match in re.finditer(
                r"""(?is)\bwindow\.open\s*\(\s*['\"`]([^'\"`\s]+)['\"`]""",
                body_text,
            ):
                raw_nav = strip_url_wrappers(window_open_match.group(1))
                lowered_nav = raw_nav.lower()
                if (
                    not raw_nav
                    or lowered_nav.startswith(
                        ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                    )
                    or not raw_nav.startswith(("/", "./", "../", "//"))
                    and not lowered_nav.startswith(("http://", "https://"))
                ):
                    continue
                resolved_nav = urljoin(entity.name, raw_nav)
                candidate_urls.append(
                    (raw_nav, normalize_endpoint_url(resolved_nav), ["GET"])
                )
            for navigation_match in re.finditer(
                r"""(?is)\bnavigator\.sendBeacon\s*\(\s*['\"`]([^'\"`\s]+)['\"`]""",
                body_text,
            ):
                raw_nav = strip_url_wrappers(navigation_match.group(1))
                lowered_nav = raw_nav.lower()
                if (
                    not raw_nav
                    or lowered_nav.startswith(
                        ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                    )
                    or not raw_nav.startswith(("/", "./", "../", "//"))
                    and not lowered_nav.startswith(("http://", "https://"))
                ):
                    continue
                resolved_nav = urljoin(entity.name, raw_nav)
                candidate_urls.append(
                    (raw_nav, normalize_endpoint_url(resolved_nav), ["POST"])
                )
            for history_match in re.finditer(
                r"""(?is)\bhistory\.(?:pushState|replaceState)\s*\(\s*[^,]+,\s*[^,]+,\s*['\"`]([^'\"`\s]+)['\"`]""",
                body_text,
            ):
                raw_nav = strip_url_wrappers(history_match.group(1))
                lowered_nav = raw_nav.lower()
                if (
                    not raw_nav
                    or lowered_nav.startswith(
                        ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                    )
                    or not raw_nav.startswith(("/", "./", "../", "//"))
                    and not lowered_nav.startswith(("http://", "https://"))
                ):
                    continue
                resolved_nav = urljoin(entity.name, raw_nav)
                candidate_urls.append(
                    (raw_nav, normalize_endpoint_url(resolved_nav), ["GET"])
                )
            for location_call_match in re.finditer(
                r"""(?is)\b(?:(?:window|document|top|self)\.)?location\.(?:assign|replace)\s*\(\s*['\"`]([^'\"`\s]+)['\"`]""",
                body_text,
            ):
                raw_nav = strip_url_wrappers(location_call_match.group(1))
                lowered_nav = raw_nav.lower()
                if (
                    not raw_nav
                    or lowered_nav.startswith(
                        ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                    )
                    or not raw_nav.startswith(("/", "./", "../", "//"))
                    and not lowered_nav.startswith(("http://", "https://"))
                ):
                    continue
                resolved_nav = urljoin(entity.name, raw_nav)
                candidate_urls.append(
                    (raw_nav, normalize_endpoint_url(resolved_nav), ["GET"])
                )
            for worker_match in re.finditer(
                r"""(?is)\bnavigator\.serviceWorker\.register\s*\(\s*['\"]([^'\"\s]+)['\"]""",
                body_text,
            ):
                raw_worker = strip_url_wrappers(worker_match.group(1))
                lowered_worker = raw_worker.lower()
                if (
                    not raw_worker
                    or lowered_worker.startswith(
                        ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                    )
                    or not raw_worker.startswith(("/", "./", "../", "//"))
                    and not lowered_worker.startswith(("http://", "https://"))
                ):
                    continue
                resolved_worker = urljoin(entity.name, raw_worker)
                candidate_urls.append(
                    (
                        raw_worker,
                        normalize_endpoint_url(resolved_worker),
                        ["GET"],
                    )
                )
            for import_scripts_match in re.finditer(
                r"""(?is)\bimportScripts\s*\(([^)]*)\)""",
                body_text,
            ):
                for raw_script in re.findall(
                    r"['\"]([^'\"\s]+)['\"]", import_scripts_match.group(1)
                ):
                    raw_worker = strip_url_wrappers(raw_script)
                    lowered_worker = raw_worker.lower()
                    if (
                        not raw_worker
                        or lowered_worker.startswith(
                            (
                                "#",
                                "data:",
                                "javascript:",
                                "mailto:",
                                "tel:",
                                "about:",
                                "blob:",
                            )
                        )
                        or not raw_worker.startswith(("/", "./", "../", "//"))
                        and not lowered_worker.startswith(("http://", "https://"))
                    ):
                        continue
                    resolved_worker = urljoin(entity.name, raw_worker)
                    candidate_urls.append(
                        (
                            raw_worker,
                            normalize_endpoint_url(resolved_worker),
                            ["GET"],
                        )
                    )
            for socket_match in re.finditer(
                r"""(?is)\bnew\s+(?:WebSocket|EventSource)\s*\(\s*['\"`]([^'\"`\s]+)['\"`]""",
                body_text,
            ):
                raw_socket = strip_url_wrappers(socket_match.group(1))
                lowered_socket = raw_socket.lower()
                if lowered_socket.startswith("wss://"):
                    raw_socket = "https://" + raw_socket[6:]
                    lowered_socket = "https://" + lowered_socket[6:]
                elif lowered_socket.startswith("ws://"):
                    raw_socket = "http://" + raw_socket[5:]
                    lowered_socket = "http://" + lowered_socket[5:]
                if (
                    not raw_socket
                    or "${" in raw_socket
                    or lowered_socket.startswith(
                        ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                    )
                    or not raw_socket.startswith(("/", "./", "../", "//"))
                    and not lowered_socket.startswith(("http://", "https://"))
                ):
                    continue
                resolved_socket = urljoin(entity.name, raw_socket)
                candidate_urls.append(
                    (
                        raw_socket,
                        normalize_endpoint_url(resolved_socket),
                        ["GET"],
                    )
                )
            for dom_prop_match in re.finditer(
                r"""(?is)(?:\b[A-Za-z_$][A-Za-z0-9_$]*|\)|\])\.(srcset|src|href|action)\s*=\s*['"`]([^'"`]+)['"`]""",
                body_text,
            ):
                dom_prop_name = dom_prop_match.group(1).lower()
                raw_dom_value = strip_url_wrappers(dom_prop_match.group(2))
                dom_targets = (
                    _srcset_urls(raw_dom_value)
                    if dom_prop_name == "srcset"
                    else [raw_dom_value]
                )
                dom_methods = (
                    ["GET"]
                    if dom_prop_name in ("src", "href", "srcset")
                    else []
                )
                for raw_dom_target in dom_targets:
                    lowered_dom_target = raw_dom_target.lower()
                    if (
                        not raw_dom_target
                        or "${" in raw_dom_target
                        or lowered_dom_target.startswith(
                            (
                                "#",
                                "data:",
                                "javascript:",
                                "mailto:",
                                "tel:",
                                "about:",
                                "blob:",
                            )
                        )
                        or not raw_dom_target.startswith(("/", "./", "../", "//"))
                        and not lowered_dom_target.startswith(("http://", "https://"))
                    ):
                        continue
                    resolved_dom_target = urljoin(entity.name, raw_dom_target)
                    candidate_urls.append(
                        (
                            raw_dom_target,
                            normalize_endpoint_url(resolved_dom_target),
                            dom_methods,
                        )
                    )
            for dom_attr_match in re.finditer(
                r"""(?is)\.setAttribute(?:NS)?\s*\(\s*['\"](srcset|src|href|action)['\"]\s*,\s*['\"`]([^'\"`]+)['\"`]""",
                body_text,
            ):
                dom_attr_name = dom_attr_match.group(1).lower()
                raw_dom_value = strip_url_wrappers(dom_attr_match.group(2))
                dom_targets = (
                    _srcset_urls(raw_dom_value)
                    if dom_attr_name == "srcset"
                    else [raw_dom_value]
                )
                dom_methods = (
                    ["GET"]
                    if dom_attr_name in ("src", "href", "srcset")
                    else []
                )
                for raw_dom_target in dom_targets:
                    lowered_dom_target = raw_dom_target.lower()
                    if (
                        not raw_dom_target
                        or "${" in raw_dom_target
                        or lowered_dom_target.startswith(
                            (
                                "#",
                                "data:",
                                "javascript:",
                                "mailto:",
                                "tel:",
                                "about:",
                                "blob:",
                            )
                        )
                        or not raw_dom_target.startswith(("/", "./", "../", "//"))
                        and not lowered_dom_target.startswith(("http://", "https://"))
                    ):
                        continue
                    resolved_dom_target = urljoin(entity.name, raw_dom_target)
                    candidate_urls.append(
                        (
                            raw_dom_target,
                            normalize_endpoint_url(resolved_dom_target),
                            dom_methods,
                        )
                    )
            for xml_link_match in re.finditer(
                r"""(?is)<(?:[A-Za-z0-9_.-]+:)?(?:address|endpoint|resource|import)\b[^>]*?\b(?:location|href|url|schemaLocation)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
                body_text,
            ):
                raw_xml_link = strip_url_wrappers(
                    html.unescape(
                        next(
                            (group for group in xml_link_match.groups() if group),
                            "",
                        )
                    )
                )
                lowered_xml_link = raw_xml_link.lower()
                if (
                    not raw_xml_link
                    or lowered_xml_link.startswith(
                        ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                    )
                    or not raw_xml_link.startswith(("./", "../", "/", "//"))
                    and not lowered_xml_link.startswith(("http://", "https://"))
                ):
                    continue
                resolved_xml_link = urljoin(entity.name, raw_xml_link)
                candidate_urls.append(
                    (
                        raw_xml_link,
                        normalize_endpoint_url(resolved_xml_link),
                        [],
                    )
                )
            for header_match in re.finditer(
                r"(?im)^\s*(location|content-location|x-original-url|x-rewrite-url|x-accel-redirect|x-sendfile|x-forwarded-path|x-forwarded-url|refresh|link|content-security-policy)(?:-report-only)?\s*:\s*(.+?)\s*$",
                body_text,
            ):
                header_name = header_match.group(1).lower()
                header_value = header_match.group(2).strip()
                header_targets: list[str] = []
                if header_name == "link":
                    header_targets.extend(
                        value.strip()
                        for value in re.findall(r"<([^>]+)>", header_value)
                    )
                elif header_name == "refresh":
                    refresh_match = re.search(
                        r"(?i)(?:url\s*=\s*)?(.+)$", header_value
                    )
                    if refresh_match is not None:
                        refresh_target = refresh_match.group(1).strip().strip("'\"")
                        if "url=" in header_value.lower():
                            url_match = re.search(
                                r"(?i)url\s*=\s*['\"]?([^'\";\s]+)",
                                header_value,
                            )
                            if url_match is not None:
                                refresh_target = url_match.group(1).strip("'\"")
                        if refresh_target and not refresh_target.lower().startswith(
                            ("http://", "https://", "/")
                        ):
                            refresh_target = ""
                        header_targets.append(refresh_target)
                elif header_name == "content-security-policy":
                    for directive in header_value.split(";"):
                        tokens = directive.strip().split()
                        if not tokens or tokens[0].lower() not in CSP_URL_DIRECTIVES:
                            continue
                        for token in tokens[1:]:
                            csp_url = token.strip().strip("'\"")
                            lowered_csp = csp_url.lower()
                            if (
                                not csp_url
                                or csp_url == "*"
                                or lowered_csp in ("self", "none")
                                or lowered_csp.startswith(
                                    ("data:", "blob:", "javascript:", "about:", "file:")
                                )
                                or "*" in csp_url
                                or not csp_url.startswith(("./", "../", "/", "//"))
                                and not lowered_csp.startswith(("http://", "https://"))
                            ):
                                continue
                            header_targets.append(csp_url)
                else:
                    header_targets.append(header_value.strip("'\"").split(None, 1)[0])
                for header_target in header_targets:
                    raw_header_target = strip_url_wrappers(header_target)
                    lowered_header_target = raw_header_target.lower()
                    if (
                        not raw_header_target
                        or lowered_header_target.startswith(
                            ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                        )
                        or not raw_header_target.startswith(("/", "./", "../", "//"))
                        and not lowered_header_target.startswith(("http://", "https://"))
                    ):
                        continue
                    resolved_header = urljoin(entity.name, raw_header_target)
                    candidate_urls.append(
                        (
                            raw_header_target,
                            normalize_endpoint_url(resolved_header),
                            [],
                        )
                    )
            for request_line in re.finditer(
                r"(?im)^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+(\S+)\s+HTTP/\d(?:\.\d)?\b",
                body_text,
            ):
                raw_request_target = strip_url_wrappers(request_line.group(2))
                lowered_request_target = raw_request_target.lower()
                if (
                    not raw_request_target
                    or lowered_request_target.startswith(
                        ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                    )
                    or not raw_request_target.startswith(("/", "./", "../", "//"))
                    and not lowered_request_target.startswith(("http://", "https://"))
                ):
                    continue
                resolved_request = urljoin(entity.name, raw_request_target)
                candidate_urls.append(
                    (
                        raw_request_target,
                        normalize_endpoint_url(resolved_request),
                        [request_line.group(1).upper()],
                    )
                )
            for js_config_match in re.finditer(
                r"""(?is)\b(?:axios|request|xhr)\.?\s*\(\s*\{(.*?)\}\s*\)""",
                body_text,
            ):
                config_body = js_config_match.group(1)
                if len(config_body) > 5000:
                    continue
                url_match = re.search(
                    r"(?i)\burl\s*:\s*['\"`]([^'\"`\s]+)['\"`]",
                    config_body,
                )
                if url_match is None:
                    continue
                raw_config_url = strip_url_wrappers(url_match.group(1))
                lowered_config_url = raw_config_url.lower()
                if (
                    not raw_config_url
                    or lowered_config_url.startswith(
                        ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                    )
                    or not raw_config_url.startswith(("./", "../", "/", "//"))
                    and not lowered_config_url.startswith(("http://", "https://"))
                ):
                    continue
                config_methods: list[str] = []
                config_method_match = re.search(
                    r"(?i)\bmethod\s*:\s*['\"]([A-Za-z]+)['\"]",
                    config_body,
                )
                if config_method_match is not None:
                    normalized_config_method = normalize_http_method(
                        config_method_match.group(1)
                    )
                    if normalized_config_method:
                        config_methods = [normalized_config_method]
                config_params: list[str] = []
                for params_match in re.finditer(
                    r"(?i)\b(?:params|data)\s*:\s*\{([^{}]*)\}", config_body
                ):
                    for raw_param_name in re.findall(
                        r"(?:^|,)\s*['\"]?([A-Za-z_$][A-Za-z0-9_$]*)['\"]?\s*:",
                        params_match.group(1),
                    ):
                        clean_config_param = normalize_parameter_name(raw_param_name)
                        if clean_config_param:
                            config_params.append(clean_config_param)
                if config_params:
                    separator = "&" if "?" in raw_config_url else "?"
                    raw_config_url = (
                        raw_config_url
                        + separator
                        + "&".join(
                            f"{name}=" for name in dict.fromkeys(config_params)
                        )
                    )
                resolved_config_url = urljoin(entity.name, raw_config_url)
                candidate_urls.append(
                    (
                        raw_config_url,
                        normalize_endpoint_url(resolved_config_url),
                        config_methods,
                    )
                )
            for markdown_match in re.finditer(
                r"\[[^\]\n]*\]\(\s*<?([^)\s>]+)>?(?:\s+['\"][^'\"]*['\"])?\s*\)",
                body_text,
            ):
                raw_markdown = strip_url_wrappers(markdown_match.group(1))
                lowered_markdown = raw_markdown.lower()
                if (
                    not raw_markdown
                    or lowered_markdown.startswith(
                        ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                    )
                    or not raw_markdown.startswith(("./", "../", "/", "//"))
                    and not lowered_markdown.startswith(("http://", "https://"))
                ):
                    continue
                resolved_markdown = urljoin(entity.name, raw_markdown)
                candidate_urls.append(
                    (raw_markdown, normalize_endpoint_url(resolved_markdown), [])
                )
            for markdown_ref in re.finditer(
                r"(?m)^\s*\[[^\]\n]+\]\s*:\s*<?([^\s>]+)>?", body_text
            ):
                raw_markdown_ref = strip_url_wrappers(markdown_ref.group(1))
                lowered_markdown_ref = raw_markdown_ref.lower()
                if (
                    not raw_markdown_ref
                    or lowered_markdown_ref.startswith(
                        ("#", "data:", "javascript:", "mailto:", "tel:", "about:", "blob:")
                    )
                    or not raw_markdown_ref.startswith(("./", "../", "/", "//"))
                    and not lowered_markdown_ref.startswith(("http://", "https://"))
                ):
                    continue
                resolved_markdown_ref = urljoin(entity.name, raw_markdown_ref)
                candidate_urls.append(
                    (
                        raw_markdown_ref,
                        normalize_endpoint_url(resolved_markdown_ref),
                        [],
                    )
                )
            for directive_match in re.finditer(
                r"(?im)^\s*(?://|/\*)[#@]\s*source(?:Mapping)?URL\s*=\s*([^\s*]+)",
                body_text,
            ):
                raw_directive = strip_url_wrappers(directive_match.group(1))
                if not raw_directive or raw_directive.lower().startswith(
                    ("data:", "blob:", "javascript:", "about:")
                ):
                    continue
                resolved_directive = urljoin(entity.name, raw_directive)
                candidate_urls.append(
                    (raw_directive, normalize_endpoint_url(resolved_directive), [])
                )
            for module_match in re.finditer(
                r"""(?x)
                \bimport\s+(?:[^'"\n]*?\bfrom\s+)?['"]([^'"\n]+)['"]
                |\bexport\s+[^'"\n]*?\bfrom\s+['"]([^'"\n]+)['"]
                |\b(?:import|require)\s*\(\s*['"]([^'"\n]+)['"]\s*\)
                |\bnew\s+(?:Worker|SharedWorker|URL)\s*\(\s*['"]([^'"\n]+)['"]
                """,
                body_text,
            ):
                raw_module = strip_url_wrappers(
                    next((group for group in module_match.groups() if group), "")
                )
                if not raw_module or raw_module.lower().startswith(
                    ("data:", "blob:", "javascript:", "about:", "node:")
                ):
                    continue
                if not raw_module.startswith(("./", "../", "/", "//")) and not raw_module.lower().startswith(
                    ("http://", "https://")
                ):
                    continue
                resolved_module = urljoin(entity.name, raw_module)
                candidate_urls.append(
                    (raw_module, normalize_endpoint_url(resolved_module), [])
                )
            for raw_url, url, methods in candidate_urls:
                if not url or not _valid_absolute_endpoint_url(url):
                    continue
                try:
                    url_host = (urlsplit(url).hostname or "").lower()
                except ValueError:
                    continue
                if url_host != parent_host:
                    continue
                name = _canonical_entity_name("endpoint", url)
                if name is None:
                    continue
                if len(extra) >= 50:
                    break
                params = extract_url_params(raw_url)
                key = ("endpoint", endpoint_canonical_key(name))
                known_endpoint = endpoints_by_key.get(key)
                if known_endpoint is not None:
                    if methods:
                        existing_methods = known_endpoint.attributes.get("methods")
                        merged_methods = set(methods)
                        if isinstance(existing_methods, list):
                            merged_methods.update(
                                normalize_http_method(item)
                                for item in existing_methods
                                if isinstance(item, str) and item.strip()
                            )
                        known_endpoint.attributes["methods"] = sorted(
                            method for method in merged_methods if method
                        )
                    if params:
                        existing_params = known_endpoint.attributes.get("params")
                        merged_params = set(params)
                        if isinstance(existing_params, list):
                            merged_params.update(
                                normalize_parameter_name(str(item))
                                for item in existing_params
                                if isinstance(item, str) and item.strip()
                            )
                        known_endpoint.attributes["params"] = sorted(
                            param for param in merged_params if param
                        )
                    relation_key = (key, entity.key, "discovered_from")
                    if key != entity.key and relation_key not in seen_relations:
                        seen_relations.add(relation_key)
                        observation.relations.append(
                            RelationObservation(key, entity.key, "discovered_from")
                        )
                    continue
                attrs: dict[str, object] = {}
                if methods:
                    attrs["methods"] = sorted(set(methods))
                if params:
                    attrs["params"] = sorted(set(params))
                discovered = EntityObservation(
                    "endpoint",
                    name,
                    attrs,
                    max(entity.confidence, TEXT_FALLBACK_CONFIDENCE),
                )
                endpoints_by_key[key] = discovered
                extra.append(discovered)
                if discovered.key != entity.key:
                    relation = RelationObservation(key, entity.key, "discovered_from")
                    relation_key = (relation.source, relation.target, relation.relation_type)
                    if relation_key not in seen_relations:
                        seen_relations.add(relation_key)
                        observation.relations.append(relation)
            if len(extra) >= 50:
                break
        if body_methods:
            existing_methods = entity.attributes.get("methods")
            merged_methods = set(body_methods)
            if isinstance(existing_methods, list):
                merged_methods.update(
                    normalize_http_method(item)
                    for item in existing_methods
                    if isinstance(item, str) and item.strip()
                )
            entity.attributes["methods"] = sorted(
                method for method in merged_methods if method
            )
    observation.entities.extend(extra)


JSON_HYPERLINK_KEYS = frozenset(
    {
        "url",
        "uri",
        "href",
        "endpoint",
        "next",
        "prev",
        "previous",
        "first",
        "last",
        "self",
        "canonical",
        "action",
        "link",
        "source",
        "target",
        "path",
        "@id",
        "issuer",
    }
)


def _iter_embedded_script_json_mappings(
    attributes: dict[str, object],
) -> list[dict[str, Any]]:
    """Parse JSON-LD/application-json script blocks embedded in HTML markup."""
    mappings: list[dict[str, Any]] = []
    for markup in _iter_html_markup(_html_markup_values(attributes)):
        for script_match in re.finditer(
            rf"<script\b({HTML_TAG_BODY})>(.*?)</script>",
            markup,
            re.IGNORECASE | re.DOTALL,
        ):
            script_attrs = _parse_html_attributes(script_match.group(1))
            script_type = script_attrs.get("type", "").strip().lower()
            if "json" not in script_type and script_type not in ("importmap", "speculationrules"):
                continue
            payload = script_match.group(2).strip()
            if not payload.startswith(("{", "[")):
                continue
            try:
                parsed = load_json_tolerant(payload)
            except json.JSONDecodeError:
                continue
            mappings.extend(_iter_api_spec_mappings(parsed))
    return mappings


def _add_json_hyperlink_endpoints(observation: ExtractedObservation) -> None:
    """Discover same-host URLs from HAL/JSON hypermedia link fields."""
    endpoints_by_key = {
        (entity.entity_type, endpoint_canonical_key(entity.name)): entity
        for entity in observation.entities
        if entity.entity_type == "endpoint"
    }
    seen_relations = {
        (relation.source, relation.target, relation.relation_type)
        for relation in observation.relations
    }
    extra: list[EntityObservation] = []
    for entity in list(observation.entities):
        if entity.entity_type != "endpoint" or not entity.name.lower().startswith(
            ("http://", "https://")
        ):
            continue
        try:
            parent_host = (urlsplit(entity.name).hostname or "").lower()
        except ValueError:
            continue
        if not parent_host:
            continue
        raw_targets: list[tuple[str, list[str]]] = []

        def collect_mapping_strings(value: object, depth: int = 3) -> list[str]:
            if depth < 0:
                return []
            if isinstance(value, str):
                return [value]
            if isinstance(value, dict):
                found: list[str] = []
                for item in value.values():
                    found.extend(collect_mapping_strings(item, depth - 1))
                return found
            if isinstance(value, list):
                found = []
                for item in value[:50]:
                    found.extend(collect_mapping_strings(item, depth - 1))
                return found
            return []

        mappings = _iter_api_spec_mappings(entity.attributes)
        mappings.extend(_iter_embedded_script_json_mappings(entity.attributes))
        for mapping in mappings:
            mapping_methods: set[str] = set()
            for method_key, method_value in mapping.items():
                normalized_method_key = camel_to_snake(
                    clean_edge_wrapped_token(str(method_key))
                ).lower()
                if normalized_method_key in (
                    "method",
                    "methods",
                    "http_method",
                    "http_methods",
                    "verb",
                    "verbs",
                ):
                    mapping_methods.update(
                        method
                        for method in _method_tokens(method_value)
                        if method
                    )
            sorted_mapping_methods = sorted(mapping_methods)
            for raw_key, raw_value in mapping.items():
                normalized_key = camel_to_snake(
                    clean_edge_wrapped_token(str(raw_key))
                ).lower()
                if normalized_key in ("imports", "scopes"):
                    raw_targets.extend(
                        (target, []) for target in collect_mapping_strings(raw_value)
                    )
                elif isinstance(raw_value, dict):
                    nested_methods = sorted_mapping_methods
                    nested_method_set: set[str] = set()
                    for nested_method_key, nested_method_value in raw_value.items():
                        normalized_nested_method_key = camel_to_snake(
                            clean_edge_wrapped_token(str(nested_method_key))
                        ).lower()
                        if normalized_nested_method_key in (
                            "method",
                            "methods",
                            "http_method",
                            "http_methods",
                            "verb",
                            "verbs",
                        ):
                            nested_method_set.update(
                                method
                                for method in _method_tokens(nested_method_value)
                                if method
                            )
                    if nested_method_set:
                        nested_methods = sorted(nested_method_set)
                    for nested_key in ("href", "url", "uri"):
                        nested_value = raw_value.get(nested_key)
                        if isinstance(nested_value, str):
                            raw_targets.append((nested_value, nested_methods))
                elif (
                    isinstance(raw_value, str)
                    and (
                        normalized_key in JSON_HYPERLINK_KEYS
                        or normalized_key.endswith(("_endpoint", "_uri", "_url"))
                    )
                ):
                    raw_targets.append((raw_value, sorted_mapping_methods))
                elif isinstance(raw_value, list) and (
                    normalized_key
                    in ("links", "urls", "endpoints", "resources")
                    or normalized_key.endswith(
                        ("_links", "_urls", "_uris", "_endpoints")
                    )
                ):
                    raw_targets.extend(
                        (item, sorted_mapping_methods)
                        for item in raw_value[:50]
                        if isinstance(item, str)
                    )
        for raw_target, target_methods in raw_targets:
            cleaned = strip_url_wrappers(raw_target.strip())
            lowered = cleaned.lower()
            if (
                not cleaned
                or any(ch.isspace() for ch in cleaned)
                or lowered.startswith(
                    ("data:", "javascript:", "mailto:", "tel:", "about:", "blob:", "#")
                )
            ):
                continue
            if not cleaned.startswith(("/", "./", "../", "//")) and not lowered.startswith(
                ("http://", "https://")
            ):
                continue
            resolved = urljoin(entity.name, cleaned)
            try:
                resolved_host = (urlsplit(resolved).hostname or "").lower()
            except ValueError:
                continue
            if resolved_host != parent_host:
                continue
            name = _canonical_entity_name("endpoint", resolved)
            if name is None:
                continue
            if len(extra) >= 50:
                break
            params = extract_url_params(cleaned)
            key = ("endpoint", endpoint_canonical_key(name))
            known_endpoint = endpoints_by_key.get(key)
            if known_endpoint is not None:
                if target_methods:
                    existing_methods = known_endpoint.attributes.get("methods")
                    merged_methods = set(target_methods)
                    if isinstance(existing_methods, list):
                        merged_methods.update(
                            normalize_http_method(item)
                            for item in existing_methods
                            if isinstance(item, str) and item.strip()
                        )
                    known_endpoint.attributes["methods"] = sorted(
                        method for method in merged_methods if method
                    )
                if params:
                    existing_params = known_endpoint.attributes.get("params")
                    merged_params = set(params)
                    if isinstance(existing_params, list):
                        merged_params.update(
                            normalize_parameter_name(str(item))
                            for item in existing_params
                            if isinstance(item, str) and item.strip()
                        )
                    known_endpoint.attributes["params"] = sorted(
                        param for param in merged_params if param
                    )
                relation_key = (key, entity.key, "discovered_from")
                if key != entity.key and relation_key not in seen_relations:
                    seen_relations.add(relation_key)
                    observation.relations.append(
                        RelationObservation(key, entity.key, "discovered_from")
                    )
                continue
            attrs: dict[str, object] = {}
            if target_methods:
                attrs["methods"] = sorted(set(target_methods))
            if params:
                attrs["params"] = sorted(set(params))
            discovered = EntityObservation(
                "endpoint",
                name,
                attrs,
                max(entity.confidence, TEXT_FALLBACK_CONFIDENCE),
            )
            endpoints_by_key[key] = discovered
            extra.append(discovered)
            if discovered.key != entity.key:
                relation = RelationObservation(key, entity.key, "discovered_from")
                relation_key = (relation.source, relation.target, relation.relation_type)
                if relation_key not in seen_relations:
                    seen_relations.add(relation_key)
                    observation.relations.append(relation)
        if len(extra) >= 50:
            break
    observation.entities.extend(extra)


def _add_graphql_introspection_params(observation: ExtractedObservation) -> None:
    """Add GraphQL operation variable and introspection argument names as endpoint params."""
    graphql_query_keys = {
        "query",
        "graphql",
        "graphqlquery",
        "graphql_query",
        "document",
        "operation",
    }

    def collect_query_strings(value: object, depth: int = 0) -> list[str]:
        if depth > 3:
            return []
        if isinstance(value, str):
            return [value] if "$" in value and ("query" in value.lower() or "mutation" in value.lower() or "subscription" in value.lower()) else []
        if isinstance(value, dict):
            found: list[str] = []
            for raw_key, raw_value in value.items():
                normalized_key = "".join(
                    char
                    for char in camel_to_snake(clean_edge_wrapped_token(str(raw_key)))
                    if char.isalnum() or char == "_"
                ).lower()
                if normalized_key in graphql_query_keys and isinstance(raw_value, str):
                    found.append(raw_value)
                elif normalized_key in (
                    "body",
                    "request",
                    "response",
                    "data",
                    "payload",
                    "text",
                    "content",
                    "query",
                ):
                    found.extend(collect_query_strings(raw_value, depth + 1))
            return found
        if isinstance(value, list):
            found = []
            for item in value[:20]:
                found.extend(collect_query_strings(item, depth + 1))
            return found
        return []

    for entity in observation.entities:
        if entity.entity_type != "endpoint":
            continue
        schema_params: set[str] = set()
        query_candidates = collect_query_strings(entity.attributes)
        query_candidates.extend(_html_markup_values(entity.attributes))
        for query_text in query_candidates:
            if len(query_text) > 500_000:
                continue
            for operation_match in re.finditer(
                r"(?is)\b(?:query|mutation|subscription)\b[^(\n{]*\(([^)]*)\)\s*(?:@[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?\s*)*\{",
                query_text,
            ):
                for variable_name in re.findall(
                    r"\$([A-Za-z_][A-Za-z0-9_]*)", operation_match.group(1)
                ):
                    clean_param = normalize_parameter_name(variable_name)
                    if clean_param:
                        schema_params.add(clean_param)
        for mapping in _iter_api_spec_mappings(entity.attributes):
            if not isinstance(mapping, dict):
                continue
            schema = mapping.get("__schema")
            if not isinstance(schema, dict):
                continue
            types = schema.get("types")
            if not isinstance(types, list):
                continue
            for type_entry in types[:200]:
                if not isinstance(type_entry, dict):
                    continue
                fields = type_entry.get("fields")
                if isinstance(fields, list):
                    for field_entry in fields[:200]:
                        if not isinstance(field_entry, dict):
                            continue
                        args = field_entry.get("args")
                        if not isinstance(args, list):
                            continue
                        for arg_entry in args[:100]:
                            if not isinstance(arg_entry, dict):
                                continue
                            raw_name = arg_entry.get("name")
                            if isinstance(raw_name, str):
                                clean_param = normalize_parameter_name(raw_name)
                                if clean_param:
                                    schema_params.add(clean_param)
                input_fields = type_entry.get("inputFields")
                if isinstance(input_fields, list):
                    for input_field in input_fields[:200]:
                        if not isinstance(input_field, dict):
                            continue
                        raw_name = input_field.get("name")
                        if isinstance(raw_name, str):
                            clean_param = normalize_parameter_name(raw_name)
                            if clean_param:
                                schema_params.add(clean_param)
        if not schema_params:
            continue
        existing_params = entity.attributes.get("params")
        merged_params = set(schema_params)
        if isinstance(existing_params, list):
            merged_params.update(
                normalize_parameter_name(str(item))
                for item in existing_params
                if isinstance(item, str) and item.strip()
            )
        entity.attributes["params"] = sorted(
            param for param in merged_params if param
        )


def is_static_asset(name: str, attributes: dict[str, object] | None = None) -> bool:
    """Whether an entity name or declared content type points at a static asset."""
    raw = name.split("?", 1)[0].split("#", 1)[0]
    if raw.lower().startswith(("http://", "https://")):
        try:
            path = urlsplit(raw).path.lower().rstrip("/")
        except ValueError:
            path = raw.lower().rstrip("/")
    else:
        path = raw.lower().rstrip("/")
    path = re.sub(r";[^/]*", "", path).rstrip("/")
    return path.endswith(STATIC_ASSET_EXTENSIONS) or _has_static_content_type(attributes)


URL_WRAPPER_PAIRS = {
    "`": "`",
    '"': '"',
    "'": "'",
    "*": "*",
    "{": "}",
    "<": ">",
    "(": ")",
    "[": "]",
    "\u201c": "\u201d",
    "\u2018": "\u2019",
}


def strip_url_wrappers(url: str) -> str:
    """Strip matching outer wrappers and trailing punctuation without mangling URL paths."""
    text = url.lstrip("\ufeff").strip()
    unmatched_closers = {")": "(", "]": "[", "}": "{", ">": "<"}
    while True:
        updated = text.rstrip(".,;:*!\u2026").strip()
        while updated.startswith("<") and updated.count("<") > updated.count(">"):
            updated = updated[1:].lstrip()
        while updated and updated[-1] in unmatched_closers:
            closer = updated[-1]
            if updated.count(closer) > updated.count(unmatched_closers[closer]):
                updated = updated[:-1]
                continue
            break
        while len(updated) >= 2 and updated[-1] == URL_WRAPPER_PAIRS.get(updated[0]):
            inner = updated[1:-1].strip()
            updated = inner
            if not updated:
                break
        updated = updated.strip("`\"'*!\u201c\u201d\u2018\u2019\u2026")
        if updated == text:
            return text
        text = updated


MARKDOWN_WRAPPER_PAIRS = {
    '"': '"',
    "'": "'",
    "`": "`",
    "*": "*",
    "\u201c": "\u201d",
    "\u2018": "\u2019",
}


def strip_markdown_wrappers(value: str) -> str:
    """Strip matching outer quote, backtick, or emphasis wrappers from a scalar value."""
    text = value.lstrip("\ufeff").strip()
    while True:
        if len(text) >= 2 and text[-1] == MARKDOWN_WRAPPER_PAIRS.get(text[0]):
            inner = text[1:-1].strip()
            if not inner:
                return ""
            text = inner
            continue
        candidate = text.rstrip(".,;:!?")
        if (
            candidate != text
            and len(candidate) >= 2
            and candidate[-1] == MARKDOWN_WRAPPER_PAIRS.get(candidate[0])
        ):
            inner = candidate[1:-1].strip()
            if not inner:
                return ""
            text = inner
            continue
        return text


def clean_surface_token(value: str) -> str:
    """Normalize a delimited surface token, trimming unmatched edge wrapper chars."""
    cleaned = strip_markdown_wrappers(value).strip()
    return cleaned.strip("`\"'*\u201c\u201d\u2018\u2019<>()").strip()


def clean_edge_wrapped_token(value: str, extra_chars: str = "") -> str:
    """Iteratively trim wrappers and edge punctuation from a wrapped scalar token."""
    chars = "`\"'*()<>.,;:!?" + extra_chars
    cleaned = value.strip()
    while True:
        updated = clean_surface_token(cleaned).strip(chars).strip()
        if updated == cleaned:
            return cleaned
        cleaned = updated


def normalize_http_method(value: str) -> str:
    """Normalize an HTTP method token by trimming wrappers and edge punctuation."""
    cleaned = clean_edge_wrapped_token(value, "[]{}")
    if not cleaned or any(char.isspace() or ord(char) < 32 for char in cleaned):
        return ""
    return cleaned.upper()


def normalize_parameter_name(value: str) -> str:
    """Normalize a parameter name by removing wrappers and query-string syntax."""
    decoded = unquote(html.unescape(value))
    cleaned = clean_edge_wrapped_token(decoded).lstrip("?&")
    cleaned = cleaned.split("#", 1)[0].split("=", 1)[0].strip().rstrip("?")
    cleaned = cleaned.strip(".,;:!")
    while cleaned.startswith("$") and len(cleaned) > 1:
        cleaned = cleaned[1:].lstrip()
    if (
        len(cleaned) >= 2
        and cleaned.startswith("[")
        and cleaned.endswith("]")
        and "[" not in cleaned[1:-1]
        and "]" not in cleaned[1:-1]
    ):
        inner = cleaned[1:-1].split(":", 1)[0].split("=", 1)[0].strip()
        return inner.rstrip("?").strip(".,;:!")
    if (
        len(cleaned) >= 2
        and cleaned.startswith("{")
        and cleaned.endswith("}")
        and "{" not in cleaned[1:-1]
        and "}" not in cleaned[1:-1]
    ):
        inner = cleaned[1:-1].split(":", 1)[0].split("=", 1)[0].strip()
        return inner.rstrip("?").strip(".,;:!")
    if re.fullmatch(r":[A-Za-z_][A-Za-z0-9_-]*\??", cleaned):
        return cleaned[1:].rstrip("?").strip(".,;:!")
    if ":" in cleaned:
        prefix, _, suffix = cleaned.rpartition(":")
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", prefix) and re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_-]*\??", suffix
        ):
            return suffix.rstrip("?").strip(".,;:!")
    if cleaned.startswith("$") and len(cleaned) > 1:
        return cleaned[1:].strip().strip(".,;:!")
    return cleaned


def normalize_secret_value(value: str) -> str:
    """Strip Markdown wrappers when present while preserving plain secret whitespace."""
    core = value.strip()
    stripped = strip_markdown_wrappers(core)
    if stripped and stripped != core:
        return stripped
    return value


def normalize_content_type_value(value: str) -> str:
    """Normalize a content-type value, including wrappers around the media type before parameters."""
    cleaned = clean_edge_wrapped_token(value)
    if ";" in cleaned:
        media_type, _, parameters = cleaned.partition(";")
        clean_params = parameters.strip().rstrip(";.,")
        clean_media = clean_surface_token(media_type)
        if clean_media:
            return f"{clean_media}; {clean_params}" if clean_params else clean_media
        return clean_media
    return clean_surface_token(cleaned)


def normalize_endpoint_url(url: str) -> str:
    """Normalize an endpoint URL by trimming trailing punctuation, query strings, and fragments.

    Scheme and host are case-insensitive, so canonicalize them while preserving path casing.
    """
    clean = strip_url_wrappers(url).split("?", 1)[0].split("#", 1)[0]
    if clean.lower().startswith(("http://", "https://")):
        scheme, _, rest = clean.partition("://")
        authority, slash, path = rest.partition("/")
        scheme = scheme.lower()
        userinfo, at, hostport = authority.rpartition("@")
        hostport = hostport.lower()
        if not at:
            userinfo, hostport = "", hostport
        if hostport.startswith("[") and "]" in hostport:
            bracket_end = hostport.index("]")
            raw_v6 = hostport[1:bracket_end]
            try:
                host = f"[{ipaddress.ip_address(raw_v6)}]"
            except ValueError:
                host = hostport[: bracket_end + 1]
            suffix = hostport[bracket_end + 1 :]
            if suffix == ":":
                suffix = ""
            elif suffix.startswith(":") and suffix[1:].isdigit():
                port_number = int(suffix[1:])
                if (scheme == "http" and port_number == 80) or (
                    scheme == "https" and port_number == 443
                ):
                    suffix = ""
                else:
                    suffix = f":{port_number}"
            hostport = host + suffix
        elif hostport.endswith(":") and hostport.count(":") == 1:
            hostport = hostport[:-1].rstrip(".")
        else:
            host, sep, port = hostport.rpartition(":")
            if sep and port.isdigit() and hostport.count(":") == 1:
                host = host.rstrip(".")
                try:
                    host = host.encode("idna").decode("ascii")
                except (UnicodeError, ValueError):
                    pass
                port_number = int(port)
                if (scheme == "http" and port_number == 80) or (
                    scheme == "https" and port_number == 443
                ):
                    hostport = host
                else:
                    hostport = f"{host}:{port_number}"
            else:
                hostport = hostport.rstrip(".")
                try:
                    hostport = hostport.encode("idna").decode("ascii")
                except (UnicodeError, ValueError):
                    pass
        authority = f"{userinfo}@{hostport}" if at else hostport
        if path:
            path = re.sub(
                r"%[0-9A-Fa-f]{2}", lambda match: match.group(0).upper(), path
            )
            normalized_path = posixpath.normpath(path)
            if normalized_path == ".":
                normalized_path = ""
            if path.endswith("/") and normalized_path and not normalized_path.endswith("/"):
                normalized_path += "/"
            path = normalized_path
        clean = f"{scheme}://{authority}{slash}{path}"
    return clean


def endpoint_canonical_key(url: str) -> str:
    """Comparison key that treats /path and /path/ as the same endpoint."""
    return url.rstrip("/") or url


def extract_url_params(url: str) -> list[str]:
    """Extract sorted unique query and path-template parameter names from a URL."""
    cleaned = strip_url_wrappers(url)
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return []
    params: set[str] = set()
    decoded_path = unquote(html.unescape(parsed.path))
    for template_param in re.findall(r"\{([^{}/]+)\}", decoded_path):
        clean_param = normalize_parameter_name(template_param.split(":", 1)[0])
        if clean_param:
            params.add(clean_param)
    for bracket_param in re.findall(
        r"(?:^|/)\[([A-Za-z_][A-Za-z0-9_-]*\??)\]", decoded_path
    ):
        clean_param = normalize_parameter_name(bracket_param.split(":", 1)[0])
        if clean_param:
            params.add(clean_param)
    for angle_param in re.findall(r"(?:^|/)<([^<>/]+)>", decoded_path):
        token = angle_param.rsplit(":", 1)[-1] if ":" in angle_param else angle_param
        clean_param = normalize_parameter_name(token)
        if clean_param:
            params.add(clean_param)
    for colon_param in re.findall(
        r"(?:^|/):([A-Za-z_][A-Za-z0-9_-]*\??)", decoded_path
    ):
        clean_colon_param = normalize_parameter_name(colon_param)
        if clean_colon_param:
            params.add(clean_colon_param)
    for matrix_param in re.findall(r";([^/;=]+)=", decoded_path):
        clean_matrix_param = normalize_parameter_name(matrix_param)
        if clean_matrix_param:
            params.add(clean_matrix_param)
    query = parsed.query
    if query:
        query = re.sub(r"(?i)&amp;|&#38;|&#x26;", "&", query)
        query = re.sub(r";(?=[^=;/&]+=)", "&", query)
        params.update(
            clean_key
            for key in parse_qs(query, keep_blank_values=True)
            if (clean_key := normalize_parameter_name(key))
        )
    return sorted(params)


@dataclass(slots=True)
class EntityObservation:
    entity_type: str
    name: str
    attributes: dict[str, Any] = field(default_factory=dict)
    confidence: float = 1.0

    @property
    def key(self) -> EntityKey:
        return (self.entity_type, self.name)


@dataclass(slots=True)
class RelationObservation:
    source: EntityKey
    target: EntityKey
    relation_type: str


@dataclass(slots=True)
class EvidenceObservation:
    kind: str = "http"
    request: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    summary: str = ""
    tool: str = ""
    verdict: str | None = None
    target_entity_id: str | None = None
    target_name: str | None = None
    technique: str | None = None
    identity_id: str | None = None
    http_method: str = ""
    parameter: str = ""
    content_hash: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class TechniqueResult:
    technique: str
    result: str
    details: str = ""
    target_id: str | None = None
    target_key: EntityKey | None = None
    identity_id: str | None = None
    http_method: str | None = None
    parameter: str | None = None
    verification: str | None = None
    scope_conditions: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ExtractedObservation:
    description: str
    entities: list[EntityObservation] = field(default_factory=list)
    relations: list[RelationObservation] = field(default_factory=list)
    techniques: list[TechniqueResult] = field(default_factory=list)
    evidence: list[EvidenceObservation] = field(default_factory=list)
    follow_ups: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    structured: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


VERIFICATION_ALIASES = {
    "unverified": "unverified",
    "claimed": "claimed",
    "claim": "claimed",
    "reported": "claimed",
    "supported": "supported",
    "evidence": "supported",
    "verified": "verified",
    "confirmed": "verified",
    "reproduced": "verified",
    "validated": "verified",
    "contradicted": "contradicted",
    "false_positive": "false_positive",
    "falsepositive": "false_positive",
    "fp": "false_positive",
    "invalid": "false_positive",
}


def _normalize_evidence_verification(value: object) -> str | None:
    if isinstance(value, bool):
        return "verified" if value else "unverified"
    if not isinstance(value, str):
        return None
    key = re.sub(r"[\s-]+", "_", clean_edge_wrapped_token(value).lower()).strip("_")
    return VERIFICATION_ALIASES.get(key) or VERIFICATION_ALIASES.get(key.replace("_", ""))


def _evidence_payload(value: object) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        stripped = value.lstrip("\ufeff").strip()
        if not stripped:
            return {}
        parsed = coerce_json_mapping(stripped)
        if parsed is not None:
            return parsed
        try:
            parsed_any = load_json_tolerant(stripped)
        except (json.JSONDecodeError, ValueError):
            parsed_any = None
        if isinstance(parsed_any, dict):
            return parsed_any
        return {"raw": value}
    if isinstance(value, list):
        return {"items": value}
    return {}


def _evidence_items(value: object) -> list[object]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    if isinstance(value, str):
        stripped = value.lstrip("\ufeff").strip()
        if not stripped:
            return []
        try:
            parsed = load_json_tolerant(stripped)
        except (json.JSONDecodeError, ValueError):
            parsed = None
        if isinstance(parsed, list):
            return parsed
        if isinstance(parsed, dict):
            return [parsed]
        return [{"summary": stripped}]
    return []


def _append_evidence_item(
    observation: ExtractedObservation,
    item: object,
    *,
    default_target_id: str | None = None,
    technique: str | None = None,
    identity_id: str | None = None,
    http_method: str = "",
    parameter: str = "",
    summary_hint: str = "",
) -> None:
    if isinstance(item, str) or isinstance(item, list):
        parsed = _evidence_payload(item)
        if parsed:
            item = parsed
        else:
            return
    if not isinstance(item, dict):
        return
    normalized_keys = {
        "".join(char for char in camel_to_snake(clean_edge_wrapped_token(str(key))) if char.isalnum() or char == "_"): value
        for key, value in item.items()
    }
    request = item.get("request") or normalized_keys.get("request") or normalized_keys.get("http_request")
    response = item.get("response") or normalized_keys.get("response") or normalized_keys.get("http_response")
    if request is None and any(key in normalized_keys for key in ("method", "url", "path", "headers", "body")):
        request = {
            key: item.get(raw_key)
            for raw_key, key in (
                ("method", "method"),
                ("url", "url"),
                ("path", "path"),
                ("headers", "headers"),
                ("body", "body"),
            )
            if item.get(raw_key) is not None
        }
    raw_kind = item.get("kind") or item.get("type") or normalized_keys.get("kind") or normalized_keys.get("type")
    kind = clean_edge_wrapped_token(str(raw_kind)).lower() if raw_kind else "http"
    raw_summary = (
        item.get("summary")
        or item.get("description")
        or item.get("details")
        or item.get("detail")
        or summary_hint
        or ""
    )
    raw_tool = item.get("tool") or item.get("tool_name") or item.get("source") or ""
    raw_verdict = item.get("verdict") or item.get("status") or item.get("result")
    raw_hash = item.get("content_hash") or item.get("contentHash") or item.get("hash") or ""
    raw_metadata = item.get("metadata") or item.get("meta") or {}
    if not isinstance(raw_metadata, dict):
        parsed_meta = coerce_json_mapping(raw_metadata) if isinstance(raw_metadata, str) else None
        raw_metadata = parsed_meta or {}
    raw_target_id = (
        item.get("target_entity_id")
        or item.get("targetEntityId")
        or item.get("target_id")
        or default_target_id
    )
    raw_target_name = item.get("target_name") or item.get("targetName")
    if not raw_target_name and isinstance(item.get("target"), str):
        raw_target_name = item.get("target")
    raw_technique = item.get("technique") or item.get("technique_id") or technique
    if isinstance(raw_technique, str):
        raw_technique = normalize_technique_id(raw_technique) or None
    else:
        raw_technique = technique
    raw_identity = item.get("identity_id") or item.get("identity") or identity_id
    raw_method = item.get("http_method") or item.get("httpMethod") or item.get("method") or http_method
    raw_param = item.get("parameter") or item.get("param") or parameter
    request_payload = _evidence_payload(request)
    response_payload = _evidence_payload(response)
    if not raw_method and isinstance(request_payload, dict):
        raw_method = request_payload.get("method") or request_payload.get("http_method")
    if not raw_param and isinstance(request_payload, dict):
        request_url = request_payload.get("url")
        if isinstance(request_url, str) and "?" in request_url:
            request_params = extract_url_params(request_url)
            if len(request_params) == 1:
                raw_param = request_params[0]
    if not raw_target_name and isinstance(request_payload, dict):
        request_url = request_payload.get("url") or request_payload.get("path")
        if isinstance(request_url, str) and request_url.strip().startswith(
            ("http://", "https://", "/")
        ):
            raw_target_name = normalize_endpoint_url(request_url)
    if not raw_hash:
        hash_payload = json.dumps(
            {"request": request_payload, "response": response_payload},
            sort_keys=True,
            default=str,
        )
        raw_hash = "sha256:" + hashlib.sha256(hash_payload.encode("utf-8")).hexdigest()
    evidence = EvidenceObservation(
        kind=kind or "http",
        request=request_payload,
        response=response_payload,
        summary=str(raw_summary) if raw_summary is not None else "",
        tool=str(raw_tool or ""),
        verdict=str(raw_verdict) if raw_verdict is not None else None,
        target_entity_id=str(raw_target_id) if raw_target_id is not None else None,
        target_name=str(raw_target_name) if raw_target_name is not None else None,
        technique=raw_technique if isinstance(raw_technique, str) else None,
        identity_id=str(raw_identity) if raw_identity is not None else None,
        http_method=normalize_http_method(raw_method) if isinstance(raw_method, str) else "",
        parameter=normalize_parameter_name(raw_param) if isinstance(raw_param, str) else "",
        content_hash=str(raw_hash or ""),
        metadata=raw_metadata,
    )
    if evidence.request or evidence.response or evidence.summary or evidence.content_hash or evidence.tool:
        observation.evidence.append(evidence)


def _add_evidence_records(observation: ExtractedObservation, data: dict[str, Any]) -> None:
    evidence_keys = (
        "evidence",
        "artifacts",
        "http_exchanges",
        "httpExchanges",
        "http_trace",
        "httpTrace",
        "http",
        "exchanges",
        "traces",
        "tool_calls",
        "toolCalls",
    )
    for key in evidence_keys:
        if key not in data:
            continue
        for item in _evidence_items(data.get(key)):
            _append_evidence_item(observation, item, summary_hint=observation.description)
    # Nested request/response envelopes on top-level or response objects can carry traces.
    for nested_key in ("data", "result", "response", "payload"):
        nested = coerce_json_mapping(data.get(nested_key)) if isinstance(data.get(nested_key), str) else data.get(nested_key)
        if isinstance(nested, dict) and nested is not data:
            for key in evidence_keys:
                if key in nested:
                    for item in _evidence_items(nested.get(key)):
                        _append_evidence_item(observation, item, summary_hint=observation.description)


def extract_observation(raw_text: str) -> ExtractedObservation:
    """Turn raw worker output into a structured observation.

    Structured v2 payloads are read field by field; legacy ``{description}`` payloads and
    free text fall back to pattern extraction from the description with reduced confidence.
    """
    try:
        payload = extract_json_object(raw_text)
    except ValueError:
        return _from_text(raw_text.strip())
    data = _unwrap(payload)
    description = extract_description(data) or raw_text.strip()
    structured_keys = PROBE_STRUCTURED_KEYS
    compact_value = (
        data.get("technique")
        or data.get("technique_id")
        or data.get("techniqueId")
    )
    has_compact_technique = isinstance(compact_value, (str, dict)) and (
        bool(COMPACT_TECHNIQUE_SIGNAL_KEYS & set(data))
        or (
            isinstance(compact_value, dict)
            and bool(COMPACT_TECHNIQUE_SIGNAL_KEYS & set(compact_value))
        )
    )
    if not (structured_keys & set(data) or has_compact_technique):
        return _from_text(description)

    observation = ExtractedObservation(description=description, structured=True)
    _add_evidence_records(observation, data)
    for entity_key in ("entities", "entity"):
        for item in _list(
            data,
            entity_key,
            observation.warnings,
            allow_single_mapping=True,
            allow_single_string=entity_key == "entity",
        ):
            _add_entity(observation, item)
    for group_key, entity_type in (
        ("hosts", "host"),
        ("hostnames", "host"),
        ("domains", "domain"),
        ("fqdns", "domain"),
        ("subdomains", "domain"),
        ("networks", "network"),
        ("services", "service"),
        ("endpoints", "endpoint"),
        ("routes", "endpoint"),
        ("urls", "endpoint"),
        ("ips", "host"),
        ("credentials", "credential"),
        ("users", "credential"),
        ("accounts", "credential"),
        ("modules", "module"),
    ):
        if group_key not in data:
            continue
        for item in _list(
            data,
            group_key,
            observation.warnings,
            allow_single_mapping=True,
            allow_single_string=True,
        ):
            if isinstance(item, dict):
                grouped_item = dict(item)
                if not any(
                    key in grouped_item
                    for key in ("type", "entity_type", "entityType", "kind")
                ):
                    grouped_item["type"] = entity_type
                _add_entity(observation, grouped_item)
            elif isinstance(item, str):
                _add_entity(
                    observation,
                    {"type": entity_type, "name": item, "attributes": {}},
                )
            else:
                _add_entity(observation, item)
    if not observation.entities:
        seen_text_keys: set[EntityKey] = set()
        for match in URL_RE.finditer(description):
            raw_url = match.group(0)
            url = normalize_endpoint_url(raw_url)
            if not url or not _valid_absolute_endpoint_url(url):
                continue
            params = extract_url_params(raw_url)
            attrs = {"params": params} if params else {}
            _add_text_entity(observation, seen_text_keys, "endpoint", url, attrs)
        _add_text_hosts(observation, seen_text_keys, description)
    _add_endpoint_services(observation)
    _add_header_discovered_endpoints(observation)
    _add_html_discovered_endpoints(observation)
    _add_api_spec_endpoints(observation)
    _add_json_asset_manifest_endpoints(observation)
    _add_body_text_endpoints(observation)
    _add_json_hyperlink_endpoints(observation)
    _add_graphql_introspection_params(observation)
    _add_html_form_credentials(observation)
    _add_header_credentials(observation)
    _add_structured_credentials(observation)
    _add_url_credentials(observation)
    for relation_key in ("relations", "relationships", "edges"):
        for item in _list(
            data, relation_key, observation.warnings, allow_single_mapping=True
        ):
            _add_relation(observation, item)
    for technique_key in (
        "techniques_applied",
        "techniquesApplied",
        "techniques",
        "technique_results",
        "technique_result",
        "techniqueResult",
    ):
        if technique_key not in data:
            continue
        allow_string = technique_key in ("technique_result", "techniqueResult")
        for item in _list(
            data,
            technique_key,
            observation.warnings,
            allow_single_mapping=True,
            allow_single_string=allow_string,
        ):
            _add_technique(observation, item)
    if not observation.techniques:
        compact_key = next(
            (key for key in ("technique", "technique_id", "techniqueId") if key in data),
            None,
        )
        if compact_key is not None:
            compact_technique = data.get(compact_key)
            has_top_level_result = bool(COMPACT_TECHNIQUE_SIGNAL_KEYS & set(data))
            if isinstance(compact_technique, dict) and not has_top_level_result:
                _add_technique(observation, compact_technique)
            else:
                _add_technique(observation, data)
    _add_technique_target_entities(observation)
    _append_follow_up_items(
        observation,
        _collect_follow_up_items(data, observation.warnings),
    )
    if len(observation.warnings) > MAX_EXTRACTED_WARNINGS:
        observation.warnings = observation.warnings[:MAX_EXTRACTED_WARNINGS]
    return observation


FOLLOW_UP_KEYS = (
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
)


def _collect_follow_up_items(
    data: dict[str, Any], warnings: list[str]
) -> list[Any]:
    items: list[Any] = []
    for follow_up_key in FOLLOW_UP_KEYS:
        if follow_up_key in data:
            items.extend(
                _list(
                    data,
                    follow_up_key,
                    warnings,
                    allow_single_mapping=True,
                    allow_single_string=True,
                )
            )
    return items


def _append_follow_up_items(
    observation: ExtractedObservation, follow_up_items: list[Any]
) -> None:
    seen_follow_ups = {existing.casefold() for existing in observation.follow_ups}
    for item in follow_up_items:
        if len(observation.follow_ups) >= MAX_EXTRACTED_FOLLOW_UPS:
            break
        item = _decode_json_object_item(item)
        if isinstance(item, dict):
            item = next(
                (
                    item.get(key)
                    for key in (
                        "text",
                        "description",
                        "suggestion",
                        "action",
                        "hint",
                        "follow_up",
                        "followUp",
                        "message",
                        "details",
                    )
                    if isinstance(item.get(key), str) and item.get(key, "").strip()
                ),
                None,
            )
        if not isinstance(item, str):
            continue
        follow_up = item.lstrip("\ufeff").strip()
        if len(follow_up) > MAX_EXTRACTED_FOLLOW_UP_CHARS:
            follow_up = follow_up[: MAX_EXTRACTED_FOLLOW_UP_CHARS - 1].rstrip() + "\u2026"
        key = follow_up.casefold()
        if not follow_up or key in seen_follow_ups:
            continue
        seen_follow_ups.add(key)
        observation.follow_ups.append(follow_up)


def _unwrap(payload: dict[str, Any]) -> dict[str, Any]:
    is_accepted = False
    explicit_flag = False
    for key in ("accepted", "ok", "success"):
        if key not in payload:
            continue
        accepted = coerce_accepted_flag(payload.get(key))
        if accepted is not None:
            explicit_flag = True
            is_accepted = accepted
            break
    for key in (
        "data",
        "result",
        "response",
        "output",
        "payload",
        "finding",
        "observation",
    ):
        data = coerce_json_mapping(payload.get(key))
        if data is None:
            continue
        compact_value = (
            data.get("technique")
            or data.get("technique_id")
            or data.get("techniqueId")
        )
        has_compact_technique = isinstance(compact_value, (str, dict)) and (
            bool(COMPACT_TECHNIQUE_SIGNAL_KEYS & set(data))
            or (
                isinstance(compact_value, dict)
                and bool(COMPACT_TECHNIQUE_SIGNAL_KEYS & set(compact_value))
            )
        )
        if not (PROBE_STRUCTURED_KEYS & set(data) or has_compact_technique):
            continue
        if is_accepted or not explicit_flag:
            return data
    if is_accepted:
        for key in (
            "data",
            "result",
            "response",
            "output",
            "payload",
            "finding",
            "observation",
        ):
            data = coerce_json_mapping(payload.get(key))
            if data is not None:
                return data
    return payload


def extract_description(data: dict[str, Any]) -> str:
    for key in ("description", "summary", "message", "details", "detail"):
        description = data.get(key)
        if isinstance(description, str):
            cleaned = description.lstrip("\ufeff").strip()
            if cleaned:
                return cleaned
    fact = data.get("fact")
    if isinstance(fact, dict):
        for key in ("description", "summary", "message", "details", "detail"):
            description = fact.get(key)
            if isinstance(description, str):
                cleaned = description.lstrip("\ufeff").strip()
                if cleaned:
                    return cleaned
    return ""


def _list(
    data: dict[str, Any],
    key: str,
    warnings: list[str],
    *,
    allow_single_mapping: bool = False,
    allow_single_string: bool = False,
) -> list[Any]:
    value = data.get(key, [])
    if isinstance(value, list):
        return value
    if allow_single_mapping and isinstance(value, dict):
        return [value]
    if isinstance(value, str) and value.lstrip("\ufeff").strip().startswith(("[", "{")):
        try:
            parsed_value = load_json_tolerant(value.lstrip("\ufeff").strip())
        except json.JSONDecodeError:
            parsed_value = None
        if isinstance(parsed_value, list):
            return parsed_value
        if isinstance(parsed_value, dict) and allow_single_mapping:
            return [parsed_value]
    if allow_single_string and isinstance(value, str) and value.strip():
        return [value]
    warnings.append(f"{key} is not a list")
    return []


def _valid_dns_labels(value: str) -> bool:
    return all(
        label
        and label.isascii()
        and len(label) <= 63
        and not label.startswith("-")
        and not label.endswith("-")
        and all(ch.isalnum() or ch in "-_" for ch in label)
        for label in value.split(".")
    )


def _valid_absolute_endpoint_url(url: str) -> bool:
    if any(char.isspace() or ord(char) < 32 for char in url):
        return False
    if not url.lower().startswith(("http://", "https://")):
        return True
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
        if not _valid_dns_labels(parsed.hostname):
            return False
    return port is None or 1 <= port <= 65535


def _canonical_entity_name(entity_type: str, clean: str) -> str | None:
    clean = strip_markdown_wrappers(clean)
    while True:
        markdown_clean = strip_markdown_wrappers(clean)
        if markdown_clean != clean:
            clean = markdown_clean
            continue
        if (
            len(clean) >= 2
            and clean[0] in "<("
            and clean[-1] == URL_WRAPPER_PAIRS[clean[0]]
        ):
            inner = clean[1:-1].strip()
            if not inner:
                clean = ""
                break
            clean = inner
            continue
        break
    if not clean:
        return None
    if entity_type == "endpoint":
        normalized_candidate = normalize_endpoint_url(clean)
        if not normalized_candidate or not _valid_absolute_endpoint_url(normalized_candidate):
            return None
        return normalized_candidate
    if entity_type == "domain":
        value = clean.lower().rstrip(".")
        if not value or ":" in value:
            return None
        if any(ch.isspace() or ch in "[]/\\" for ch in value):
            return None
        candidate = value[2:] if value.startswith("*.") else value
        if not candidate or candidate == "*" or any(not label for label in candidate.split(".")):
            return None
        wildcard_prefix = "*." if value.startswith("*.") else ""
        encode_target = value[2:] if wildcard_prefix else value
        try:
            encoded_target = encode_target.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            encoded_target = encode_target
        encoded = f"{wildcard_prefix}{encoded_target}" if wildcard_prefix else encoded_target
        candidate_encoded = encoded[2:] if wildcard_prefix else encoded
        return encoded if _valid_dns_labels(candidate_encoded) else None
    if entity_type == "host":
        value = clean.lower().rstrip(".")
        if value.startswith("[") and value.endswith("]") and ":" in value:
            value = value[1:-1]
        elif "[" in value or "]" in value:
            return None
        if not value or not value.strip("."):
            return None
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            if ":" in value:
                return None
            if any(ch.isspace() or ch in "[]/\\" for ch in value):
                return None
            if any(not label for label in value.split(".")):
                return None
            try:
                encoded = value.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                encoded = value
            return encoded if _valid_dns_labels(encoded) else None
    if entity_type == "network":
        try:
            return str(ipaddress.ip_network(clean, strict=False))
        except ValueError:
            return None
    if entity_type in ("module", "credential"):
        return clean if any(char.isalnum() for char in clean) else None
    if entity_type == "service":
        value = re.sub(
            r"\s*/\s*", "/", re.sub(r"\s*:\s*", ":", clean.lower())
        ).rstrip("/")
        hostport, slash, proto = value.partition("/")
        if proto and not re.fullmatch(r"[a-z][a-z0-9_-]{0,15}", proto):
            return None
        if ":" in hostport:
            host, _, port = hostport.rpartition(":")
            bracketed_v6 = host.startswith("[") and host.endswith("]")
            if bracketed_v6:
                try:
                    parsed = ipaddress.ip_address(host[1:-1])
                except ValueError:
                    return None
                if parsed.version != 6:
                    return None
                host = f"[{parsed}]"
            elif ":" in host:
                return None
            else:
                host = host.rstrip(".").lower()
                if not host:
                    return None
                if any(ch.isspace() or ch in "[]/\\" for ch in host):
                    return None
                if any(not label for label in host.split(".")):
                    return None
                try:
                    host = host.encode("idna").decode("ascii")
                except (UnicodeError, ValueError):
                    pass
                if not _valid_dns_labels(host):
                    return None
            if not port.isdigit():
                return None
            port_number = int(port)
            if not 1 <= port_number <= 65535:
                return None
            port = str(port_number)
            value = f"{host}:{port}{slash}{proto}"
        else:
            host = hostport.rstrip(".").lower()
            if not host:
                return None
            if any(ch.isspace() or ch in "[]/\\" for ch in host):
                return None
            if any(not label for label in host.split(".")):
                return None
            try:
                host = host.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                pass
            if not _valid_dns_labels(host):
                return None
            value = f"{host}{slash}{proto}"
        return value.rstrip("/") or value
    return clean


def _entity_metadata_sources(value: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the entity mapping plus nested metadata mappings for field lookup."""
    sources = [value]
    for key in ("attributes", "attrs", "metadata", "meta", "properties", "props"):
        candidate = coerce_json_mapping(value.get(key))
        if isinstance(candidate, dict):
            sources.append(candidate)
    return sources


def _first_entity_field(sources: list[dict[str, Any]], keys: tuple[str, ...]) -> Any:
    for source in sources:
        for key in keys:
            candidate = source.get(key)
            if candidate is not None and (
                not isinstance(candidate, str) or candidate.strip()
            ):
                return candidate
    return None


def _raw_entity_name(value: dict[str, Any]) -> Any:
    name = value.get("name")
    if isinstance(name, str) and name.strip():
        return name
    for alias in (
        "value",
        "url",
        "path",
        "address",
        "hostname",
        "host_name",
        "hostName",
        "endpoint",
        "endpoint_url",
        "endpointUrl",
        "base_url",
        "baseUrl",
        "uri",
        "uri_path",
        "uriPath",
        "ip",
        "ip_address",
        "ipAddress",
        "cidr",
        "subnet",
    ):
        candidate = value.get(alias)
        if isinstance(candidate, str) and candidate.strip():
            return candidate
    return name


def _entity_key_from_string(value: str) -> EntityKey | None:
    clean = strip_url_wrappers(value)
    if not clean:
        return None
    prefix, separator, remainder = clean.partition(":")
    if separator:
        normalized_type = normalize_entity_type(prefix)
        if normalized_type in ENTITY_TYPES:
            canonical = _canonical_entity_name(normalized_type, remainder.strip())
            return (normalized_type, canonical) if canonical is not None else None
    lowered = clean.lower()
    if lowered.startswith(("http://", "https://", "/")):
        canonical = _canonical_entity_name("endpoint", clean)
        return ("endpoint", canonical) if canonical is not None else None
    if "/" in clean:
        try:
            return ("network", str(ipaddress.ip_network(clean, strict=False)))
        except ValueError:
            pass
    if clean.startswith("[") and clean.endswith("]") and ":" in clean:
        try:
            return ("host", str(ipaddress.ip_address(clean[1:-1])))
        except ValueError:
            pass
    try:
        return ("host", str(ipaddress.ip_address(clean)))
    except ValueError:
        pass
    host, colon, port_and_proto = clean.rpartition(":")
    if colon and port_and_proto.split("/", 1)[0].isdigit():
        canonical = _canonical_entity_name("service", clean)
        return ("service", canonical) if canonical is not None else None
    return None


def _entity_key(value: Any) -> EntityKey | None:
    if isinstance(value, str):
        stripped_value = value.lstrip("\ufeff").strip()
        if stripped_value.startswith("["):
            try:
                parsed_pair = load_json_tolerant(stripped_value)
            except json.JSONDecodeError:
                parsed_pair = None
            if (
                isinstance(parsed_pair, list)
                and len(parsed_pair) == 2
                and all(isinstance(part, str) for part in parsed_pair)
            ):
                return _entity_key(parsed_pair)
        return _entity_key_from_string(value)
    if (
        isinstance(value, (list, tuple))
        and len(value) == 2
        and all(isinstance(part, str) for part in value)
    ):
        return _entity_key({"type": value[0], "name": value[1]})
    if not isinstance(value, dict):
        return None
    raw_type = (
        value.get("type")
        or value.get("entity_type")
        or value.get("entityType")
        or value.get("kind")
    )
    entity_type = normalize_entity_type(raw_type) if isinstance(raw_type, str) else None
    metadata_sources = _entity_metadata_sources(value)
    name = _raw_entity_name(value)
    if not isinstance(name, str) or not name.strip():
        for name_key in TYPE_SPECIFIC_NAME_KEYS.get(entity_type, ()):
            candidate_name = _first_entity_field(metadata_sources, (name_key,))
            if isinstance(candidate_name, str) and candidate_name.strip():
                name = candidate_name
                break
    if entity_type == "service":
        raw_host = _first_entity_field(
            metadata_sources, ("host", "hostname", "ip", "address")
        )
        if raw_host is None and isinstance(name, str):
            candidate_host = clean_edge_wrapped_token(name)
            if candidate_host and (
                (candidate_host.startswith("[") and candidate_host.endswith("]"))
                or (
                    ":" not in candidate_host
                    and "/" not in candidate_host
                    and not any(char.isspace() for char in candidate_host)
                )
            ):
                raw_host = name
        raw_port = _first_entity_field(
            metadata_sources, ("port", "port_number", "portNumber")
        )
        if isinstance(raw_host, str) and raw_host.strip() and raw_port is not None:
            clean_host = clean_edge_wrapped_token(raw_host)
            if ":" in clean_host and not (
                clean_host.startswith("[") and clean_host.endswith("]")
            ):
                clean_host = f"[{clean_host}]"
            port_text = clean_edge_wrapped_token(str(raw_port))
            port_number = port_text.split("/", 1)[0]
            if port_number.isdigit() and (
                not isinstance(name, str)
                or not name.strip()
                or clean_edge_wrapped_token(name).strip() == clean_host
            ):
                if "/" not in port_text:
                    raw_proto = _first_entity_field(
                        metadata_sources, ("protocol", "proto")
                    ) or "tcp"
                    clean_proto = clean_edge_wrapped_token(str(raw_proto)).lower() or "tcp"
                    clean_proto = clean_proto.split("/", 1)[0]
                    if clean_proto in ("http", "https", "tls", "ssl", "ws", "wss"):
                        clean_proto = "tcp"
                    port_text = f"{port_text}/{clean_proto}"
                name = f"{clean_host}:{port_text}"
    if (
        entity_type == "credential"
        and (not isinstance(name, str) or not name.strip())
    ):
        username = _first_entity_field(metadata_sources, ("username", "user", "login"))
        if isinstance(username, str) and username.strip():
            clean_username = clean_edge_wrapped_token(username)
            password = _first_entity_field(
                metadata_sources, ("password", "pass", "passwd", "pwd", "secret")
            )
            clean_password = (
                normalize_secret_value(password)
                if isinstance(password, str) and password.strip()
                else ""
            )
            name = (
                f"{clean_username}:{clean_password}"
                if clean_password
                else clean_username
            )
    if entity_type not in ENTITY_TYPES or not isinstance(name, str) or not name.strip():
        return None
    clean = _canonical_entity_name(entity_type, name.strip())
    if clean is None and isinstance(value, dict):
        for alias in (
            "url",
            "uri",
            "base_url",
            "baseUrl",
            "endpoint_url",
            "endpointUrl",
            "endpoint",
            "path",
            "address",
            "hostname",
            "host_name",
            "hostName",
            "ip",
            "ip_address",
            "ipAddress",
            "cidr",
            "subnet",
        ):
            candidate = value.get(alias)
            if isinstance(candidate, str) and candidate.strip():
                clean_candidate = _canonical_entity_name(entity_type, candidate.strip())
                if clean_candidate is not None:
                    clean = clean_candidate
                    break
    if clean is None and isinstance(value, dict):
        for name_key in TYPE_SPECIFIC_NAME_KEYS.get(entity_type, ()):
            candidate = value.get(name_key)
            if isinstance(candidate, str) and candidate.strip():
                clean_candidate = _canonical_entity_name(entity_type, candidate.strip())
                if clean_candidate is not None:
                    clean = clean_candidate
                    break
    if clean is None:
        return None
    return (entity_type, clean)


def _parse_header_list(raw_headers: list[object]) -> dict[str, object]:
    parsed_headers: dict[str, object] = {}
    for header_item in raw_headers:
        if isinstance(header_item, dict):
            raw_name = (
                header_item.get("name")
                or header_item.get("key")
                or header_item.get("header")
                or header_item.get("header_name")
                or header_item.get("headerName")
                or header_item.get("field")
            )
            raw_value = header_item.get("value", "")
            if "value" not in header_item:
                for value_key in (
                    "values",
                    "header_value",
                    "headerValue",
                    "header_values",
                    "headerValues",
                    "val",
                ):
                    if value_key in header_item:
                        raw_value = header_item[value_key]
                        break
            parsed_headers_entry = (
                (raw_name, raw_value)
                if isinstance(raw_name, str) and raw_name.strip()
                else None
            )
            if parsed_headers_entry is None:
                continue
            header_name, header_value = parsed_headers_entry
            clean_name = clean_surface_token(header_name)
            if not clean_name:
                continue
            clean_value = clean_header_value(raw_value)
            if clean_value is None:
                continue
            lowered = clean_name.lower()
            for existing_name in list(parsed_headers):
                if str(existing_name).strip().lower() == lowered:
                    parsed_headers.pop(existing_name)
            parsed_headers[clean_name] = clean_value
            continue
        if isinstance(header_item, (list, tuple)) and len(header_item) == 2:
            header_name, header_value = header_item
            if isinstance(header_name, str):
                clean_name = clean_surface_token(header_name)
                if clean_name:
                    clean_value = (
                        clean_header_value(header_value)
                    )
                    if clean_value is None:
                        continue
                    lowered = clean_name.lower()
                    for existing_name in list(parsed_headers):
                        if str(existing_name).strip().lower() == lowered:
                            parsed_headers.pop(existing_name)
                    parsed_headers[clean_name] = clean_value
            continue
        if not isinstance(header_item, str) or ":" not in header_item:
            continue
        header_name, header_value = header_item.split(":", 1)
        header_name = clean_surface_token(header_name)
        if not header_name:
            continue
        lowered = header_name.lower()
        for existing_name in list(parsed_headers):
            if existing_name.strip().lower() == lowered:
                parsed_headers.pop(existing_name)
        parsed_headers[header_name] = clean_header_value(header_value)
    return parsed_headers


def _normalize_header_mapping(raw_headers: dict[object, object]) -> dict[str, object]:
    parsed_headers: dict[str, object] = {}
    for raw_name, raw_value in raw_headers.items():
        header_name = clean_surface_token(str(raw_name))
        if not header_name:
            continue
        header_value = clean_header_value(raw_value)
        if header_value is None:
            continue
        lowered = header_name.lower()
        for existing_name in list(parsed_headers):
            if existing_name.strip().lower() == lowered:
                parsed_headers.pop(existing_name)
        parsed_headers[header_name] = header_value
    return parsed_headers


def coerce_accepted_flag(value: object) -> bool | None:
    """Coerce direct, numeric, or word-form envelope acceptance flags."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        cleaned = clean_edge_wrapped_token(value).lower()
        if cleaned in ("true", "yes", "1", "ok", "success", "accepted", "on"):
            return True
        if cleaned in (
            "false",
            "no",
            "0",
            "error",
            "fail",
            "failed",
            "rejected",
            "off",
        ):
            return False
    return None


def _coerce_bool_flag(value: object) -> bool | None:
    """Coerce direct, numeric, or word-form boolean flags for technique outcomes."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        cleaned = clean_edge_wrapped_token(value).lower()
        if cleaned in ("true", "yes", "1", "confirmed", "found"):
            return True
        if cleaned in ("false", "no", "0", "unconfirmed", "none"):
            return False
    return None


def normalize_numeric_text(value: str) -> str:
    """Trim edge wrappers and sentence punctuation from numeric text, preserving leading decimals."""
    cleaned = value.strip()
    while True:
        updated = clean_surface_token(cleaned).strip()
        updated = updated.rstrip(".,;:!?").lstrip(",;:!?").strip()
        if updated == cleaned:
            break
        cleaned = updated
    if cleaned.endswith("%"):
        prefix = clean_surface_token(cleaned[:-1]).strip()
        prefix = prefix.rstrip(".,;:!?").lstrip(",;:!?").strip()
        cleaned = f"{prefix}%" if prefix else ""
    return cleaned


def confidence_word_score(value: str) -> float | None:
    """Return a calibrated confidence score for common confidence words."""
    cleaned = normalize_numeric_text(value).lower()
    key = re.sub(r"[\s-]+", "_", cleaned).strip("_")
    return CONFIDENCE_WORDS.get(key)


def _normalize_confidence(value: object) -> float:
    if isinstance(value, str):
        word_value = confidence_word_score(value)
        if word_value is not None:
            return word_value
        cleaned = normalize_numeric_text(value)
        try:
            if cleaned.endswith("%"):
                confidence = float(cleaned[:-1].strip()) / 100.0
            else:
                confidence = float(cleaned)
        except ValueError:
            return 1.0
    else:
        try:
            confidence = float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return 1.0
    if not math.isfinite(confidence):
        return 1.0
    return max(0.0, min(1.0, confidence))


def _decode_json_object_item(item: Any) -> Any:
    """Decode a JSON object string item into a dictionary when possible."""
    if isinstance(item, str) and item.lstrip("\ufeff").strip().startswith("{"):
        try:
            parsed = load_json_tolerant(item.lstrip("\ufeff").strip())
        except json.JSONDecodeError:
            return item
        if isinstance(parsed, dict):
            return parsed
    return item


def _add_entity(observation: ExtractedObservation, item: Any) -> None:
    item = _decode_json_object_item(item)
    if isinstance(item, str):
        raw_value = item.strip()
        stripped_url = strip_url_wrappers(raw_value)
        if stripped_url.startswith(("http://", "https://", "/")):
            if _canonical_entity_name("endpoint", stripped_url) is not None:
                item = {"type": "endpoint", "name": stripped_url, "attributes": {}}
        else:
            try:
                address = ipaddress.ip_address(
                    raw_value.strip("[]`'\"")
                )
            except ValueError:
                pass
            else:
                item = {"type": "host", "name": str(address), "attributes": {}}
    key = _entity_key(item)
    if key is None:
        observation.warnings.append(f"skipped malformed entity {item!r:.120}")
        return
    if not isinstance(item, dict):
        item = {"type": key[0], "name": key[1], "attributes": {}}
    flat_attributes: dict[str, Any] = {}
    flat_header_fields: dict[str, Any] = {}
    for raw_key, raw_value in item.items():
        if isinstance(raw_key, str) and clean_surface_token(raw_key).casefold() == key[0]:
            continue
        canonical_key = canonical_attribute_key(raw_key)
        if canonical_key is None:
            if isinstance(raw_key, str) and header_lookup_name(raw_key) in FLAT_ENTITY_HEADER_NAMES:
                flat_header_fields[str(raw_key)] = raw_value
            elif isinstance(raw_key, str):
                clean_key = clean_edge_wrapped_token(raw_key)
                if clean_key and clean_key.casefold() not in RESERVED_ENTITY_KEYS:
                    flat_attributes[clean_key] = raw_value
            continue
        if canonical_key in flat_attributes:
            flat_attributes[canonical_key] = _merge_surface_attribute_values(
                canonical_key, flat_attributes[canonical_key], raw_value
            )
        else:
            flat_attributes[canonical_key] = raw_value
    if flat_header_fields:
        flat_attributes["headers"] = _merge_surface_attribute_values(
            "headers", flat_attributes.get("headers", {}), flat_header_fields
        )
    combined_attributes: dict[str, Any] = {}
    for metadata_key in ("metadata", "meta", "properties", "props"):
        candidate_metadata = coerce_json_mapping(item.get(metadata_key))
        if candidate_metadata is not None:
            combined_attributes.update(candidate_metadata)
    combined_attributes.update(flat_attributes)
    for attributes_key in ("attrs", "attributes"):
        candidate_attributes = coerce_json_mapping(item.get(attributes_key))
        if candidate_attributes is not None:
            combined_attributes.update(candidate_attributes)
    attributes = combined_attributes
    raw_confidence = item.get("confidence")
    if raw_confidence is None:
        raw_confidence = item.get("score")
    if raw_confidence is None:
        raw_confidence = item.get("certainty", 1.0)
    confidence = _normalize_confidence(raw_confidence)
    for attr_key in list(attributes):
        canonical_key = canonical_attribute_key(attr_key)
        if canonical_key is not None and attr_key != canonical_key:
            value = attributes.pop(attr_key)
            if canonical_key in attributes:
                attributes[canonical_key] = _merge_surface_attribute_values(
                    canonical_key, attributes[canonical_key], value
                )
            else:
                attributes[canonical_key] = value
        elif canonical_key is None and isinstance(attr_key, str):
            clean_key = clean_edge_wrapped_token(attr_key)
            if clean_key and clean_key != attr_key:
                value = attributes.pop(attr_key)
                attributes.setdefault(clean_key, value)
    for header_field in ("headers", "response_headers"):
        if header_field not in attributes:
            continue
        parsed_headers = _coerce_header_map(attributes.get(header_field))
        if parsed_headers:
            attributes[header_field] = parsed_headers
        else:
            attributes.pop(header_field, None)
    response_map = coerce_json_mapping(attributes.get("response"))
    if response_map is None:
        attributes.pop("response", None)
    else:
        attributes["response"] = response_map
    if isinstance(response_map, dict):
        cleaned_response: dict[str, object] = {}
        for response_key, raw_value in response_map.items():
            canonical_key = canonical_attribute_key(response_key)
            if canonical_key is None:
                clean_response_key = (
                    clean_edge_wrapped_token(str(response_key))
                    if isinstance(response_key, str)
                    else response_key
                )
                if clean_response_key:
                    cleaned_response[clean_response_key] = raw_value
                continue
            value = raw_value
            if canonical_key in ("content_type", "content-type", "mime_type", "mime-type"):
                if not isinstance(value, str):
                    continue
                value = normalize_content_type_value(value)
                if not value:
                    continue
            if canonical_key in cleaned_response:
                cleaned_response[canonical_key] = _merge_surface_attribute_values(
                    canonical_key, cleaned_response[canonical_key], value
                )
            else:
                cleaned_response[canonical_key] = value
        for first_key, second_key in (
            ("content_type", "content-type"),
            ("mime_type", "mime-type"),
        ):
            if first_key in cleaned_response and second_key in cleaned_response:
                cleaned_response[first_key] = _merge_surface_attribute_values(
                    first_key,
                    cleaned_response[first_key],
                    cleaned_response.pop(second_key),
                )
        for header_field in ("headers", "response_headers"):
            if header_field not in cleaned_response:
                continue
            parsed_headers = _coerce_header_map(cleaned_response.get(header_field))
            if parsed_headers:
                cleaned_response[header_field] = parsed_headers
            else:
                cleaned_response.pop(header_field, None)
        if cleaned_response:
            attributes["response"] = cleaned_response
        else:
            attributes.pop("response", None)
    for attr_key, attr_value in list(attributes.items()):
        if str(attr_key).lower() in ("content_type", "content-type", "mime_type", "mime-type"):
            if isinstance(attr_value, str):
                attributes[attr_key] = normalize_content_type_value(attr_value)
            elif attr_value is not None:
                attributes.pop(attr_key, None)
    for first_key, second_key in (("content_type", "content-type"), ("mime_type", "mime-type")):
        if first_key in attributes and second_key in attributes:
            attributes[first_key] = _merge_surface_attribute_values(
                first_key, attributes[first_key], attributes.pop(second_key)
            )
    for field in ("module", "role", "username"):
        if field not in attributes:
            continue
        value = attributes.get(field)
        if isinstance(value, str):
            raw_clean_value = clean_surface_token(value)
            clean_value = clean_edge_wrapped_token(value)
            if field == "module":
                if not raw_clean_value:
                    attributes[field] = ""
                elif not any(char.isalnum() for char in clean_value):
                    attributes.pop(field, None)
                else:
                    attributes[field] = clean_value
            else:
                attributes[field] = clean_value
        elif value is not None:
            attributes.pop(field, None)
    if "password" in attributes:
        password_value = attributes.get("password")
        if isinstance(password_value, str):
            attributes["password"] = normalize_secret_value(password_value)
        elif password_value is not None:
            attributes.pop("password", None)
    verified = attributes.get("verified")
    if isinstance(verified, str):
        lowered = clean_edge_wrapped_token(verified).lower()
        if lowered in ("true", "yes", "1", "verified", "confirmed", "valid"):
            attributes["verified"] = True
        elif lowered in (
            "false",
            "no",
            "0",
            "unverified",
            "unconfirmed",
            "invalid",
        ):
            attributes["verified"] = False
        elif not lowered:
            attributes["verified"] = ""
        else:
            attributes.pop("verified", None)
    elif verified is not None and not isinstance(verified, bool):
        attributes.pop("verified", None)
    if key[0] == "endpoint":
        for field in ("methods", "params"):
            if field not in attributes:
                continue
            raw_value = attributes.get(field)
            if isinstance(raw_value, (str, list)):
                attributes[field] = surface_list_items(raw_value)
            else:
                attributes.pop(field, None)
        raw_entity_name = _raw_entity_name(item)
        if isinstance(raw_entity_name, str):
            url_params = extract_url_params(raw_entity_name)
            if url_params:
                existing = attributes.get("params")
                merged_params = set(url_params)
                if isinstance(existing, list):
                    merged_params.update(
                        strip_markdown_wrappers(p)
                        for p in existing
                        if isinstance(p, str) and p.strip()
                    )
                attributes["params"] = sorted(merged_params)
        metadata_params = set(params_from_template_metadata(attributes)) | set(
            params_from_request_metadata(attributes)
        )
        if metadata_params:
            existing_params = attributes.get("params")
            merged_params = set(metadata_params)
            if isinstance(existing_params, list):
                merged_params.update(
                    normalize_parameter_name(str(param))
                    for param in existing_params
                    if normalize_parameter_name(str(param))
                )
            attributes["params"] = sorted(merged_params)
        if isinstance(attributes.get("methods"), list):
            clean_methods = sorted(
                {
                    clean_method
                    for item in attributes["methods"]
                    if isinstance(item, str)
                    and (clean_method := normalize_http_method(item))
                }
            )
            if clean_methods:
                attributes["methods"] = clean_methods
            else:
                attributes.pop("methods", None)
        allow_methods = methods_from_allow_headers(attributes)
        if allow_methods:
            existing_methods = attributes.get("methods")
            merged_methods = set(allow_methods)
            if isinstance(existing_methods, list):
                merged_methods.update(
                    clean_method
                    for item in existing_methods
                    if isinstance(item, str)
                    and (clean_method := normalize_http_method(item))
                )
            attributes["methods"] = sorted(merged_methods)
        html_methods, html_params = extract_html_surface(attributes)
        if html_methods:
            existing_methods = attributes.get("methods")
            merged_methods = set(html_methods)
            if isinstance(existing_methods, list):
                merged_methods.update(
                    clean_method
                    for item in existing_methods
                    if isinstance(item, str)
                    and (clean_method := normalize_http_method(item))
                )
            attributes["methods"] = sorted(merged_methods)
        if html_params:
            existing_params = attributes.get("params")
            merged_params = set(html_params)
            if isinstance(existing_params, list):
                merged_params.update(
                    normalize_parameter_name(str(param))
                    for param in existing_params
                    if normalize_parameter_name(str(param))
                )
            attributes["params"] = sorted(merged_params)
        if isinstance(attributes.get("params"), list):
            clean_params = sorted(
                {
                    normalize_parameter_name(item)
                    for item in attributes["params"]
                    if isinstance(item, str) and item.strip()
                }
                - {""}
            )
            if clean_params:
                attributes["params"] = clean_params
            else:
                attributes.pop("params", None)
    observation.entities.append(EntityObservation(key[0], key[1], attributes, confidence))


def _add_relation(observation: ExtractedObservation, item: Any) -> None:
    item = _decode_json_object_item(item)
    if not isinstance(item, dict):
        observation.warnings.append(f"skipped malformed relation {item!r:.120}")
        return
    source = _entity_key(
        item.get("from")
        or item.get("source")
        or item.get("from_entity")
        or item.get("fromEntity")
    )
    target = _entity_key(
        item.get("to")
        or item.get("target")
        or item.get("to_entity")
        or item.get("toEntity")
    )
    raw_relation_type = (
        item.get("relation_type")
        or item.get("relationType")
        or item.get("type")
        or item.get("relation")
        or item.get("relationship")
        or item.get("relationship_type")
        or item.get("relationshipType")
        or item.get("kind")
    )
    relation_type = (
        normalize_relation_type(raw_relation_type)
        if isinstance(raw_relation_type, str)
        else ""
    )
    if (
        source is None
        or target is None
        or not relation_type
        or not any(char.isalnum() for char in relation_type)
    ):
        observation.warnings.append(f"skipped malformed relation {item!r:.120}")
        return
    observation.relations.append(RelationObservation(source, target, relation_type))


def _add_technique(observation: ExtractedObservation, item: Any) -> None:
    item = _decode_json_object_item(item)
    if not isinstance(item, dict):
        observation.warnings.append(f"skipped malformed technique {item!r:.120}")
        return
    raw_technique = (
        item.get("technique")
        or item.get("technique_id")
        or item.get("techniqueId")
        or item.get("name")
    )
    if isinstance(raw_technique, dict):
        raw_technique = (
            raw_technique.get("id")
            or raw_technique.get("technique")
            or raw_technique.get("technique_id")
            or raw_technique.get("techniqueId")
            or raw_technique.get("name")
        )
    technique = normalize_technique_id(raw_technique) if isinstance(raw_technique, str) else None
    raw_result_value = item.get("result")
    if (
        raw_result_value is None
        or (isinstance(raw_result_value, str) and not raw_result_value.strip())
        or (isinstance(raw_result_value, dict) and not raw_result_value)
    ):
        raw_result_value = (
            item.get("status") or item.get("outcome") or item.get("verdict")
        )
    if isinstance(raw_result_value, str):
        decoded_result = coerce_json_mapping(raw_result_value)
        if decoded_result is not None:
            raw_result_value = decoded_result
    if raw_result_value is None:
        for flag_key in (
            "vulnerable",
            "is_vulnerable",
            "isVulnerable",
            "exploited",
            "confirmed",
        ):
            vulnerable_flag = _coerce_bool_flag(item.get(flag_key))
            if vulnerable_flag is not None:
                raw_result_value = (
                    "vulnerable" if vulnerable_flag else "not_vulnerable"
                )
                break
    if isinstance(raw_result_value, dict):
        nested_flag: bool | None = None
        for flag_key in (
            "vulnerable",
            "is_vulnerable",
            "isVulnerable",
            "exploited",
            "confirmed",
        ):
            nested_flag = _coerce_bool_flag(raw_result_value.get(flag_key))
            if nested_flag is not None:
                break
        if nested_flag is not None:
            raw_result_value = "vulnerable" if nested_flag else "not_vulnerable"
        else:
            raw_result_value = (
                raw_result_value.get("result")
                or raw_result_value.get("status")
                or raw_result_value.get("outcome")
                or raw_result_value.get("verdict")
            )
    if raw_result_value is None:
        raw_result_value = ""
    if isinstance(raw_result_value, bool):
        raw_result_value = "vulnerable" if raw_result_value else "not_vulnerable"
    elif isinstance(raw_result_value, (int, float)):
        if raw_result_value == 1:
            raw_result_value = "vulnerable"
        elif raw_result_value == 0:
            raw_result_value = "not_vulnerable"
    raw_result = clean_edge_wrapped_token(
        str(raw_result_value), "[]{}"
    ).lower()
    result_key = re.sub(r"[\s-]+", "_", raw_result)
    result = (
        RESULT_ALIASES.get(result_key)
        or RESULT_ALIASES.get(result_key.replace("_", ""))
        or RESULT_ALIASES.get(raw_result)
    )
    if (
        not technique
        or not any(char.isalnum() for char in technique)
        or result is None
    ):
        observation.warnings.append(f"skipped malformed technique {item!r:.120}")
        return
    target = item.get("target")
    if target is None:
        target = (
            item.get("target_id")
            or item.get("targetId")
            or item.get("target_entity_id")
            or item.get("targetEntityId")
            or item.get("target_entity")
            or item.get("targetEntity")
        )
    if isinstance(target, str):
        decoded_target = coerce_json_mapping(target)
        if decoded_target is not None:
            target = decoded_target
    target_id = (
        clean_edge_wrapped_token(target) or None
        if isinstance(target, str) and target.strip()
        else None
    )
    if target_id is None and isinstance(target, dict):
        raw_target_id = (
            target.get("id")
            or target.get("entity_id")
            or target.get("entityId")
            or target.get("name")
            or target.get("url")
            or target.get("value")
        )
        if isinstance(raw_target_id, str) and raw_target_id.strip():
            target_id = clean_edge_wrapped_token(raw_target_id) or None
    details = (
        item.get("details")
        or item.get("summary")
        or item.get("description")
        or item.get("evidence")
        or item.get("message")
        or item.get("reason")
        or item.get("notes")
        or item.get("note")
        or item.get("detail")
        or item.get("output")
        or ""
    )
    raw_identity = (
        item.get("identity_id")
        or item.get("identityId")
        or item.get("identity_entity_id")
        or item.get("identityEntityId")
        or item.get("identity")
        or item.get("identity_name")
        or item.get("identityName")
        or item.get("as_identity")
        or item.get("asIdentity")
        or item.get("user")
        or item.get("login")
    )
    if isinstance(raw_identity, str):
        decoded_identity = coerce_json_mapping(raw_identity)
        if decoded_identity is not None:
            raw_identity = decoded_identity
    if isinstance(raw_identity, dict):
        raw_identity = (
            raw_identity.get("id")
            or raw_identity.get("entity_id")
            or raw_identity.get("entityId")
            or raw_identity.get("name")
            or raw_identity.get("username")
            or raw_identity.get("user")
            or raw_identity.get("login")
        )
    identity_id = (
        clean_surface_token(raw_identity) or None
        if isinstance(raw_identity, str) and raw_identity.strip()
        else None
    )
    if identity_id is not None and identity_id.casefold() == "anonymous":
        identity_id = "anonymous"
    raw_method = (
        item.get("http_method")
        or item.get("httpMethod")
        or item.get("method")
        or item.get("verb")
    )
    http_method = (
        normalize_http_method(raw_method) or None
        if isinstance(raw_method, str) and raw_method.strip()
        else None
    )
    raw_param = (
        item.get("parameter")
        or item.get("param")
        or item.get("param_name")
        or item.get("paramName")
    )
    parameter = (
        normalize_parameter_name(raw_param) or None
        if isinstance(raw_param, str) and raw_param.strip()
        else None
    )
    raw_conditions = (
        item.get("scope_conditions")
        or item.get("scopeConditions")
        or item.get("conditions")
        or item.get("preconditions")
        or {}
    )
    if isinstance(raw_conditions, str):
        parsed_conditions = coerce_json_mapping(raw_conditions)
        scope_conditions = parsed_conditions if parsed_conditions is not None else (
            {"condition": raw_conditions.strip()} if raw_conditions.strip() else {}
        )
    elif isinstance(raw_conditions, dict):
        scope_conditions = raw_conditions
    else:
        scope_conditions = {}
    verification_value = (
        item.get("verification")
        or item.get("verification_status")
        or item.get("verificationStatus")
    )
    if verification_value is None:
        for flag_key in ("verified", "reproduced", "validated"):
            if flag_key in item:
                verification_value = item.get(flag_key)
                break
    verification = _normalize_evidence_verification(verification_value)
    observation.techniques.append(
        TechniqueResult(
            technique=technique,
            result=result,
            details=details if isinstance(details, str) else str(details),
            target_id=target_id,
            target_key=_entity_key(target),
            identity_id=identity_id,
            http_method=http_method,
            parameter=parameter,
            verification=verification,
            scope_conditions=scope_conditions,
        )
    )
    evidence_value = (
        item.get("evidence")
        or item.get("artifacts")
        or item.get("requests")
    )
    request_value = item.get("request")
    response_value = item.get("response")
    if evidence_value is not None:
        for evidence_item in _evidence_items(evidence_value):
            _append_evidence_item(
                observation,
                evidence_item,
                default_target_id=target_id,
                technique=technique,
                identity_id=identity_id,
                http_method=http_method or "",
                parameter=parameter or "",
                summary_hint=details if isinstance(details, str) else str(details),
            )
    elif request_value is not None or response_value is not None:
        _append_evidence_item(
            observation,
            {
                "request": request_value or {},
                "response": response_value or {},
                "summary": details if isinstance(details, str) else str(details),
                "status": result,
                "tool": item.get("tool") or "",
                "content_hash": item.get("content_hash") or "",
            },
            default_target_id=target_id,
            technique=technique,
            identity_id=identity_id,
            http_method=http_method or "",
            parameter=parameter or "",
        )
    _append_follow_up_items(
        observation,
        _collect_follow_up_items(item, observation.warnings),
    )


def _add_technique_target_entities(observation: ExtractedObservation) -> None:
    """Materialize endpoint entities named only in technique target fields."""
    known_keys = {
        ("endpoint", endpoint_canonical_key(entity.name))
        for entity in observation.entities
        if entity.entity_type == "endpoint"
    }
    for result in observation.techniques:
        candidates: list[str] = []
        target_key = result.target_key
        if (
            isinstance(target_key, (tuple, list))
            and len(target_key) == 2
            and str(target_key[0]).lower() == "endpoint"
            and isinstance(target_key[1], str)
        ):
            candidates.append(target_key[1])
        if isinstance(result.target_id, str) and result.target_id.lower().startswith(
            ("http://", "https://", "/")
        ):
            candidates.append(result.target_id)
        for raw_candidate in candidates:
            name = _canonical_entity_name("endpoint", raw_candidate)
            if name is None:
                continue
            key = ("endpoint", endpoint_canonical_key(name))
            if key in known_keys:
                continue
            attrs: dict[str, object] = {}
            params = extract_url_params(raw_candidate)
            if params:
                attrs["params"] = params
            if result.http_method:
                clean_method = normalize_http_method(result.http_method)
                if clean_method:
                    attrs["methods"] = [clean_method]
            if result.parameter:
                clean_param = normalize_parameter_name(result.parameter)
                if clean_param and clean_param not in attrs.get("params", []):
                    attrs["params"] = sorted(
                        {*attrs.get("params", []), clean_param}  # type: ignore[list-item]
                    )
            observation.entities.append(
                EntityObservation(
                    "endpoint",
                    name,
                    attrs,
                    max(TEXT_FALLBACK_CONFIDENCE, 0.8),
                )
            )
            known_keys.add(key)


def _from_text(text: str) -> ExtractedObservation:
    observation = ExtractedObservation(description=text)
    seen: set[EntityKey] = set()
    for match in URL_RE.finditer(text):
        raw_url = match.group(0)
        url = normalize_endpoint_url(raw_url)
        if not url or not _valid_absolute_endpoint_url(url):
            continue
        params = extract_url_params(raw_url)
        attrs = {"params": params} if params else {}
        _add_text_entity(observation, seen, "endpoint", url, attrs)
    _add_text_hosts(observation, seen, text)
    return observation


def _add_text_hosts(
    observation: ExtractedObservation, seen: set[EntityKey], text: str
) -> None:
    for match in IPV4_RE.finditer(text):
        _add_text_entity(observation, seen, "host", match.group(0))
    for pattern in (BRACKETED_IPV6_RE, BARE_IPV6_RE):
        for match in pattern.finditer(text):
            try:
                address = ipaddress.ip_address(match.group(1))
            except ValueError:
                continue
            if address.version == 6:
                _add_text_entity(observation, seen, "host", str(address))


def _add_text_entity(
    observation: ExtractedObservation,
    seen: set[EntityKey],
    entity_type: str,
    name: str,
    attributes: dict[str, Any] | None = None,
) -> None:
    canonical_name = endpoint_canonical_key(name) if entity_type == "endpoint" else name
    key = (entity_type, canonical_name)
    if key in seen:
        if entity_type == "endpoint" and attributes and attributes.get("params"):
            for existing in observation.entities:
                if (
                    existing.entity_type == "endpoint"
                    and endpoint_canonical_key(existing.name) == canonical_name
                ):
                    merged = set(existing.attributes.get("params", []))
                    merged.update(str(param) for param in attributes["params"] if str(param).strip())
                    existing.attributes["params"] = sorted(merged)
                    break
        return
    seen.add(key)
    observation.entities.append(
        EntityObservation(entity_type, name, attributes or {}, TEXT_FALLBACK_CONFIDENCE)
    )
