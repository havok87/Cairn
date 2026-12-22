from __future__ import annotations

import json

import pytest

from cairn.dispatcher.controller.techniques import applicable_techniques
from cairn.dispatcher.observer.extractor import (
    EntityObservation,
    ExtractedObservation,
    extract_observation,
    extract_url_params,
    normalize_entity_type,
    normalize_technique_id,
)
from cairn.dispatcher.observer.innovator import detect_innovations
from cairn.dispatcher.observer.processor import process_worker_output
from cairn.dispatcher.output_parser import extract_json_object
from cairn.dispatcher.tasks.common import observe_best_effort
from cairn.server.state_models import CoverageCell, Entity, EntityRelation, SystemState

NOW = "2026-01-01T00:00:00Z"


def _wrapped(**data) -> str:
    return "Here you go:\n```json\n" + json.dumps({"accepted": True, "data": data}) + "\n```"


def _state(
    entities: list[Entity] | None = None,
    coverage: list[CoverageCell] | None = None,
    relations: list[EntityRelation] | None = None,
) -> SystemState:
    return SystemState(entities=entities or [], relations=relations or [], coverage=coverage or [])


def _entity(entity_id: str, entity_type: str, name: str, **attributes) -> Entity:
    return Entity(
        id=entity_id,
        entity_type=entity_type,
        name=name,
        attributes=attributes,
        created_at=NOW,
        updated_at=NOW,
    )


def _cell(entity_id: str, technique: str, status: str) -> CoverageCell:
    return CoverageCell(target_entity_id=entity_id, technique=technique, status=status, updated_at=NOW)


# --- extractor ---


def test_output_parser_prefers_fenced_final_payload_over_prose_json() -> None:
    text = (
        "Example shape: {\"status\": \"example\"}\n"
        "Final answer:\n```json\n{\"accepted\": true, \"data\": {\"description\": \"done\"}}\n```"
    )
    assert extract_json_object(text) == {
        "accepted": True,
        "data": {"description": "done"},
    }
    text = (
        "```json\n{\"status\": \"example\"}\n```\n"
        "Final:\n```json\n{\"accepted\": true, \"data\": {\"description\": \"last\"}}\n```"
    )
    assert extract_json_object(text) == {
        "accepted": True,
        "data": {"description": "last"},
    }
    tilde = "Intro\n~~~json\n{\"accepted\": true, \"data\": {\"description\": \"tilde\"}}\n~~~"
    assert extract_json_object(tilde) == {
        "accepted": True,
        "data": {"description": "tilde"},
    }


def test_extractor_trims_module_and_credential_metadata() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/api/items",
                    "attributes": {"module": "  catalog  "},
                },
                {
                    "type": "credential",
                    "name": "alice@example.test",
                    "attributes": {
                        "username": " alice ",
                        "password": " secret ",
                        "role": " admin ",
                        "verified": " FALSE ",
                    },
                },
            ],
        )
    )
    endpoint = next(e for e in obs.entities if e.entity_type == "endpoint")
    credential = next(e for e in obs.entities if e.entity_type == "credential")
    assert endpoint.attributes["module"] == "catalog"
    assert credential.attributes == {
        "username": "alice",
        "password": " secret ",
        "role": "admin",
        "verified": False,
    }


def test_extractor_normalizes_case_variant_header_dicts() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/a",
                    "attributes": {
                        "headers": {" Content-Type ": "text/html", "content-type": "application/json", "X-A": " 1 "},
                        "response": {
                            "Headers": {"X-Test": " a ", "x-test": "b"}
                        },
                    },
                }
            ],
        )
    )
    endpoint = obs.entities[0]
    assert endpoint.attributes["headers"] == {
        "content-type": "application/json",
        "X-A": "1",
    }
    assert endpoint.attributes["response"]["headers"] == {"x-test": "b"}


def test_extractor_omits_empty_normalized_header_maps() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/empty-headers",
                    "attributes": {
                        "headers": [],
                        "response_headers": {},
                        "response": {"headers": []},
                    },
                }
            ],
        )
    )
    assert obs.entities[0].attributes == {}


def test_extractor_omits_empty_normalized_methods_and_params() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/no-methods",
                    "attributes": {"methods": [], "params": ["  "], "module": "api"},
                }
            ],
        )
    )
    assert obs.entities[0].attributes == {"module": "api"}


def test_extractor_drops_invalid_known_attribute_types() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/invalid-attrs",
                    "attributes": {
                        "methods": 5,
                        "params": {"a": 1},
                        "headers": "not-a-map",
                        "response": "not-a-map",
                        "module": 7,
                        "content_type": 9,
                    },
                },
                {
                    "type": "credential",
                    "name": "bad@app.test",
                    "attributes": {"role": 5, "username": [], "verified": 1},
                },
            ],
        )
    )
    assert obs.entities[0].attributes == {}
    assert obs.entities[1].attributes == {}


def test_extractor_recovers_valid_duplicate_headers_over_invalid_alias() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/header-recovery",
                    "attributes": {
                        "headers": "not-a-map",
                        "Headers": {"X-A": "1"},
                    },
                }
            ],
        )
    )
    assert obs.entities[0].attributes["headers"] == {"X-A": "1"}


def test_extractor_merges_case_variant_attribute_keys() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/merged-keys",
                    "attributes": {
                        "Methods": "GET",
                        "methods": ["POST"],
                        "Params": "id",
                        "params": ["role"],
                        "Headers": {"X-A": "1"},
                        "headers": {"Content-Type": "text/plain"},
                    },
                }
            ],
        )
    )
    attrs = obs.entities[0].attributes
    assert attrs["methods"] == ["GET", "POST"]
    assert attrs["params"] == ["id", "role"]
    assert attrs["headers"] == {"X-A": "1", "Content-Type": "text/plain"}


def test_extractor_normalizes_nested_response_content_type_alias() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/api/response-content-type",
                    "attributes": {
                        "response": {
                            "content_type": "  ",
                            "ContentType": " image/png ",
                            "mime_type": 9,
                            "Status": 200,
                        }
                    },
                }
            ],
        )
    )
    assert obs.entities[0].attributes["response"] == {
        "content_type": "image/png",
        "Status": 200,
    }


def test_extractor_recovers_valid_response_map_over_invalid_alias() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/response-recovery",
                    "attributes": {
                        "response": "not-a-map",
                        "Response": {"status": 200, "headers": {"X-A": "1"}},
                    },
                }
            ],
        )
    )
    assert obs.entities[0].attributes["response"] == {
        "status": 200,
        "headers": {"X-A": "1"},
    }


def test_extractor_normalizes_nested_response_header_aliases() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/api/response-alias",
                    "attributes": {
                        "response": {
                            "ResponseHeaders": ["X-A: 1"],
                            "headers": {"Content-Type": "text/plain"},
                        }
                    },
                }
            ],
        )
    )
    response = obs.entities[0].attributes["response"]
    assert response["response_headers"] == {"X-A": "1"}
    assert response["headers"] == {"Content-Type": "text/plain"}


def test_extractor_drops_invalid_nested_response_header_values() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/api/invalid-nested-headers",
                    "attributes": {
                        "response": {
                            "status": 200,
                            "headers": "not-a-map",
                            "response_headers": None,
                        }
                    },
                }
            ],
        )
    )
    assert obs.entities[0].attributes["response"] == {"status": 200}


def test_extracted_duplicate_entities_merge_response_headers() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/a",
                    "attributes": {"headers": {" Content-Type ": "text/html", "X-A": "1"}},
                },
                {
                    "type": "endpoint",
                    "name": "https://app.test/a",
                    "attributes": {"headers": {"content-type": "application/json"}},
                },
            ],
        )
    )
    report = detect_innovations(obs, _state())
    [innovation] = [i for i in report.innovations if i.kind == "new_entity"]
    assert innovation.details["attributes"]["headers"] == {
        "X-A": "1",
        "content-type": "application/json",
    }


def test_extracted_duplicate_entities_merge_nested_response_headers() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/a",
                    "attributes": {
                        "Response": {
                            "status": 200,
                            "headers": {" Content-Type ": "text/html", "X-A": "1"},
                        }
                    },
                },
                {
                    "type": "endpoint",
                    "name": "https://app.test/a",
                    "attributes": {
                        "response": {
                            "status": 304,
                            "headers": ["content-type: application/json", "X-B: 2"],
                        }
                    },
                },
            ],
        )
    )
    report = detect_innovations(obs, _state())
    [innovation] = [i for i in report.innovations if i.kind == "new_entity"]
    assert innovation.details["attributes"]["response"] == {
        "status": 304,
        "headers": {"X-A": "1", "content-type": "application/json", "X-B": "2"},
    }


def test_endpoint_normalization_preserves_balanced_path_punctuation() -> None:
    from cairn.dispatcher.observer.extractor import extract_url_params, normalize_endpoint_url

    assert normalize_endpoint_url("https://app.test/wiki/Foo_(bar)") == "https://app.test/wiki/Foo_(bar)"
    assert normalize_endpoint_url("https://app.test/items[0]") == "https://app.test/items[0]"
    assert normalize_endpoint_url("http://2001:db8::80/") == "http://2001:db8::80/"
    assert normalize_endpoint_url("(https://app.test/path).") == "https://app.test/path"
    assert normalize_endpoint_url("[https://app.test/path]") == "https://app.test/path"
    assert extract_url_params("https://app.test/items[0]?x=1") == ["x"]


def test_extractor_normalizes_wrapped_relative_endpoint_paths() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {"type": "endpoint", "name": " `/api/orders` "},
                {"type": "endpoint", "name": "\"/api/orders\""},
                {"type": "endpoint", "name": " [https://app.test/api/orders?x=1] "},
            ],
        )
    )
    assert [e.name for e in obs.entities] == [
        "/api/orders",
        "/api/orders",
        "https://app.test/api/orders",
    ]
    assert obs.entities[-1].attributes["params"] == ["x"]


def test_extractor_normalizes_wrapped_endpoint_url_without_query() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[{"type": "endpoint", "name": " `HTTPS://App.Example.COM/Path` "}],
        )
    )
    assert obs.entities[0].name == "https://app.example.com/Path"


def test_extractor_header_lists_deduplicate_header_names_case_insensitively() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/h",
                    "attributes": {
                        "headers": ["Content-Type: text/html", "content-type: application/json"]
                    },
                }
            ],
        )
    )
    assert obs.entities[0].attributes["headers"] == {"content-type": "application/json"}


def test_extractor_normalizes_known_attribute_key_variants() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/k",
                    "attributes": {
                        "Methods": "get, post",
                        "Params": "id",
                        "Headers": ["Content-Type: image/png"],
                    },
                }
            ],
        )
    )
    endpoint = obs.entities[0]
    assert endpoint.attributes["methods"] == ["GET", "POST"]
    assert endpoint.attributes["params"] == ["id"]
    assert endpoint.attributes["headers"] == {"Content-Type": "image/png"}


def test_extractor_skips_blank_normalized_endpoint_names() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[{"type": "endpoint", "name": "`"}, {"type": "endpoint", "name": "?x=1"}],
        )
    )
    assert obs.entities == []
    assert len(obs.warnings) == 2


def test_relative_endpoint_query_params_are_normalized() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "/cart?item=1&qty=2#top",
                        "attributes": {},
                        "confidence": 0.9,
                    }
                ],
            }
        )
    )
    entity = obs.entities[0]
    assert entity.key == ("endpoint", "/cart")
    assert entity.attributes["params"] == ["item", "qty"]


def test_extracted_technique_id_is_normalized_to_lowercase() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {"technique": " Web/SQLi ", "result": "NOT VULNERABLE"},
                    {"technique": "web/xss", "result": "not-vulnerable."},
                    {"technique": "web/ssrf", "result": " Passed! "},
                    {"technique": "web/sqli", "result": "vulnerable."},
                ],
            }
        )
    )
    assert obs.techniques[0].technique == "web/sqli"
    assert [t.result for t in obs.techniques] == [
        "not_vulnerable",
        "not_vulnerable",
        "not_vulnerable",
        "vulnerable",
    ]


def test_extracts_structured_v2_payload() -> None:
    raw = _wrapped(
        description="ssh open",
        entities=[
            {"type": "service", "name": "10.0.0.5:22/tcp", "attributes": {"product": "OpenSSH"}},
            {"type": "host", "name": "10.0.0.5"},
        ],
        relations=[
            {
                "from": {"type": "service", "name": "10.0.0.5:22/tcp"},
                "to": {"type": "host", "name": "10.0.0.5"},
                "relation_type": "runs_on",
            }
        ],
        techniques_applied=[{"technique": "recon/port_scan", "result": "safe", "details": "1 port"}],
        follow_up_suggestions=["check ssh version", ""],
    )
    obs = extract_observation(raw)
    assert obs.structured is True
    assert obs.description == "ssh open"
    assert [e.key for e in obs.entities] == [("service", "10.0.0.5:22/tcp"), ("host", "10.0.0.5")]
    assert obs.relations[0].relation_type == "runs_on"
    assert obs.techniques[0].result == "not_vulnerable"
    assert obs.follow_ups == ["check ssh version"]
    assert obs.warnings == []


def test_extractor_accepts_string_methods_and_params_attributes() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/api/items",
                    "attributes": {"methods": "GET, POST", "params": "id q"},
                }
            ],
        )
    )
    endpoint = obs.entities[0]
    assert endpoint.attributes["methods"] == ["GET", "POST"]
    assert endpoint.attributes["params"] == ["id", "q"]


def test_extracted_warnings_are_capped() -> None:
    obs = extract_observation(
        _wrapped(description="d", entities=["bad"] * 80, follow_up_suggestions="bad")
    )
    assert len(obs.warnings) == 50


def test_extracted_follow_ups_are_deduplicated_and_capped() -> None:
    suggestions = ["", "  check ssh  ", "CHECK SSH"] + [f"next {i}" for i in range(40)]
    obs = extract_observation(
        _wrapped(description="d", entities=[], follow_up_suggestions=suggestions)
    )
    assert obs.follow_ups[0] == "check ssh"
    assert obs.follow_ups.count("check ssh") == 1
    assert len(obs.follow_ups) == 25


def test_extracted_follow_up_text_is_truncated() -> None:
    obs = extract_observation(
        _wrapped(description="d", entities=[], follow_up_suggestions=["x" * 2000])
    )
    assert len(obs.follow_ups) == 1
    assert len(obs.follow_ups[0]) == 1000
    assert obs.follow_ups[0].endswith("\u2026")


def test_malformed_items_are_skipped_with_warnings() -> None:
    raw = json.dumps(
        {
            "description": "d",
            "entities": [{"type": "toaster", "name": "x"}, "junk", {"type": "host", "name": " "}],
            "techniques_applied": [{"technique": "web/sqli", "result": "maybe"}],
            "relations": "not a list",
        }
    )
    obs = extract_observation(raw)
    assert obs.entities == [] and obs.techniques == [] and obs.relations == []
    assert len(obs.warnings) == 5


def test_legacy_description_falls_back_to_text_extraction() -> None:
    raw = json.dumps(
        {"accepted": True, "data": {"description": "Found https://app.test/login?x=1 on 10.0.0.9."}}
    )
    obs = extract_observation(raw)
    assert obs.structured is False
    keys = [e.key for e in obs.entities]
    assert keys == [("endpoint", "https://app.test/login"), ("host", "10.0.0.9")]
    assert all(e.confidence == 0.5 for e in obs.entities)


def test_free_text_without_json() -> None:
    obs = extract_observation("no json here, host 999.1.1.1 is not an ip")
    assert obs.description.startswith("no json here")
    assert obs.entities == []


# --- innovator ---


def test_known_entity_with_same_attributes_is_noise() -> None:
    state = _state([_entity("e001", "host", "10.0.0.5", os="linux")])
    obs = extract_observation(
        json.dumps({"description": "d", "entities": [{"type": "host", "name": "10.0.0.5", "attributes": {"os": "linux"}}]})
    )
    report = detect_innovations(obs, state)
    assert report.innovations == []


def test_attribute_update_carries_only_the_diff() -> None:
    state = _state([_entity("e001", "host", "10.0.0.5", os="linux")])
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "host", "name": "10.0.0.5", "attributes": {"os": "linux", "ports": [22]}}
                ],
            }
        )
    )
    [innovation] = detect_innovations(obs, state).innovations
    assert innovation.kind == "attribute_update"
    assert innovation.entity_id == "e001"
    assert innovation.details["attributes"] == {"ports": [22]}


def test_duplicate_entities_in_one_observation_are_merged() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "host", "name": "h", "attributes": {"a": 1}, "confidence": 0.4},
                    {"type": "host", "name": "h", "attributes": {"b": 2}, "confidence": 0.9},
                ],
            }
        )
    )
    [innovation] = detect_innovations(obs, _state()).innovations
    assert innovation.details == {"attributes": {"a": 1, "b": 2}, "confidence": 0.9}


def test_duplicate_endpoint_methods_and_params_are_unioned() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/api/users",
                        "attributes": {"methods": ["GET"], "params": ["id"]},
                    },
                    {
                        "type": "endpoint",
                        "name": "https://app.test/api/users",
                        "attributes": {"methods": ["POST"], "params": ["role"]},
                    },
                ],
            }
        )
    )
    [innovation] = detect_innovations(obs, _state()).innovations
    assert innovation.details["attributes"]["methods"] == ["GET", "POST"]
    assert innovation.details["attributes"]["params"] == ["id", "role"]


def test_identity_name_is_resolved_to_credential_entity_id() -> None:
    state = _state(
        [
            _entity("e001", "endpoint", "https://app.test/api/users"),
            _entity("e004", "credential", "alice@app.test"),
        ]
    )
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "result": "not_vulnerable",
                        "target": "e001",
                        "identity_id": "alice@app.test",
                    }
                ],
            }
        )
    )
    [innovation] = detect_innovations(obs, state).innovations
    assert innovation.details["identity_id"] == "e004"


def test_identity_username_is_resolved_to_credential_entity_id() -> None:
    state = _state(
        [
            _entity("e001", "endpoint", "https://app.test/api/users"),
            _entity(
                "e004",
                "credential",
                "alice@app.test",
                username="alice",
                password="secret",
            ),
        ]
    )
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "result": "not_vulnerable",
                        "target": "e001",
                        "identity_id": "alice",
                    }
                ],
            }
        )
    )
    [innovation] = detect_innovations(obs, state).innovations
    assert innovation.details["identity_id"] == "e004"


def test_extractor_recovers_valid_scalar_metadata_over_invalid_alias() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/scalar-recovery",
                    "attributes": {
                        "module": 7,
                        "Module": "billing",
                        "content_type": 9,
                        "ContentType": " image/png ",
                    },
                }
            ],
        )
    )
    attrs = obs.entities[0].attributes
    assert attrs["module"] == "billing"
    assert attrs["content_type"] == "image/png"


def test_extractor_normalizes_singular_attribute_aliases_and_header_text() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/singular-aliases",
                    "attributes": {
                        "Method": "GET",
                        "Param": "id",
                        "Header": " X-Test : 1\nX-Second: 2 ",
                    },
                }
            ],
        )
    )
    attrs = obs.entities[0].attributes
    assert attrs["methods"] == ["GET"]
    assert attrs["params"] == ["id"]
    assert attrs["headers"] == {"X-Test": "1", "X-Second": "2"}


def test_extractor_normalizes_camel_case_attribute_key_aliases() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/aliases",
                    "attributes": {
                        "ContentType": " image/png ", 
                        "content_type": "   ",
                        "MimeType": "image/png",
                        "ResponseHeaders": ["X-A: 1"],
                    },
                }
            ],
        )
    )
    attrs = obs.entities[0].attributes
    assert attrs["content_type"] == "image/png"
    assert attrs["mime_type"] == "image/png"
    assert attrs["response_headers"] == {"X-A": "1"}


def test_extractor_accepts_follow_ups_alias_with_deduplication() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            techniques_applied=[],
            follow_up_suggestions=["Check /admin"],
            follow_ups=[" check /admin ", "Enumerate /api/users", 5],
        )
    )
    assert obs.follow_ups == ["Check /admin", "Enumerate /api/users"]


def test_extractor_trims_target_ids_on_technique_results() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            techniques_applied=[
                {
                    "technique": "web/sqli",
                    "result": "not_vulnerable",
                    "target": " e001 ",
                }
            ],
        )
    )
    assert obs.techniques[0].target_id == "e001"


def test_extractor_normalizes_entity_and_relation_types() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {"type": " Endpoint ", "name": "https://app.test/a"},
                {"entity_type": "HOST", "name": "app.test"},
            ],
            relations=[
                {
                    "from": {"type": "endpoint", "name": "https://app.test/a"},
                    "to": {"type": "host", "name": "app.test"},
                    "relation_type": " Served_By ",
                }
            ],
        )
    )
    assert [(e.entity_type, e.name) for e in obs.entities] == [
        ("endpoint", "https://app.test/a"),
        ("host", "app.test"),
    ]
    assert obs.relations[0].relation_type == "served_by"


def test_extractor_canonicalizes_network_entity_names_for_relation_matching() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {"type": "domain", "name": " App.Example.Test. "},
                {"type": "service", "name": " App.Example.Test : 08443 / TCP "},
            ],
            relations=[
                {
                    "from": {"type": "service", "name": "app.example.test:8443/tcp"},
                    "to": {"type": "domain", "name": "app.example.test"},
                    "relation_type": "runs_on",
                }
            ],
        )
    )
    assert [(e.entity_type, e.name) for e in obs.entities] == [
        ("domain", "app.example.test"),
        ("service", "app.example.test:8443/tcp"),
    ]
    innovations = detect_innovations(obs, _state()).innovations
    assert [i.kind for i in innovations] == ["new_entity", "new_entity", "new_relation"]


def test_blank_clear_marker_for_absent_attribute_is_not_an_innovation() -> None:
    state = _state([_entity("e001", "endpoint", "https://app.test/a")])
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/a",
                    "attributes": {"module": "   "},
                }
            ],
        )
    )
    assert detect_innovations(obs, state).innovations == []


def test_identity_resolution_is_case_insensitive_and_username_aware() -> None:
    state = _state(
        [
            _entity("e001", "endpoint", "https://app.test/api/users"),
            _entity(
                "e004",
                "credential",
                "Alice@App.Test",
                username="alice",
            ),
        ]
    )
    for raw_identity in ("alice@app.test", "ALICE"):
        obs = extract_observation(
            json.dumps(
                {
                    "description": "d",
                    "techniques_applied": [
                        {
                            "technique": "web/sqli",
                            "result": "not_vulnerable",
                            "target": "e001",
                            "identity_id": raw_identity,
                        }
                    ],
                }
            )
        )
        [innovation] = detect_innovations(obs, state).innovations
        assert innovation.details["identity_id"] == "e004"


def test_extractor_skips_malformed_colon_host_and_domain_entities() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {"type": "host", "name": "bad:1"},
                {"type": "domain", "name": "bad:1"},
                {"type": "host", "name": "[bad]"},
                {"type": "host", "name": "bad host.test"},
                {"type": "domain", "name": "bad..test"},
                {"type": "service", "name": "[bad:1]:443/tcp"},
                {"type": "service", "name": "bad!host:443/tcp"},
                {"type": "service", "name": "bad!service"},
                {"type": "service", "name": "good_service"},
                {"type": "host", "name": "bad!host.test"},
                {"type": "domain", "name": "bad$host.test"},
                {"type": "host", "name": "good_host.test"},
                {"type": "host", "name": "10.0.0.5"},
            ],
        )
    )
    assert [(e.entity_type, e.name) for e in obs.entities] == [
        ("service", "good_service"),
        ("host", "good_host.test"),
        ("host", "10.0.0.5"),
    ]


def test_extractor_skips_invalid_absolute_endpoint_urls() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {"type": "endpoint", "name": "http://"},
                {"type": "endpoint", "name": "https://app.test:0/x"},
                {"type": "endpoint", "name": "http://[bad:1]/x"},
                {"type": "endpoint", "name": "https://bad..test/x"},
                {"type": "endpoint", "name": "https://bad!host.test/x"},
                {"type": "endpoint", "name": "https://app.test/ok"},
                {"type": "endpoint", "name": "/relative/ok"},
            ],
        )
    )
    assert [e.name for e in obs.entities] == [
        "https://app.test/ok",
        "/relative/ok",
    ]


def test_extractor_skips_invalid_network_entities() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {"type": "network", "name": "not-a-network"},
                {"type": "network", "name": "10.0.0.7/24"},
            ],
        )
    )
    assert [(e.entity_type, e.name) for e in obs.entities] == [
        ("network", "10.0.0.0/24")
    ]


def test_text_fallback_skips_malformed_absolute_urls() -> None:
    obs = extract_observation(
        "Visit https://bad..test/x and https://app.test:99999/y and "
        "https://app.test/ok?role=1 and https://app.test/ok/?scope=all"
    )
    assert [(e.entity_type, e.name) for e in obs.entities] == [
        ("endpoint", "https://app.test/ok")
    ]
    assert obs.entities[0].attributes == {"params": ["role", "scope"]}


def test_extractor_idna_encodes_wildcard_domain_suffix() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[{"type": "domain", "name": "*.BÜCHER.Example"}],
        )
    )
    assert obs.entities[0].name == "*.xn--bcher-kva.example"
    symbol_obs = extract_observation(
        _wrapped(
            description="d",
            entities=[{"type": "domain", "name": "☃.net"}],
        )
    )
    assert symbol_obs.entities[0].name == "xn--n3h.net"


def test_low_confidence_entity_is_suppressed() -> None:
    obs = extract_observation(
        json.dumps({"description": "d", "entities": [{"type": "host", "name": "h", "confidence": 0.1}]})
    )
    report = detect_innovations(obs, _state())
    assert report.innovations == []
    assert "confidence" in report.suppressed[0]


def _technique_obs(result: str, target: object = None) -> object:
    item = {"technique": "web/sqli", "result": result}
    if target is not None:
        item["target"] = target
    return extract_observation(json.dumps({"description": "d", "techniques_applied": [item]}))


def test_negative_result_never_overrides_vulnerable() -> None:
    state = _state([_entity("e001", "endpoint", "/a")], [_cell("e001", "web/sqli", "vulnerable")])
    report = detect_innovations(_technique_obs("not_vulnerable", "e001"), state)
    assert report.innovations == []
    assert "does not override vulnerable" in report.suppressed[0]


def test_vulnerable_upgrades_not_vulnerable() -> None:
    state = _state([_entity("e001", "endpoint", "/a")], [_cell("e001", "web/sqli", "not_vulnerable")])
    [innovation] = detect_innovations(_technique_obs("vulnerable", "e001"), state).innovations
    assert innovation.kind == "new_vulnerability"


def test_error_does_not_override_conclusive_result() -> None:
    state = _state([_entity("e001", "endpoint", "/a")], [_cell("e001", "web/sqli", "not_vulnerable")])
    report = detect_innovations(_technique_obs("error", "e001"), state)
    assert report.innovations == []
    assert report.suppressed


def test_repeat_negative_is_noise() -> None:
    state = _state([_entity("e001", "endpoint", "/a")], [_cell("e001", "web/sqli", "not_vulnerable")])
    report = detect_innovations(_technique_obs("not_vulnerable", "e001"), state)
    assert report.innovations == [] and report.suppressed == []


def test_duplicate_technique_results_in_one_observation_are_suppressed() -> None:
    raw = _wrapped(
        description="d",
        entities=[{"type": "endpoint", "name": "https://app.test/a"}],
        techniques_applied=[
            {
                "target": {"type": "endpoint", "name": "https://app.test/a"},
                "technique": "web/sqli",
                "result": "not_vulnerable",
            },
            {
                "target": {"type": "endpoint", "name": "https://app.test/a"},
                "technique": "web/sqli",
                "result": "not_vulnerable",
            },
        ],
    )
    report = detect_innovations(extract_observation(raw), _state())
    coverage = [i for i in report.innovations if i.entity_key == ("endpoint", "https://app.test/a") and i.kind != "new_entity"]
    assert len(coverage) == 1


def test_duplicate_technique_results_can_upgrade_within_one_observation() -> None:
    raw = _wrapped(
        description="d",
        entities=[{"type": "endpoint", "name": "https://app.test/a"}],
        techniques_applied=[
            {
                "target": {"type": "endpoint", "name": "https://app.test/a"},
                "technique": "web/sqli",
                "result": "not_vulnerable",
            },
            {
                "target": {"type": "endpoint", "name": "https://app.test/a"},
                "technique": "web/sqli",
                "result": "vulnerable",
            },
        ],
    )
    state = _state(entities=[_entity("e001", "endpoint", "https://app.test/a")])
    report = detect_innovations(extract_observation(raw), state)
    coverage = [i for i in report.innovations if i.kind != "new_entity"]
    assert [i.details["status"] for i in coverage] == ["not_vulnerable", "vulnerable"]


def test_technique_without_target_uses_default_target() -> None:
    state = _state([_entity("e001", "endpoint", "/a")], [_cell("e001", "web/sqli", "testing")])
    [innovation] = detect_innovations(_technique_obs("not_vulnerable"), state, default_target_id="e001").innovations
    assert innovation.kind == "coverage_update"
    assert innovation.entity_id == "e001"


def test_technique_with_unresolvable_target_is_suppressed() -> None:
    report = detect_innovations(_technique_obs("vulnerable", "e404"), _state())
    assert report.innovations == []
    assert "unresolved target" in report.suppressed[0]


def test_relation_to_unknown_entity_is_suppressed_and_known_relation_is_noise() -> None:
    state = _state(
        [_entity("e001", "service", "s"), _entity("e002", "host", "h")],
        relations=[EntityRelation(from_entity_id="e001", to_entity_id="e002", relation_type="runs_on", created_at=NOW)],
    )
    relations = [
        {"from": {"type": "service", "name": "s"}, "to": {"type": "host", "name": "h"}, "relation_type": "runs_on"},
        {"from": {"type": "service", "name": "s"}, "to": {"type": "host", "name": "ghost"}, "relation_type": "runs_on"},
    ]
    report = detect_innovations(extract_observation(json.dumps({"description": "d", "relations": relations})), state)
    assert report.innovations == []
    assert len(report.suppressed) == 1


# --- processor against a live server ---


def test_processor_updates_state_and_seeds_coverage(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    raw = _wrapped(
        description="found ssh",
        entities=[
            {"type": "host", "name": "10.0.0.5"},
            {"type": "service", "name": "10.0.0.5:22/tcp", "attributes": {"product": "OpenSSH"}},
        ],
        relations=[
            {
                "from": {"type": "service", "name": "10.0.0.5:22/tcp"},
                "to": {"type": "host", "name": "10.0.0.5"},
                "relation_type": "runs_on",
            }
        ],
        techniques_applied=[
            {"technique": "recon/port_scan", "target": {"type": "host", "name": "10.0.0.5"}, "result": "not_vulnerable"}
        ],
    )
    result = process_worker_output(client, pid, "w1", raw, intent_id="i001", fact_id="f001")
    assert result.new_entity_ids == ["e001", "e002"]

    state = client.get_system_state(pid)
    assert {e.name for e in state.entities} == {"10.0.0.5", "10.0.0.5:22/tcp"}
    assert all(e.source_fact_id == "f001" for e in state.entities)
    assert len(state.relations) == 1
    cells = {(c.target_entity_id, c.technique): c.status for c in state.coverage}
    assert cells[("e001", "recon/port_scan")] == "not_vulnerable"
    expected = len(applicable_techniques("host")) + len(applicable_techniques("service"))
    assert len(cells) == expected

    dashboard = live_server.http.get(f"/projects/{pid}/state/dashboard").json()
    [obs] = dashboard["recent_observations"]
    assert obs["processed_at"] is not None
    assert len(obs["innovations"]) == 4

    again = process_worker_output(client, pid, "w1", raw)
    assert again.innovations == []
    assert again.new_entity_ids == []


def test_processor_materializes_endpoint_module_relation(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    raw = _wrapped(
        description="found endpoint",
        entities=[
            {
                "type": "endpoint",
                "name": "https://app.test/api/users",
                "attributes": {"methods": ["GET"], "module": "users"},
            }
        ],
    )
    process_worker_output(client, pid, "w1", raw, intent_id="i001", fact_id="f001")
    state = client.get_system_state(pid)
    by_key = {(e.entity_type, e.name): e for e in state.entities}
    assert ("module", "users") in by_key
    endpoint = by_key[("endpoint", "https://app.test/api/users")]
    module = by_key[("module", "users")]
    assert any(
        r.from_entity_id == endpoint.id
        and r.to_entity_id == module.id
        and r.relation_type == "belongs_to"
        for r in state.relations
    )


def test_observation_can_clear_endpoint_module(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    found = _wrapped(
        description="found module endpoint",
        entities=[
            {
                "type": "endpoint",
                "name": "https://app.test/api/billing",
                "attributes": {"module": "billing"},
            }
        ],
    )
    process_worker_output(client, pid, "w1", found)
    cleared = _wrapped(
        description="module removed",
        entities=[
            {
                "type": "endpoint",
                "name": "https://app.test/api/billing",
                "attributes": {"module": "  "},
            }
        ],
    )
    process_worker_output(client, pid, "w1", cleared)
    state = client.get_system_state(pid)
    endpoint = next(e for e in state.entities if e.name == "https://app.test/api/billing")
    assert "module" not in endpoint.attributes
    assert not [
        r for r in state.relations
        if r.from_entity_id == endpoint.id and r.relation_type == "belongs_to"
    ]


def test_observation_can_clear_credential_verified(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    found = _wrapped(
        description="verified credential",
        entities=[
            {
                "type": "credential",
                "name": "alice@app.test",
                "attributes": {"username": "alice", "verified": True},
            }
        ],
    )
    process_worker_output(client, pid, "w1", found)
    cleared = _wrapped(
        description="verification unknown",
        entities=[
            {
                "type": "credential",
                "name": "alice@app.test",
                "attributes": {"verified": "   "},
            }
        ],
    )
    process_worker_output(client, pid, "w1", cleared)
    state = client.get_system_state(pid)
    credential = next(e for e in state.entities if e.name == "alice@app.test")
    assert "verified" not in credential.attributes


def test_processor_limits_static_asset_coverage_to_content_discovery(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    raw = _wrapped(
        description="found script",
        entities=[
            {
                "type": "endpoint",
                "name": "https://app.test/static/app.js",
                "attributes": {"methods": ["GET"], "params": ["id"]},
            }
        ],
    )
    process_worker_output(client, pid, "w1", raw, intent_id="i001", fact_id="f001")
    state = client.get_system_state(pid)
    endpoint = next(e for e in state.entities if e.name == "https://app.test/static/app.js")
    cells = [c for c in state.coverage if c.target_entity_id == endpoint.id]
    assert [c.technique for c in cells] == ["web/content_discovery"]


def test_observe_best_effort_logs_and_returns_none_on_failure(live_server, caplog) -> None:
    result = observe_best_effort(
        live_server.client, "proj_404", "w1", "text", intent_id=None, fact_id=None
    )
    assert result is None
    assert "observer failed" in caplog.text


def test_extraction_normalizes_endpoint_methods_and_params() -> None:
    raw = _wrapped(
        description="found search",
        entities=[
            {
                "type": "endpoint",
                "name": "https://app.test/search?q=1",
                "attributes": {"methods": ["post", " get ", "POST"], "params": [" q ", "sort", "q"]},
            }
        ],
    )
    [entity] = extract_observation(raw).entities
    assert entity.attributes == {"methods": ["GET", "POST"], "params": ["q", "sort"]}


def test_structured_endpoint_url_is_normalized() -> None:
    raw = _wrapped(
        description="found search",
        entities=[{"type": "endpoint", "name": "https://app.test/search?q=1#top"}],
    )
    obs = extract_observation(raw)
    assert [e.key for e in obs.entities] == [("endpoint", "https://app.test/search")]


def test_discovering_credential_seeds_authenticated_endpoint_cells(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    # First discover an endpoint and mark anonymous authz_bypass as not_vulnerable (e.g. 403)
    ep_raw = _wrapped(
        description="found admin",
        entities=[{"type": "endpoint", "name": "https://app.test/admin"}],
        techniques_applied=[
            {
                "target": {"type": "endpoint", "name": "https://app.test/admin"},
                "technique": "web/authz_bypass",
                "identity_id": "anonymous",
                "result": "not_vulnerable",
                "details": "403 for anonymous",
            }
        ],
    )
    process_worker_output(client, pid, "w1", ep_raw)

    # Later discover a credential; Observer must seed authenticated cells on existing endpoints
    cred_raw = _wrapped(
        description="found user token",
        entities=[{"type": "credential", "name": "alice@app.test", "attributes": {"role": "user"}}],
    )
    process_worker_output(client, pid, "w1", cred_raw)

    state = client.get_system_state(pid)
    cred = next(e for e in state.entities if e.entity_type == "credential")
    ep = next(e for e in state.entities if e.entity_type == "endpoint")
    cells = {(c.target_entity_id, c.technique, c.identity_id): c.status for c in state.coverage}
    assert cells[(ep.id, "web/authz_bypass", "anonymous")] == "not_vulnerable"
    assert cells[(ep.id, "web/authz_bypass", cred.id)] == "untested"


def test_confirmed_vulnerability_seeds_chaining_follow_up(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    raw = _wrapped(
        description="sqli confirmed",
        entities=[{"type": "endpoint", "name": "https://app.test/items"}],
        techniques_applied=[
            {
                "target": {"type": "endpoint", "name": "https://app.test/items"},
                "technique": "web/sqli",
                "result": "vulnerable",
                "details": "id param injectable",
            }
        ],
    )
    process_worker_output(client, pid, "w1", raw)
    state = client.get_system_state(pid)
    ep = next(e for e in state.entities if e.entity_type == "endpoint")
    cells = {(c.target_entity_id, c.technique, c.identity_id): c.status for c in state.coverage}
    assert cells[(ep.id, "web/sqli", "anonymous")] == "vulnerable"
    assert cells[(ep.id, "exploit/verify_and_extract", "anonymous")] == "untested"


def test_only_new_endpoints_receive_finding_discovery_source(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    base = _wrapped(
        description="existing endpoint",
        entities=[{"type": "endpoint", "name": "https://app.test/items"}],
    )
    process_worker_output(client, pid, "w1", base)
    vuln = _wrapped(
        description="confirmed finding",
        entities=[{"type": "endpoint", "name": "https://app.test/items"}],
        techniques_applied=[
            {
                "target": {"type": "endpoint", "name": "https://app.test/items"},
                "technique": "web/sqli",
                "result": "vulnerable",
                "details": "injectable",
            }
        ],
    )
    process_worker_output(client, pid, "w1", vuln)
    state = client.get_system_state(pid)
    existing = next(e for e in state.entities if e.name == "https://app.test/items")
    assert "discovery_source" not in existing.attributes

    revealed = _wrapped(
        description="escalated endpoint",
        entities=[
            {"type": "endpoint", "name": "https://app.test/admin"},
            {"type": "service", "name": "app.test:8443/tcp"},
        ],
        techniques_applied=[
            {
                "target": {"type": "endpoint", "name": "https://app.test/items"},
                "technique": "exploit/verify_and_extract",
                "result": "vulnerable",
                "details": "revealed admin",
            }
        ],
    )
    process_worker_output(client, pid, "w1", revealed)
    state = client.get_system_state(pid)
    admin = next(e for e in state.entities if e.name == "https://app.test/admin")
    assert admin.attributes["discovery_source"] == "exploit"
    service = next(e for e in state.entities if e.name == "app.test:8443/tcp")
    assert service.attributes["discovery_source"] == "exploit"


def test_non_exploit_vulnerability_marks_new_endpoint_as_finding(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    raw = _wrapped(
        description="sql injection on new endpoint",
        entities=[{"type": "endpoint", "name": "https://app.test/reports"}],
        techniques_applied=[
            {
                "target": {"type": "endpoint", "name": "https://app.test/reports"},
                "technique": "web/sqli",
                "result": "vulnerable",
                "details": "id injectable",
            }
        ],
    )
    process_worker_output(client, pid, "w1", raw)
    state = client.get_system_state(pid)
    endpoint = next(e for e in state.entities if e.name == "https://app.test/reports")
    assert endpoint.attributes["discovery_source"] == "finding"


def test_endpoint_update_from_static_to_dynamic_seeds_complete_surface(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    static_raw = _wrapped(
        description="static asset",
        entities=[
            {
                "type": "endpoint",
                "name": "https://app.test/asset",
                "attributes": {"content_type": "image/png"},
            }
        ],
    )
    process_worker_output(client, pid, "w1", static_raw)
    cred_raw = _wrapped(
        description="credential",
        entities=[{"type": "credential", "name": "alice@app.test"}],
    )
    process_worker_output(client, pid, "w1", cred_raw)
    dynamic_raw = _wrapped(
        description="asset is dynamic",
        entities=[
            {
                "type": "endpoint",
                "name": "https://app.test/asset",
                "attributes": {
                    "content_type": "text/html",
                    "methods": ["POST"],
                    "params": ["id"],
                },
            }
        ],
    )
    process_worker_output(client, pid, "w1", dynamic_raw)

    state = client.get_system_state(pid)
    ep = next(e for e in state.entities if e.entity_type == "endpoint")
    cred = next(e for e in state.entities if e.entity_type == "credential")
    cells = {
        (c.target_entity_id, c.technique, c.identity_id, c.http_method, c.parameter)
        for c in state.coverage
    }
    assert (ep.id, "auth/default_credentials", "anonymous", "", "") in cells
    assert (ep.id, "web/sqli", "anonymous", "POST", "id") in cells
    assert (ep.id, "web/content_discovery", "anonymous", "", "") in cells
    assert (ep.id, "web/sqli", cred.id, "POST", "id") in cells
    assert (ep.id, "web/content_discovery", cred.id, "", "") in cells


def test_endpoint_methods_and_params_expand_surface_cells(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    raw = _wrapped(
        description="discovered search endpoint",
        entities=[
            {
                "type": "endpoint",
                "name": "https://app.test/search?q=test&sort=asc",
                "attributes": {"methods": ["GET", "POST"]},
            }
        ],
    )
    process_worker_output(client, pid, "w1", raw)
    state = client.get_system_state(pid)
    ep = next(e for e in state.entities if e.entity_type == "endpoint")
    assert ep.name == "https://app.test/search"
    assert ep.attributes["params"] == ["q", "sort"]
    sqli_cells = {
        (c.http_method, c.parameter)
        for c in state.coverage
        if c.target_entity_id == ep.id and c.technique == "web/sqli"
    }
    assert sqli_cells == {("GET", "q"), ("GET", "sort"), ("POST", "q"), ("POST", "sort")}
    authz_methods = {
        c.http_method
        for c in state.coverage
        if c.target_entity_id == ep.id and c.technique == "web/authz_bypass"
    }
    assert authz_methods == {"GET", "POST"}


def test_extractor_accepts_variant_entity_result_and_relation_fields() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "kind": "url",
                        "url": "https://app.test/search?q=1",
                        "attrs": {"Method": "get, post"},
                    }
                ],
                "relations": [
                    {
                        "source": {"type": "endpoint", "value": "https://app.test/search"},
                        "target": {"type": "domain", "hostname": "app.test"},
                        "relationship": "discovered-from",
                    }
                ],
                "techniques": [
                    {
                        "name": "SQL injection",
                        "target": {"id": "e001"},
                        "status": "notvulnerable",
                        "identity": {"name": "Anonymous"},
                        "verb": "get",
                        "param_name": "q",
                        "description": "none found",
                    }
                ],
                "next_steps": "check admin",
            }
        )
    )
    assert obs.structured is True
    endpoint = obs.entities[0]
    assert endpoint.entity_type == "endpoint"
    assert endpoint.name == "https://app.test/search"
    assert endpoint.attributes == {"methods": ["GET", "POST"], "params": ["q"]}
    assert obs.relations[0].relation_type == "discovered_from"
    technique = obs.techniques[0]
    assert technique.technique == "web/sqli"
    assert technique.result == "not_vulnerable"
    assert technique.target_id == "e001"
    assert technique.identity_id == "anonymous"
    assert technique.http_method == "GET"
    assert technique.parameter == "q"
    assert technique.details == "none found"
    assert obs.follow_ups == ["check admin"]


def test_extractor_discovers_endpoints_from_raw_http_header_text_bodies() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/raw",
                        "attributes": {
                            "response": {
                                "body": (
                                    "HTTP/1.1 200 OK\n"
                                    "Location: /raw-next?x=1\n"
                                    "Link: <https://app.test/raw-api>; rel=next\n"
                                    "X-Original-URL: /raw-proxy\n"
                                    "Content-Security-Policy: default-src 'self'; "
                                    "script-src /raw-csp.js\n"
                                    "Allow: GET, POST\n"
                                    "Content-Security-Policy-Report-Only: default-src 'self'; "
                                    "report-uri /raw-report\n"
                                    "Authorization: Basic YWxpY2U6czNjcmV0\n"
                                )
                            }
                        },
                    }
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert by_key[("endpoint", "https://app.test/raw-next")].attributes[
        "params"
    ] == ["x"]
    assert ("endpoint", "https://app.test/raw-api") in by_key
    assert ("endpoint", "https://app.test/raw-proxy") in by_key
    assert ("endpoint", "https://app.test/raw-csp.js") in by_key
    assert ("endpoint", "https://app.test/raw-report") in by_key
    raw_parent = by_key[("endpoint", "https://app.test/raw")]
    assert raw_parent.attributes["methods"] == ["GET", "POST"]
    credential = by_key[("credential", "alice:s3cret")]
    assert credential.attributes["username"] == "alice"
    assert any(
        relation.source == ("credential", "alice:s3cret")
        and relation.target == ("endpoint", "https://app.test/raw")
        and relation.relation_type == "found_on"
        for relation in obs.relations
    )


def test_extractor_discovers_header_endpoints_and_allow_methods() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/start",
                        "attributes": {
                            "headers": {
                                "Location": "next?x=1",
                                "Link": "<https://app.test/api>; rel=next",
                                "X-Original-URL": "/proxied?view=full",
                            },
                            "response": {
                                "headers": [
                                    {"name": "Allow", "value": "GET, POST"},
                                ]
                            },
                        },
                    }
                ],
            }
        )
    )
    by_name = {entity.name: entity for entity in obs.entities}
    assert "https://app.test/next" in by_name
    assert by_name["https://app.test/next"].attributes["params"] == ["x"]
    assert "https://app.test/api" in by_name
    assert by_name["https://app.test/proxied"].attributes["params"] == ["view"]
    assert by_name["https://app.test/start"].attributes["methods"] == ["GET", "POST"]


def test_extractor_discovers_endpoints_from_embedded_openapi_spec() -> None:
    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://app.test/api"}],
        "components": {
            "schemas": {
                "Tag": {
                    "type": "object",
                    "properties": {
                        "label": {"type": "string"},
                        "nested": {"$ref": "#/components/schemas/Label"},
                    },
                },
                "Label": {
                    "type": "object",
                    "properties": {"code": {"type": "string"}},
                },
            },
            "pathItems": {
                "Health": {"get": {"responses": {}}},
            },
        },
        "paths": {
            "/pets/{petId}": {
                "parameters": [{"name": "petId", "in": "path"}],
                "get": {"responses": {}},
                "post": {
                    "parameters": [{"name": "dryRun", "in": "query"}],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "name": {"type": "string"},
                                        "tag": {"$ref": "#/components/schemas/Tag"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {},
                },
            },
            "/health": {"$ref": "#/components/pathItems/Health"},
        },
    }
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/docs",
                        "attributes": {"response": {"body": json.dumps(spec)}},
                    }
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    pets = by_key[("endpoint", "https://app.test/api/pets/{petId}")]
    assert pets.attributes["methods"] == ["GET", "POST"]
    assert pets.attributes["params"] == [
        "code",
        "dryRun",
        "label",
        "name",
        "nested",
        "petId",
        "tag",
    ]
    health = by_key[("endpoint", "https://app.test/api/health")]
    assert health.attributes["methods"] == ["GET"]


def test_extractor_discovers_endpoints_from_web_and_asset_manifests() -> None:
    web_manifest = {
        "start_url": "/app",
        "scope": "/app/",
        "icons": [
            {"src": "/icons/icon.png"},
            {"src": "https://cdn.test/icon.png"},
        ],
    }
    asset_manifest = {
        "files": {
            "main.js": "/static/js/main.abc.js",
            "main.css": "/static/css/main.abc.css",
        }
    }
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/manifest.webmanifest",
                        "attributes": {"response": {"body": json.dumps(web_manifest)}},
                    },
                    {
                        "type": "endpoint",
                        "name": "https://app.test/asset-manifest.json",
                        "attributes": {"response": {"body": json.dumps(asset_manifest)}},
                    },
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert (
        "endpoint", "https://app.test/app"
    ) in by_key
    assert ("endpoint", "https://app.test/icons/icon.png") in by_key
    assert not any("cdn.test" in name for _, name in by_key)
    assert by_key[("endpoint", "https://app.test/static/js/main.abc.js")].attributes[
        "methods"
    ] == ["GET"]
    assert ("endpoint", "https://app.test/static/css/main.abc.css") in by_key


def test_extractor_discovers_same_host_urls_from_plain_body_text() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/notes",
                        "attributes": {
                            "response": {
                                "body": (
                                    "See https://app.test/secret?token=1 and "
                                    "https://other.test/external for details. "
                                    "Read [docs](/docs/start?tab=api 'Docs') "
                                    "but skip [mail](mailto:x@example.test).\n"
                                    "[reference]: /docs/reference?view=full\n"
                                    "POST /api/login?next=/ HTTP/1.1\n"
                                )
                            }
                        },
                    },
                    {
                        "type": "endpoint",
                        "name": "https://app.test/static/app.js",
                        "attributes": {
                            "response": {
                                "body": (
                                    "//# sourceMappingURL=app.js.map\n"
                                    "//# sourceURL=https://app.test/static/app.js\n"
                                    "import main from './chunk.js';\n"
                                    "const legacy = require('/static/legacy.js');\n"
                                    "import('./lazy.js');\n"
                                    "fetch('/api/fetch?limit=10');\n"
                                    "fetch('/api/update', { method: 'PATCH' });\n"
                                    "fetch('/api/delete-me', { headers: { 'X-HTTP-Method-Override': 'DELETE' } });\n"
                                    "fetch('/api/search', { method: 'POST', body: JSON.stringify({ query: q, limit: 10 }) });\n"
                                    "fetch('/api/filter', { method: 'POST', body: new URLSearchParams({ filter: 'abc', page: 3 }) });\n"
                                    "fetch('/api/csv', { body: new URLSearchParams('row=1&col=2') });\n"
                                    "const upload = new FormData();\n"
                                    "upload.append('avatar', file);\n"
                                    "fetch('/api/upload', { method: 'POST', body: upload });\n"
                                    "const search = new URLSearchParams();\n"
                                    "search.append('term', q);\n"
                                    "fetch('/api/lookup', { method: 'POST', body: search });\n"
                                    "new WebSocket('wss://app.test/socket?token=1');\n"
                                    "new EventSource('/events');\n"
                                    "navigator.serviceWorker.register('/sw.js');\n"
                                    "importScripts('/worker-helper.js');\n"
                                    "navigator.sendBeacon('/beacon?event=load', payload);\n"
                                    "history.pushState({}, '', '/client-route?tab=1');\n"
                                    "window.location.replace('/replaced?from=old');\n"
                                    "document.location.href = '/doc-replace';\n"
                                    "window.open('/popup?mode=1');\n"
                                    "const injected = document.createElement('script');\n"
                                    "injected.src = '/dynamic.js';\n"
                                    "new Image().src = '/pixel.gif';\n"
                                    "document.images[0].src = '/images/one.png';\n"
                                    "link.href = '/dynamic.css';\n"
                                    "formEl.action = '/dynamic-form';\n"
                                    "img.setAttribute('src', '/attr-image.png');\n"
                                    "anchor.setAttribute('href', '/attr-link');\n"
                                    "img.srcset = '/img/a.png 1x, /img/b.png 2x';\n"
                                    "img.setAttribute('srcset', '/img/c.png 2x');\n"
                                    "fetch(`/api/users/${userId}?limit=10`);\n"
                                    "axios.post('/api/create', { name: 'x', tags: [] });\n"
                                    "axios.patch('/api/item', { status: 'done' });\n"
                                    "xhr.open('post', '/api/xhr-open');\n"
                                    "axios.get('/api/list', { params: { page: 2, sort: 'asc' } });\n"
                                    "axios({ url: '/api/config?mode=full', method: 'PUT', "
                                    "params: { detail: 1, page: 2 }, data: { title: 'x' } });\n"
                                    "location.href = '/logout';\n"
                                )
                            }
                        },
                    },
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert ("endpoint", "https://app.test/secret") in by_key
    assert by_key[("endpoint", "https://app.test/secret")].attributes["params"] == [
        "token"
    ]
    assert by_key[("endpoint", "https://app.test/docs/start")].attributes[
        "params"
    ] == ["tab"]
    assert by_key[("endpoint", "https://app.test/docs/reference")].attributes[
        "params"
    ] == ["view"]
    login = by_key[("endpoint", "https://app.test/api/login")]
    assert login.attributes["methods"] == ["POST"]
    assert login.attributes["params"] == ["next"]
    assert (
        "endpoint",
        "https://app.test/static/app.js.map",
    ) in by_key
    assert ("endpoint", "https://app.test/static/chunk.js") in by_key
    assert ("endpoint", "https://app.test/static/legacy.js") in by_key
    assert ("endpoint", "https://app.test/static/lazy.js") in by_key
    assert by_key[("endpoint", "https://app.test/api/fetch")].attributes[
        "params"
    ] == ["limit"]
    assert "methods" not in by_key[("endpoint", "https://app.test/api/fetch")].attributes
    assert by_key[("endpoint", "https://app.test/api/update")].attributes[
        "methods"
    ] == ["PATCH"]
    assert by_key[("endpoint", "https://app.test/api/delete-me")].attributes[
        "methods"
    ] == ["DELETE"]
    search = by_key[("endpoint", "https://app.test/api/search")]
    assert search.attributes["methods"] == ["POST"]
    assert search.attributes["params"] == ["limit", "query"]
    filter_endpoint = by_key[("endpoint", "https://app.test/api/filter")]
    assert filter_endpoint.attributes["methods"] == ["POST"]
    assert filter_endpoint.attributes["params"] == ["filter", "page"]
    assert by_key[("endpoint", "https://app.test/api/csv")].attributes[
        "params"
    ] == ["col", "row"]
    upload = by_key[("endpoint", "https://app.test/api/upload")]
    assert upload.attributes["methods"] == ["POST"]
    assert upload.attributes["params"] == ["avatar"]
    lookup = by_key[("endpoint", "https://app.test/api/lookup")]
    assert lookup.attributes["methods"] == ["POST"]
    assert lookup.attributes["params"] == ["term"]
    socket = by_key[("endpoint", "https://app.test/socket")]
    assert socket.attributes["methods"] == ["GET"]
    assert socket.attributes["params"] == ["token"]
    assert by_key[("endpoint", "https://app.test/events")].attributes[
        "methods"
    ] == ["GET"]
    assert by_key[("endpoint", "https://app.test/sw.js")].attributes[
        "methods"
    ] == ["GET"]
    assert by_key[("endpoint", "https://app.test/worker-helper.js")].attributes[
        "methods"
    ] == ["GET"]
    beacon = by_key[("endpoint", "https://app.test/beacon")]
    assert beacon.attributes["methods"] == ["POST"]
    assert beacon.attributes["params"] == ["event"]
    route = by_key[("endpoint", "https://app.test/client-route")]
    assert route.attributes["methods"] == ["GET"]
    assert route.attributes["params"] == ["tab"]
    replaced = by_key[("endpoint", "https://app.test/replaced")]
    assert replaced.attributes["methods"] == ["GET"]
    assert replaced.attributes["params"] == ["from"]
    assert by_key[("endpoint", "https://app.test/doc-replace")].attributes[
        "methods"
    ] == ["GET"]
    popup = by_key[("endpoint", "https://app.test/popup")]
    assert popup.attributes["methods"] == ["GET"]
    assert popup.attributes["params"] == ["mode"]
    assert by_key[("endpoint", "https://app.test/dynamic.js")].attributes[
        "methods"
    ] == ["GET"]
    assert by_key[("endpoint", "https://app.test/pixel.gif")].attributes[
        "methods"
    ] == ["GET"]
    assert by_key[("endpoint", "https://app.test/images/one.png")].attributes[
        "methods"
    ] == ["GET"]
    assert by_key[("endpoint", "https://app.test/dynamic.css")].attributes[
        "methods"
    ] == ["GET"]
    assert ("endpoint", "https://app.test/dynamic-form") in by_key
    assert by_key[("endpoint", "https://app.test/attr-image.png")].attributes[
        "methods"
    ] == ["GET"]
    assert by_key[("endpoint", "https://app.test/attr-link")].attributes[
        "methods"
    ] == ["GET"]
    for image_path in ("/img/a.png", "/img/b.png", "/img/c.png"):
        assert by_key[("endpoint", f"https://app.test{image_path}")].attributes[
            "methods"
        ] == ["GET"]
    create = by_key[("endpoint", "https://app.test/api/create")]
    assert create.attributes["methods"] == ["POST"]
    assert create.attributes["params"] == ["name", "tags"]
    item = by_key[("endpoint", "https://app.test/api/item")]
    assert item.attributes["methods"] == ["PATCH"]
    assert item.attributes["params"] == ["status"]
    xhr_endpoint = by_key[("endpoint", "https://app.test/api/xhr-open")]
    assert xhr_endpoint.attributes["methods"] == ["POST"]
    assert ("endpoint", "https://app.test/post") not in by_key
    listing = by_key[("endpoint", "https://app.test/api/list")]
    assert listing.attributes["methods"] == ["GET"]
    assert listing.attributes["params"] == ["page", "sort"]
    config_endpoint = by_key[("endpoint", "https://app.test/api/config")]
    assert config_endpoint.attributes["methods"] == ["PUT"]
    assert config_endpoint.attributes["params"] == [
        "detail",
        "mode",
        "page",
        "title",
    ]
    template = by_key[("endpoint", "https://app.test/api/users/{userId}")]
    assert template.attributes["params"] == ["limit", "userId"]
    assert by_key[("endpoint", "https://app.test/logout")].attributes[
        "methods"
    ] == ["GET"]
    assert not any("other.test" in name for _, name in by_key)


def test_extractor_discovers_endpoints_from_embedded_json_script_blocks() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/page",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<script type='application/ld+json'>"
                                    '{"@context":"https://schema.org","url":"/product/7"}'
                                    "</script>"
                                    "<script type='application/json'>"
                                    '{"links":["/api/x?page=2"]}'
                                    "</script>"
                                    "<script type='importmap'>"
                                    '{"imports":{"./app":"./static/app.js",'
                                    '"react":"https://cdn.test/react.js"}}'
                                    "</script>"
                                )
                            }
                        },
                    }
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert ("endpoint", "https://app.test/product/7") in by_key
    assert by_key[("endpoint", "https://app.test/api/x")].attributes[
        "params"
    ] == ["page"]
    assert ("endpoint", "https://app.test/static/app.js") in by_key
    assert not any("cdn.test" in name for _, name in by_key)


def test_extractor_discovers_json_hypermedia_link_endpoints() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/api/array-root",
                        "attributes": {
                            "response": {
                                "body": json.dumps([{"url": "/api/array?page=3"}])
                            }
                        },
                    },
                    {
                        "type": "endpoint",
                        "name": "https://app.test/api/items",
                        "attributes": {
                            "response": {
                                "body": json.dumps(
                                    {
                                        "_links": {
                                            "next": {"href": "/api/items?page=2"},
                                            "item": {"href": "/api/items/42"},
                                            "external": {
                                                "href": "https://other.test/x"
                                            },
                                        },
                                        "links": ["/api/batch?page=1"],
                                        "actions": [
                                            {"url": "/api/action?step=2", "method": "PUT"}
                                        ],
                                        "authorization_endpoint": "/oauth/authorize",
                                        "jwks_uri": "https://app.test/.well-known/jwks.json",
                                        "issuer": "/auth",
                                        "redirect_uris": ["/callback?code=1"],
                                    }
                                )
                            }
                        },
                    },
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert by_key[("endpoint", "https://app.test/api/items")].attributes[
        "params"
    ] == ["page"]
    assert ("endpoint", "https://app.test/api/items/42") in by_key
    assert by_key[("endpoint", "https://app.test/api/batch")].attributes[
        "params"
    ] == ["page"]
    assert by_key[("endpoint", "https://app.test/api/array")].attributes[
        "params"
    ] == ["page"]
    action = by_key[("endpoint", "https://app.test/api/action")]
    assert action.attributes["methods"] == ["PUT"]
    assert action.attributes["params"] == ["step"]
    assert ("endpoint", "https://app.test/oauth/authorize") in by_key
    assert ("endpoint", "https://app.test/.well-known/jwks.json") in by_key
    assert ("endpoint", "https://app.test/auth") in by_key
    assert by_key[("endpoint", "https://app.test/callback")].attributes[
        "params"
    ] == ["code"]
    assert not any("other.test" in name for _, name in by_key)


def test_extractor_resolves_openapi_server_variables_in_url() -> None:
    spec = {
        "openapi": "3.0.0",
        "servers": [
            {
                "url": "https://{host}/api/{version}",
                "variables": {
                    "host": {"default": "app.test"},
                    "version": {"default": "v1"},
                },
            }
        ],
        "paths": {"/users": {"get": {"responses": {}}}},
    }
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/swagger.json",
                        "attributes": {"response": {"body": json.dumps(spec)}},
                    }
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert ("endpoint", "https://app.test/api/v1/users") in by_key


def test_extractor_discovers_endpoints_from_relative_openapi_server_url() -> None:
    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "api/v2"}],
        "paths": {"/pets": {"get": {"responses": {}}}},
    }
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/docs/swagger.json",
                        "attributes": {"response": {"body": json.dumps(spec)}},
                    }
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    pets = by_key[("endpoint", "https://app.test/api/v2/pets")]
    assert pets.attributes["methods"] == ["GET"]


def test_extractor_discovers_endpoints_from_embedded_yaml_openapi_spec() -> None:
    spec = (
        "openapi: 3.0.0\n"
        "servers:\n"
        "  - url: https://app.test/api\n"
        "paths:\n"
        "  /users/{id}:\n"
        "    get:\n"
        "      parameters:\n"
        "        - name: id\n"
        "          in: path\n"
    )
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/docs.yaml",
                        "attributes": {"response": {"body": spec}},
                    }
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    users = by_key[("endpoint", "https://app.test/api/users/{id}")]
    assert users.attributes["methods"] == ["GET"]
    assert users.attributes["params"] == ["id"]


def test_extractor_adds_graphql_operation_variable_params() -> None:
    graphql_query = (
        "query GetUser($id: ID!, $includePosts: Boolean = false) "
        "{ user(id: $id) { name } }"
    )
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/graphql",
                        "attributes": {
                            "methods": ["POST"],
                            "request": {"body": {"query": graphql_query}},
                        },
                    }
                ],
            }
        )
    )
    endpoint = next(
        e for e in obs.entities if e.key == ("endpoint", "https://app.test/graphql")
    )
    assert endpoint.attributes["params"] == ["id", "includePosts"]


def test_extractor_adds_graphql_introspection_argument_params() -> None:
    introspection = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "types": [
                    {
                        "name": "Query",
                        "fields": [
                            {
                                "name": "user",
                                "args": [
                                    {"name": "id"},
                                    {"name": "includePosts"},
                                ],
                            }
                        ],
                    },
                    {
                        "name": "UserFilter",
                        "inputFields": [{"name": "filter"}],
                    },
                ],
            }
        }
    }
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/graphql",
                        "attributes": {
                            "methods": ["POST"],
                            "response": {"body": json.dumps(introspection)},
                        },
                    }
                ],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.key == ("endpoint", "https://app.test/graphql"))
    assert endpoint.attributes["params"] == ["filter", "id", "includePosts"]


def test_extractor_discovers_same_host_endpoints_from_csp_headers() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/start",
                        "attributes": {
                            "headers": {
                                "Content-Security-Policy": (
                                    "default-src 'self'; script-src /static/app.js; "
                                    "connect-src https://app.test/api https://cdn.test/lib.js; "
                                    "img-src data: blob: https://app.test/bg.png"
                                )
                            }
                        },
                    }
                ],
            }
        )
    )
    keys = {entity.key for entity in obs.entities}
    assert ("endpoint", "https://app.test/static/app.js") in keys
    assert ("endpoint", "https://app.test/api") in keys
    assert ("endpoint", "https://app.test/bg.png") in keys
    assert not any("cdn.test" in name for _, name in keys)


def test_extractor_extracts_path_template_params_and_merges_header_params() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/users/{id:int}",
                        "attributes": {"headers": {"Location": "?next=1"}},
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = obs.entities[0]
    assert endpoint.name == "https://app.test/users/{id:int}"
    assert endpoint.attributes["params"] == ["id", "next"]


def test_extractor_metadata_alias_and_direct_allow_methods() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "url": "https://app.test/api",
                        "metadata": {"allow": "get, patch"},
                    },
                    {
                        "type": "credential",
                        "name": "alice@example.test",
                        "metadata": {"verified": "unverified"},
                    },
                ],
                "techniques": [],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.entity_type == "endpoint")
    credential = next(e for e in obs.entities if e.entity_type == "credential")
    assert endpoint.attributes["methods"] == ["GET", "PATCH"]
    assert credential.attributes["verified"] is False


def test_extractor_accepts_url_and_ip_entity_strings_and_matrix_params() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    "https://app.test/items;v=1?x=2",
                    "10.0.0.7",
                    "not-an-entity",
                ],
                "techniques": [],
            }
        )
    )
    keys = [entity.key for entity in obs.entities]
    assert ("endpoint", "https://app.test/items;v=1") in keys
    assert ("host", "10.0.0.7") in keys
    endpoint = next(e for e in obs.entities if e.entity_type == "endpoint")
    assert endpoint.attributes["params"] == ["v", "x"]
    assert len(obs.warnings) == 1


def test_observer_resolves_relation_endpoint_alias_against_existing_state(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    root = client.upsert_entity(pid, "endpoint", "https://app.test/", {})[0]
    child = client.upsert_entity(pid, "endpoint", "https://app.test/child", {})[0]
    raw = _wrapped(
        description="linked",
        entities=[],
        relations=[
            {
                "from": {"type": "endpoint", "name": "https://app.test/child"},
                "to": {"type": "endpoint", "name": "https://app.test"},
                "relation_type": "discovered_from",
            }
        ],
    )
    process_worker_output(client, pid, "w1", raw)
    state = client.get_system_state(pid)
    assert any(
        relation.from_entity_id == child.id
        and relation.to_entity_id == root.id
        and relation.relation_type == "discovered_from"
        for relation in state.relations
    )


def test_observer_resolves_coverage_for_observed_endpoint_alias_without_diff(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    endpoint = client.upsert_entity(pid, "endpoint", "https://app.test/root", {})[0]
    raw = _wrapped(
        description="d",
        entities=[{"type": "endpoint", "name": "https://app.test/root/", "attributes": {}}],
        techniques_applied=[
            {
                "target": {"type": "endpoint", "name": "https://app.test/root/"},
                "technique": "web/xss",
                "result": "not_vulnerable",
            }
        ],
    )
    process_worker_output(client, pid, "w1", raw)
    state = client.get_system_state(pid)
    assert any(
        cell.target_entity_id == endpoint.id
        and cell.technique == "web/xss"
        and cell.status == "not_vulnerable"
        for cell in state.coverage
    )


def test_extractor_splits_mixed_method_separators_and_semicolon_query_params() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/x?a=1;b=2",
                        "attributes": {"methods": "GET, POST;PATCH"},
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = obs.entities[0]
    assert endpoint.attributes["methods"] == ["GET", "PATCH", "POST"]
    assert endpoint.attributes["params"] == ["a", "b"]


def test_extractor_reads_refresh_and_redirect_attribute_targets() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/page",
                        "attributes": {
                            "headers": {"Refresh": "0; url=/next?x=1"},
                            "redirect": "../other",
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    names = {entity.name for entity in obs.entities}
    assert "https://app.test/next" in names
    assert "https://app.test/other" in names


def test_static_endpoint_becoming_dynamic_seeds_full_coverage(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    raw = _wrapped(
        description="static",
        entities=[
            {
                "type": "endpoint",
                "name": "https://app.test/asset",
                "attributes": {"content_type": "image/png"},
            }
        ],
        techniques=[],
    )
    process_worker_output(client, pid, "w1", raw)
    state = client.get_system_state(pid)
    endpoint = next(e for e in state.entities if e.entity_type == "endpoint")
    assert {c.technique for c in state.coverage} == {"web/content_discovery"}

    dynamic_raw = _wrapped(
        description="dynamic",
        entities=[
            {
                "type": "endpoint",
                "name": "https://app.test/asset",
                "attributes": {"content_type": "text/html"},
            }
        ],
        techniques=[],
    )
    process_worker_output(client, pid, "w1", dynamic_raw)
    state = client.get_system_state(pid)
    techniques = {
        c.technique for c in state.coverage if c.target_entity_id == endpoint.id
    }
    assert "web/sqli" in techniques
    assert "web/authz_bypass" in techniques


def test_extractor_supports_camel_case_structured_fields() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [{"entityType": "ipAddress", "value": "10.0.0.8"}],
                "relations": [
                    {
                        "source": {"entityType": "host", "name": "10.0.0.8"},
                        "target": {"type": "domain", "name": "app.test"},
                        "relationType": "belongsTo",
                    }
                ],
                "techniquesApplied": [
                    {
                        "techniqueId": "hostDiscovery",
                        "result": 1,
                        "identityId": "Anonymous",
                        "httpMethod": "get",
                        "paramName": "x",
                    }
                ],
                "followUpSuggestions": ["next step"],
            }
        )
    )
    assert obs.entities[0].key == ("host", "10.0.0.8")
    assert obs.relations[0].relation_type == "belongs_to"
    technique = obs.techniques[0]
    assert technique.technique == "recon/host_discovery"
    assert technique.result == "vulnerable"
    assert technique.identity_id == "anonymous"
    assert technique.http_method == "GET"
    assert technique.parameter == "x"
    assert obs.follow_ups == ["next step"]


def test_extractor_normalizes_numeric_and_markdown_wrapped_outcomes() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [],
                "techniques_applied": [
                    {"technique": "web/xss", "result": 1},
                    {"technique": "web/ssrf", "result": 0},
                    {"technique": "web/sqli", "result": "**not_vulnerable**"},
                ],
            }
        )
    )
    assert [technique.result for technique in obs.techniques] == [
        "vulnerable",
        "not_vulnerable",
        "not_vulnerable",
    ]


def test_output_parser_decodes_double_encoded_json_string() -> None:
    payload = {"accepted": True, "data": {"description": "wrapped"}}
    encoded = json.dumps(json.dumps(payload))
    assert extract_json_object(encoded) == payload


def test_extractor_accepts_quoted_string_entities_and_meta_alias() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    "`https://app.test/quoted`",
                    "\"10.0.0.9\"",
                    {"type": "endpoint", "name": "https://app.test/meta", "meta": {"Method": "POST"}},
                ],
                "techniques": [],
            }
        )
    )
    by_name = {entity.name: entity for entity in obs.entities}
    assert "https://app.test/quoted" in by_name
    assert "10.0.0.9" in by_name
    assert by_name["https://app.test/meta"].attributes["methods"] == ["POST"]


def test_extractor_reads_camel_case_header_names() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/a",
                        "attributes": {
                            "headers": {
                                "accessControlAllowMethods": "GET, PUT",
                                "contentLocation": "/b",
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    by_name = {entity.name: entity for entity in obs.entities}
    assert "https://app.test/b" in by_name
    assert by_name["https://app.test/a"].attributes["methods"] == ["GET", "PUT"]


def test_extract_url_params_supports_colon_path_templates() -> None:
    from cairn.dispatcher.observer.extractor import extract_url_params

    assert extract_url_params("https://app.test/users/:user_id/items/:item_id") == [
        "item_id",
        "user_id",
    ]
    assert extract_url_params(
        "https://app.test/users/[id]/posts/<int:post_id>/<slug>"
    ) == ["id", "post_id", "slug"]


def test_extractor_strips_wrappers_from_methods_and_params() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/wrapped",
                        "attributes": {
                            "methods": ["`GET`", "**POST**"],
                            "params": [" 'id' "],
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attrs = obs.entities[0].attributes
    assert attrs["methods"] == ["GET", "POST"]
    assert attrs["params"] == ["id"]


def test_extractor_strips_wrappers_from_types_techniques_and_relations() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"entityType": "`ipAddress`", "url": "`10.0.0.3`"},
                ],
                "relations": [
                    {
                        "source": {"type": "`host`", "name": "`10.0.0.3`"},
                        "target": {"type": "domain", "name": "app.test"},
                        "relationType": "`/discoveredFrom./`",
                    }
                ],
                "techniques_applied": [
                    {
                        "technique": "`SQL injection`",
                        "result": "**vulnerable**",
                        "identity_id": "`Anonymous`",
                    }
                ],
            }
        )
    )
    assert obs.entities[0].key == ("host", "10.0.0.3")
    assert obs.relations[0].relation_type == "discovered_from"
    assert obs.techniques[0].technique == "web/sqli"
    assert obs.techniques[0].result == "vulnerable"
    assert obs.techniques[0].identity_id == "anonymous"


def test_extractor_strips_backticks_from_content_type() -> None:
    obs = extract_observation(
        _wrapped(
            description="d",
            entities=[
                {
                    "type": "endpoint",
                    "name": "https://app.test/asset",
                    "attributes": {"content_type": "`image/png`"},
                }
            ],
        )
    )
    assert obs.entities[0].attributes["content_type"] == "image/png"
    wrapped = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/asset",
                        "attributes": {"content_type": "**image/png**"},
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert wrapped.entities[0].attributes["content_type"] == "image/png"


def test_extractor_records_header_endpoint_discovery_relation() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/source",
                        "attributes": {"headers": {"Location": "/target"}},
                    }
                ],
                "techniques": [],
            }
        )
    )
    relation = obs.relations[0]
    assert relation.source == ("endpoint", "https://app.test/target")
    assert relation.target == ("endpoint", "https://app.test/source")
    assert relation.relation_type == "discovered_from"


def test_extractor_normalizes_markdown_wrapped_attribute_and_header_keys() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/wrapped-keys",
                        "attributes": {
                            "`content_type`": "`application/javascript`",
                            "headers": {"**Location**": "`/next`"},
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = obs.entities[0]
    assert endpoint.attributes["content_type"] == "application/javascript"
    assert ("endpoint", "https://app.test/next") in [e.key for e in obs.entities]
    assert obs.relations[0].source == ("endpoint", "https://app.test/next")


def test_extractor_strips_wrappers_from_header_names() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/wrapped-header-names",
                        "attributes": {
                            "headers": [
                                "Content-Type: text/html",
                                "`Content-Type`: application/json",
                                {"name": "**X-Test**", "value": "1"},
                            ]
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert obs.entities[0].attributes["headers"] == {
        "Content-Type": "application/json",
        "X-Test": "1",
    }


def test_extractor_accepts_string_relation_endpoints_and_type_prefixes() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "relations": [
                    {
                        "source": "https://app.test/next",
                        "target": "endpoint:https://app.test/source",
                        "relation_type": "discovered_from",
                    },
                    {
                        "source": "`10.0.0.1:8443/tcp`",
                        "target": "host:10.0.0.1",
                        "relation_type": "runs_on",
                    },
                ],
                "techniques": [],
            }
        )
    )
    assert obs.relations[0].source == ("endpoint", "https://app.test/next")
    assert obs.relations[0].target == ("endpoint", "https://app.test/source")
    assert obs.relations[1].source == ("service", "10.0.0.1:8443/tcp")
    assert obs.relations[1].target == ("host", "10.0.0.1")


def test_extractor_accepts_top_level_typed_entity_groups() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "endpoints": [
                    {"url": "`https://app.test/grouped`", "methods": ["get"], "params": ["id"]}
                ],
                "credentials": ["`alice:secret`"],
                "hosts": ["**10.0.0.8**"],
                "techniques": [],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert "https://app.test/grouped" in [
        entity.name for entity in obs.entities if entity.entity_type == "endpoint"
    ]
    assert by_key[("credential", "alice:secret")].entity_type == "credential"
    assert by_key[("host", "10.0.0.8")].entity_type == "host"


def test_extractor_accepts_object_follow_up_suggestions() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques": [],
                "follow_up_suggestions": [
                    {"action": "`Test /orders for SQL injection`"},
                    {"message": "  "},
                    "Check authenticated access to /admin",
                ],
            }
        )
    )
    assert obs.follow_ups == [
        "`Test /orders for SQL injection`",
        "Check authenticated access to /admin",
    ]


def test_header_endpoint_discovery_resolves_scheme_relative_urls() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/source",
                        "attributes": {"headers": {"Location": "//cdn.test/target"}},
                    },
                    {
                        "type": "endpoint",
                        "name": "/relative/source",
                        "attributes": {"headers": {"Location": "//cdn.test/rejected"}},
                    },
                ],
                "techniques": [],
            }
        )
    )
    names = [entity.name for entity in obs.entities if entity.entity_type == "endpoint"]
    assert "https://cdn.test/target" in names
    assert "//cdn.test/rejected" not in names


def test_extractor_accepts_single_mapping_follow_up() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques": [],
                "follow_up_suggestions": {"suggestion": "Verify upload handling"},
            }
        )
    )
    assert obs.follow_ups == ["Verify upload handling"]


def test_innovator_merges_wrapped_duplicate_scope_and_header_values() -> None:
    extracted = ExtractedObservation(
        description="d",
        structured=True,
        entities=[
            EntityObservation(
                "endpoint",
                "https://app.test/wrapped-merge",
                {"methods": ["GET"], "headers": {"X-Test": "1"}},
            ),
            EntityObservation(
                "endpoint",
                "https://app.test/wrapped-merge",
                {"methods": ["**post**"], "headers": {"**X-Test**": "2"}},
            ),
        ],
    )
    [innovation] = detect_innovations(extracted, _state()).innovations
    attributes = innovation.details["attributes"]
    assert attributes["methods"] == ["GET", "post"]
    assert attributes["headers"] == {"X-Test": "2"}


def test_extractor_accepts_header_name_and_value_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/header-aliases",
                        "attributes": {
                            "headers": [
                                {"headerName": "Content-Type", "headerValue": "image/png"},
                                {"field": "X-Test", "val": "1"},
                            ]
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert obs.entities[0].attributes["headers"] == {
        "Content-Type": "image/png",
        "X-Test": "1",
    }


def test_validate_probe_payload_accepts_typed_entity_group_keys() -> None:
    from cairn.dispatcher.contracts import validate_probe_payload

    kind, description = validate_probe_payload(
        {
            "description": "found endpoints",
            "endpoints": [{"url": "https://app.test/a"}],
        }
    )
    assert kind == "fact"
    assert description == "found endpoints"


def test_output_parser_prefers_strong_typed_group_payload() -> None:
    raw = (
        '{"description":"chatter"}\n'
        '{"description":"real","endpoints":[{"url":"https://app.test/a"}]}'
    )
    payload = extract_json_object(raw)
    assert payload["description"] == "real"


def test_extractor_accepts_target_object_name_without_id() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "endpoint", "name": "https://app.test/named-target"}
                ],
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "target": {"name": "`https://app.test/named-target`"},
                        "result": "vulnerable",
                    }
                ],
            }
        )
    )
    innovations = detect_innovations(obs, _state()).innovations
    vulnerability = next(i for i in innovations if i.kind == "new_vulnerability")
    assert vulnerability.details["technique"] == "web/sqli"


def test_output_parser_accepts_python_literal_dict_objects() -> None:
    payload = extract_json_object(
        "{'description': 'python literal', 'techniques': [], 'entities': ["
        "{'type': 'endpoint', 'name': 'https://app.test/py'}]}"
    )
    assert payload["description"] == "python literal"
    obs = extract_observation(
        "{'description': 'python literal', 'techniques': [], 'entities': ["
        "{'type': 'endpoint', 'name': 'https://app.test/py'}]}"
    )
    assert obs.description == "python literal"
    assert ("endpoint", "https://app.test/py") in {e.key for e in obs.entities}


def test_output_parser_accepts_jsonc_and_javascript_fence_labels() -> None:
    for label in ("jsonc", "JSON5", "javascript", "js"):
        payload = extract_json_object(
            f"```{label}\n{{\"description\":\"{label}\",\"techniques\":[]}}\n```"
        )
        assert payload["description"] == label


def test_output_parser_accepts_yaml_fenced_dicts() -> None:
    payload = extract_json_object(
        "```yaml\ndescription: yaml result\ntechniques: []\n"
        "entities:\n  - type: endpoint\n    name: https://app.test/yaml\n```"
    )
    assert payload["description"] == "yaml result"
    obs = extract_observation(
        "```yml\ndescription: yaml result\ntechniques: []\n"
        "entities:\n  - type: endpoint\n    name: https://app.test/yaml\n```"
    )
    assert obs.description == "yaml result"
    assert ("endpoint", "https://app.test/yaml") in {e.key for e in obs.entities}


def test_output_parser_strips_utf8_bom() -> None:
    payload = extract_json_object(
        '\ufeff```json\n{"description":"bom","techniques":[]}\n```'
    )
    assert payload["description"] == "bom"


def test_accepted_envelope_aliases_are_unwrapped_for_probes_and_observations() -> None:
    from cairn.dispatcher.contracts import validate_probe_payload

    payload = {
        "accepted": True,
        "result": {
            "description": "wrapped result",
            "techniques": [],
            "entities": [{"type": "host", "name": "10.0.0.9"}],
        },
    }
    kind, description = validate_probe_payload(payload)
    assert kind == "fact"
    assert description == "wrapped result"
    obs = extract_observation(json.dumps(payload))
    assert obs.entities[0].key == ("host", "10.0.0.9")


def test_unflagged_result_and_data_wrappers_are_unwrapped() -> None:
    from cairn.dispatcher.contracts import validate_probe_payload

    wrapped = {
        "result": {
            "description": "unflagged wrapper",
            "techniques": [],
            "entities": [{"type": "endpoint", "name": "https://app.test/wrapped"}],
        }
    }
    assert validate_probe_payload(wrapped) == ("fact", "unflagged wrapper")
    obs = extract_observation(json.dumps(wrapped))
    assert obs.description == "unflagged wrapper"
    assert ("endpoint", "https://app.test/wrapped") in {e.key for e in obs.entities}
    with pytest.raises(ValueError):
        validate_probe_payload({"result": {"description": "missing structure"}})
    finding_wrapper = {
        "finding": {
            "description": "wrapped finding",
            "techniques": [],
            "entities": [{"type": "host", "name": "app.test"}],
        }
    }
    assert validate_probe_payload(finding_wrapper) == ("fact", "wrapped finding")
    finding_obs = extract_observation(json.dumps(finding_wrapper))
    assert ("host", "app.test") in {e.key for e in finding_obs.entities}


def test_accepted_boolean_aliases_are_supported() -> None:
    from cairn.dispatcher.contracts import validate_probe_payload

    wrapper = {
        "accepted": "**TRUE**",
        "data": {"description": "accepted alias", "techniques": []},
    }
    kind, description = validate_probe_payload(wrapper)
    assert kind == "fact"
    assert description == "accepted alias"
    obs = extract_observation(
        json.dumps(
            {
                "accepted": 1,
                "result": {
                    "description": "numeric accepted",
                    "techniques": [],
                    "entities": [{"type": "domain", "name": "alias.example.test"}],
                },
            }
        )
    )
    assert obs.entities[0].key == ("domain", "alias.example.test")
    assert validate_probe_payload({"accepted": "false", "data": {}})[0] == "rejected"
    assert (
        validate_probe_payload(
            {
                "accepted": "“**TRUE**”",
                "data": {"description": "smart accepted", "techniques": []},
            }
        )[0]
        == "fact"
    )


def test_output_parser_recovers_nested_structured_payload_from_wrapper() -> None:
    raw = json.dumps(
        {
            "response": {
                "description": "nested probe result",
                "techniques": [],
                "entities": [{"type": "host", "name": "10.0.0.10"}],
            }
        }
    )
    payload = extract_json_object(raw)
    assert payload["description"] == "nested probe result"
    assert payload["entities"][0]["name"] == "10.0.0.10"


def test_extractor_accepts_typed_string_entities() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    "credential:alice:secret",
                    "host:10.0.0.5",
                    "service:10.0.0.5:443/tcp",
                    "“ [2001:db8::5] ”",
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.key for entity in obs.entities] == [
        ("credential", "alice:secret"),
        ("host", "10.0.0.5"),
        ("service", "10.0.0.5:443/tcp"),
        ("host", "2001:db8::5"),
    ]


def test_extractor_infers_methods_from_stringified_cors_lists() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/cors-methods",
                        "attributes": {
                            "headers": {
                                "Access-Control-Allow-Methods": "['GET', ‘PATCH’, (POST), **DELETE.**]"
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert obs.entities[0].attributes["methods"] == ["DELETE", "GET", "PATCH", "POST"]


def test_extractor_accepts_compact_single_technique_result_payload() -> None:
    from cairn.dispatcher.contracts import validate_probe_payload

    payload = {
        "description": "compact",
        "technique": "web/sqli",
        "target": {"name": "https://app.test/compact"},
        "result": "vulnerable",
    }
    kind, description = validate_probe_payload(payload)
    assert kind == "fact"
    assert description == "compact"
    obs = extract_observation(json.dumps(payload))
    assert obs.techniques[0].technique == "web/sqli"
    assert obs.techniques[0].result == "vulnerable"
    assert obs.techniques[0].target_id == "https://app.test/compact"


def test_technique_only_payload_is_not_treated_as_compact_result() -> None:
    obs = extract_observation(json.dumps({"description": "d", "technique": "web/sqli"}))
    assert obs.structured is False
    assert obs.techniques == []


def test_extractor_accepts_compact_technique_id_and_nested_technique_object() -> None:
    compact_id = extract_observation(
        json.dumps(
            {
                "description": "compact id",
                "technique_id": "web/xss",
                "result": "not_vulnerable",
            }
        )
    )
    assert compact_id.techniques[0].technique == "web/xss"
    nested = extract_observation(
        json.dumps(
            {
                "description": "nested compact",
                "entities": [{"type": "endpoint", "name": "https://app.test/nested"}],
                "technique": {
                    "technique": "web/sqli",
                    "target": {"name": "https://app.test/nested"},
                    "result": "vulnerable",
                },
            }
        )
    )
    assert nested.techniques[0].technique == "web/sqli"
    assert nested.techniques[0].result == "vulnerable"


def test_extractor_accepts_nested_compact_technique_without_other_groups() -> None:
    from cairn.dispatcher.contracts import validate_probe_payload

    payload = {
        "description": "nested compact only",
        "technique": {
            "technique_id": "web/sqli",
            "target": "https://app.test/nested-only",
            "result": "vulnerable",
        },
    }
    assert validate_probe_payload(payload)[0] == "fact"
    obs = extract_observation(json.dumps(payload))
    assert obs.techniques[0].technique == "web/sqli"
    assert obs.techniques[0].result == "vulnerable"


def test_extract_url_params_strips_wrappers_from_param_names() -> None:
    assert extract_url_params(
        "https://app.test/items/{`id`:int};**sort**=asc?`q`=1&**page**=2"
    ) == ["id", "page", "q", "sort"]


def test_extractor_accepts_target_entity_id_and_entity_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "endpoint", "name": "https://app.test/alias-target"}
                ],
                "techniques_applied": [
                    {
                        "technique": "web/xss",
                        "target_entity_id": "`https://app.test/alias-target`",
                        "result": "vulnerable",
                    },
                    {
                        "technique": "web/sqli",
                        "targetEntity": {
                            "type": "endpoint",
                            "name": "https://app.test/alias-target",
                        },
                        "result": "not_vulnerable",
                    },
                ],
            }
        )
    )
    assert obs.techniques[0].target_id == "https://app.test/alias-target"
    assert obs.techniques[1].target_key == (
        "endpoint",
        "https://app.test/alias-target",
    )


def test_extractor_accepts_properties_and_props_as_metadata_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/properties",
                        "properties": {"methods": ["`get`"], "params": ["**id**"]},
                    },
                    {
                        "type": "credential",
                        "name": "alice:secret",
                        "props": {"verified": "**yes**"},
                    },
                ],
                "techniques": [],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    endpoint = by_key[("endpoint", "https://app.test/properties")]
    assert endpoint.attributes["methods"] == ["GET"]
    assert endpoint.attributes["params"] == ["id"]
    assert by_key[("credential", "alice:secret")].attributes["verified"] is True


def test_extractor_accepts_flat_known_surface_attributes_on_entities() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/flat",
                        "methods": ["`get`"],
                        "params": ["**id**"],
                        "contentType": "`text/html`",
                        "module": "**billing**",
                    },
                    {
                        "type": "credential",
                        "name": "alice:secret",
                        "username": "alice",
                        "verified": "yes",
                    },
                ],
                "techniques": [],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    endpoint = by_key[("endpoint", "https://app.test/flat")]
    assert endpoint.attributes["methods"] == ["GET"]
    assert endpoint.attributes["params"] == ["id"]
    assert endpoint.attributes["content_type"] == "text/html"
    assert endpoint.attributes["module"] == "billing"
    credential = by_key[("credential", "alice:secret")]
    assert credential.attributes["username"] == "alice"
    assert credential.attributes["verified"] is True


def test_extractor_accepts_type_specific_entity_name_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "endpoint", "endpoint": "`https://app.test/from-alias`"},
                    {"type": "host", "ipAddress": "**10.0.0.11**"},
                    {"type": "network", "cidr": "10.0.0.0/24"},
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.key for entity in obs.entities] == [
        ("endpoint", "https://app.test/from-alias"),
        ("host", "10.0.0.11"),
        ("network", "10.0.0.0/24"),
    ]


def test_extractor_merges_multiple_metadata_and_attribute_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/merged-alias-fields",
                        "metadata": {"module": "billing"},
                        "properties": {"params": ["id"]},
                        "attrs": {"methods": ["get"]},
                        "attributes": {"content_type": "text/plain"},
                    }
                ],
                "techniques": [],
            }
        )
    )
    attributes = obs.entities[0].attributes
    assert attributes["module"] == "billing"
    assert attributes["params"] == ["id"]
    assert attributes["methods"] == ["GET"]
    assert attributes["content_type"] == "text/plain"


def test_content_type_normalization_strips_wrappers_around_media_type_with_params() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/ctype-param",
                        "attributes": {"content_type": "`text/css`; charset=utf-8"},
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert obs.entities[0].attributes["content_type"] == "text/css; charset=utf-8"


def test_extractor_normalizes_query_syntax_in_parameter_lists_and_results() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/params",
                        "attributes": {
                            "params": [
                                "?id",
                                "&q=",
                                "**page=2**",
                                "item#section",
                                "[size]",
                                "{slug}",
                                ":user_id",
                                "``",
                            ]
                        },
                    }
                ],
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "parameter": "`?id=7`",
                        "result": "not_vulnerable",
                    }
                ],
            }
        )
    )
    assert obs.entities[0].attributes["params"] == [
        "id",
        "item",
        "page",
        "q",
        "size",
        "slug",
        "user_id",
    ]
    assert obs.techniques[0].parameter == "id"


def test_normalize_technique_id_accepts_category_qualified_aliases() -> None:
    assert normalize_technique_id("web/sql_injection") == "web/sqli"
    assert normalize_technique_id("`web/Authorization-Bypass`") == "web/authz_bypass"
    assert normalize_technique_id("recon/service_fingerprint") == "recon/service_version"
    assert normalize_technique_id("web/content_discovery") == "web/content_discovery"
    assert normalize_technique_id("`web/sql_injection.`") == "web/sqli"
    assert normalize_technique_id(" **web/xss,** ") == "web/xss"
    assert normalize_technique_id("rce") == "web/command_injection"
    assert normalize_technique_id("`LFI`") == "web/path_traversal"
    assert normalize_technique_id("CVE") == "vuln/known_cve"


def test_extractor_accepts_next_actions_and_recommendations_follow_up_aliases() -> None:
    from cairn.dispatcher.contracts import validate_probe_payload

    payload = {
        "description": "d",
        "nextActions": [{"text": "Test `/admin`"}],
        "recommendations": "Review authentication checks",
    }
    assert validate_probe_payload(payload)[0] == "fact"
    obs = extract_observation(json.dumps(payload))
    assert obs.follow_ups == ["Test `/admin`", "Review authentication checks"]


def test_strip_markdown_wrappers_handles_smart_quotes() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "“https://app.test/smart”",
                        "attributes": {"module": "‘billing’"},
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert obs.entities[0].key == ("endpoint", "https://app.test/smart")
    assert obs.entities[0].attributes["module"] == "billing"


def test_delimited_wrapped_method_and_param_strings_split_cleanly() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/delimited",
                        "attributes": {
                            "methods": "`GET,PATCH`",
                            "params": "`id`, **q**",
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attributes = obs.entities[0].attributes
    assert attributes["methods"] == ["GET", "PATCH"]
    assert attributes["params"] == ["id", "q"]


def test_normalize_entity_type_accepts_spaced_and_hyphenated_aliases() -> None:
    assert normalize_entity_type("`IP Address`") == "host"
    assert normalize_entity_type("web-endpoint") == "endpoint"
    assert normalize_entity_type(" Domain Name ") == "domain"
    assert normalize_entity_type("**HTTP Endpoint**") == "endpoint"
    assert normalize_entity_type("endpoints") == "endpoint"
    assert normalize_entity_type("Credentials") == "credential"
    assert normalize_entity_type("services") == "service"
    assert normalize_entity_type("fqdn") == "domain"
    assert normalize_entity_type("User") == "credential"
    assert normalize_entity_type("hostname") == "host"


def test_extractor_normalizes_smart_quoted_and_punctuated_results() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "result": "“vulnerable”",
                    },
                    {
                        "technique": "web/xss",
                        "result": "**NOT VULNERABLE!**",
                    },
                ],
            }
        )
    )
    assert obs.techniques[0].result == "vulnerable"
    assert obs.techniques[1].result == "not_vulnerable"


def test_content_type_normalization_trims_unmatched_wrapper_edges() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/ctype-edge",
                        "attributes": {"content_type": "`image/png; charset=binary"},
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert obs.entities[0].attributes["content_type"] == "image/png; charset=binary"


def test_extractor_rejects_punctuation_only_module_and_credential_names() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "module", "name": "*"},
                    {"type": "credential", "name": "`"},
                    {"type": "module", "name": "`billing`"},
                ],
                "techniques": [],
            }
        )
    )
    assert obs.entities[0].key == ("module", "billing")


def test_extractor_accepts_boolean_alias_flags_for_technique_results() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "isVulnerable": "**yes**",
                    },
                    {
                        "technique": "web/xss",
                        "result": {"is_vulnerable": 0, "verdict": "not_vulnerable"},
                    },
                    {
                        "technique": "web/ssrf",
                        "verdict": "`confirmed`",
                    },
                ],
            }
        )
    )
    assert [result.result for result in obs.techniques] == [
        "vulnerable",
        "not_vulnerable",
        "vulnerable",
    ]


def test_compact_technique_payload_accepts_verdict_and_snake_case_flag() -> None:
    from cairn.dispatcher.contracts import validate_probe_payload

    verdict_payload = {
        "description": "verdict compact",
        "technique": "web/sqli",
        "verdict": "vulnerable",
    }
    assert validate_probe_payload(verdict_payload)[0] == "fact"
    assert extract_observation(json.dumps(verdict_payload)).techniques[0].result == "vulnerable"
    nested_payload = {
        "description": "nested flag compact",
        "technique": {
            "technique": "web/xss",
            "is_vulnerable": "**no**",
        },
    }
    assert validate_probe_payload(nested_payload)[0] == "fact"
    assert extract_observation(json.dumps(nested_payload)).techniques[0].result == "not_vulnerable"


def test_compact_technique_object_keeps_top_level_verdict_signal() -> None:
    payload = {
        "description": "object plus verdict",
        "technique": {"id": "web/sqli"},
        "verdict": "vulnerable",
    }
    obs = extract_observation(json.dumps(payload))
    assert obs.techniques[0].technique == "web/sqli"
    assert obs.techniques[0].result == "vulnerable"


def test_extractor_builds_credential_name_from_username_and_password_fields() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "credential",
                        "username": "`alice`",
                        "password": "**s3cret**",
                    },
                    {
                        "type": "credential",
                        "username": "<bob>",
                    },
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.key for entity in obs.entities] == [
        ("credential", "alice:s3cret"),
        ("credential", "bob"),
    ]
    assert obs.entities[0].attributes["username"] == "alice"


def test_header_discovery_records_provenance_from_each_parent_entity() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/first",
                        "headers": {"Location": "/shared"},
                    },
                    {
                        "type": "endpoint",
                        "name": "https://app.test/second",
                        "headers": {"Location": "https://app.test/shared"},
                    },
                ],
                "techniques": [],
            }
        )
    )
    relations = {
        (relation.source, relation.target, relation.relation_type)
        for relation in obs.relations
    }
    assert (
        ("endpoint", "https://app.test/shared"),
        ("endpoint", "https://app.test/first"),
        "discovered_from",
    ) in relations
    assert (
        ("endpoint", "https://app.test/shared"),
        ("endpoint", "https://app.test/second"),
        "discovered_from",
    ) in relations


def test_delimited_smart_quoted_surface_strings_split_cleanly() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/delimited-smart",
                        "attributes": {
                            "methods": "“GET,POST”",
                            "params": "‘id,page’",
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attributes = obs.entities[0].attributes
    assert attributes["methods"] == ["GET", "POST"]
    assert attributes["params"] == ["id", "page"]


def test_extractor_normalizes_wrapped_and_percentage_confidence_values() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "host",
                        "name": "10.0.0.13",
                        "confidence": "**90%.**",
                    },
                    {
                        "type": "host",
                        "name": "10.0.0.14",
                        "confidence": "“.5.”",
                    },
                    {
                        "type": "host",
                        "name": "10.0.0.15",
                        "score": "bad",
                    },
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.confidence for entity in obs.entities] == [0.9, 0.5, 1.0]


def test_extractor_preserves_password_values_while_normalizing_alias_keys() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "credential",
                        "username": "alice",
                        "pass": "s3cret",
                    },
                    {
                        "type": "credential",
                        "name": "bob:old",
                        "attributes": {"pwd": " secret "},
                    },
                ],
                "techniques": [],
            }
        )
    )
    alice = next(e for e in obs.entities if e.key == ("credential", "alice:s3cret"))
    assert alice.attributes["password"] == "s3cret"
    bob = next(e for e in obs.entities if e.key == ("credential", "bob:old"))
    assert bob.attributes["password"] == " secret "


def test_canonical_attribute_keys_accept_method_and_parameter_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/attr-aliases",
                        "attributes": {
                            "httpMethods": ["`get`"],
                            "parameters": ["**id**"],
                            "verbs": ["post"],
                            "mediaType": "`text/css`",
                            "httpHeaders": {"X-Test": "1"},
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attributes = obs.entities[0].attributes
    assert attributes["methods"] == ["GET", "POST"]
    assert attributes["params"] == ["id"]
    assert attributes["content_type"] == "text/css"
    assert attributes["headers"] == {"X-Test": "1"}


def test_extractor_accepts_identity_entity_id_and_reason_details_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/authz_bypass",
                        "identityEntityId": "`cred004`",
                        "reason": "403 for anonymous, 200 with credential",
                        "result": "vulnerable",
                    }
                ],
            }
        )
    )
    result = obs.techniques[0]
    assert result.identity_id == "cred004"
    assert result.details == "403 for anonymous, 200 with credential"


def test_extractor_accepts_positive_negative_and_vuln_found_result_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {"technique": "web/sqli", "result": "positive"},
                    {"technique": "web/xss", "result": "not_vuln"},
                    {"technique": "web/ssrf", "result": "confirmed vulnerability"},
                ],
            }
        )
    )
    assert [result.result for result in obs.techniques] == [
        "vulnerable",
        "not_vulnerable",
        "vulnerable",
    ]


def test_extractor_parses_stringified_structured_lists_and_mappings() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": json.dumps(
                    [{"type": "host", "name": "“10.0.0.21”"}]
                ),
                "techniques_applied": json.dumps(
                    {"technique": "web/sqli", "result": "vulnerable"}
                ),
            }
        )
    )
    assert obs.entities[0].key == ("host", "10.0.0.21")
    assert obs.techniques[0].technique == "web/sqli"
    assert obs.techniques[0].result == "vulnerable"


def test_extractor_coerces_json_stringified_mappings_headers_and_response() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/json-strings",
                        "attributes": json.dumps(
                            {
                                "methods": ["get"],
                                "headers": json.dumps({"Location": "/next"}),
                                "response": json.dumps(
                                    {"content_type": "`text/css`"}
                                ),
                            }
                        ),
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.name == "https://app.test/json-strings")
    assert endpoint.attributes["methods"] == ["GET"]
    assert endpoint.attributes["headers"] == {"Location": "/next"}
    assert endpoint.attributes["response"]["content_type"] == "text/css"
    assert ("endpoint", "https://app.test/next") in [e.key for e in obs.entities]


def test_extractor_parses_json_stringified_method_and_param_arrays() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/json-array-scopes",
                        "attributes": {
                            "methods": '["`get`", "**post**"]',
                            "params": '["id", "`q`"]',
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attributes = obs.entities[0].attributes
    assert attributes["methods"] == ["GET", "POST"]
    assert attributes["params"] == ["id", "q"]


def test_output_parser_decodes_double_encoded_json_inside_fence() -> None:
    payload = {"accepted": True, "data": {"description": "fenced encoded", "techniques": []}}
    raw = "Final answer:\n```json\n" + json.dumps(json.dumps(payload)) + "\n```"
    assert extract_json_object(raw) == payload


def test_extractor_normalizes_scalar_metadata_consistently_across_entity_types() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "service",
                        "name": "10.0.0.1:443/tcp",
                        "attributes": {
                            "module": "‘billing’",
                            "role": "`edge`",
                            "username": "**svc**",
                            "password": "`secret`",
                            "verified": "**yes**",
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attributes = obs.entities[0].attributes
    assert attributes == {
        "module": "billing",
        "role": "edge",
        "username": "svc",
        "password": "secret",
        "verified": True,
    }


def test_innovator_resolves_identity_against_wrapped_legacy_credential_metadata() -> None:
    credential = _entity(
        "e005",
        "credential",
        "“<alice:secret>”",
        username="**<alice>**",
    )
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "target": "e001",
                        "identity_id": "alice",
                        "result": "vulnerable",
                    }
                ],
            }
        )
    )
    endpoint = _entity("e001", "endpoint", "https://app.test/legacy")
    [innovation] = detect_innovations(
        obs, _state(entities=[endpoint, credential])
    ).innovations
    assert innovation.details["identity_id"] == "e005"


def test_extractor_accepts_urls_and_ips_entity_groups() -> None:
    from cairn.dispatcher.contracts import validate_probe_payload

    payload = {
        "description": "grouped urls and ips",
        "urls": ["`https://app.test/grouped-url`"],
        "ips": ["**10.0.0.40**"],
    }
    assert validate_probe_payload(payload)[0] == "fact"
    obs = extract_observation(json.dumps(payload))
    assert [entity.key for entity in obs.entities] == [
        ("endpoint", "https://app.test/grouped-url"),
        ("host", "10.0.0.40"),
    ]


def test_extractor_decodes_json_stringified_entity_relation_and_technique_items() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    json.dumps({"type": "endpoint", "name": "https://app.test/encoded-item"})
                ],
                "relations": [
                    json.dumps(
                        {
                            "from": {"type": "endpoint", "name": "https://app.test/encoded-item"},
                            "to": {"type": "endpoint", "name": "https://app.test/parent"},
                            "relation_type": "discovered_from",
                        }
                    )
                ],
                "techniques_applied": [
                    json.dumps(
                        {
                            "technique": "web/sqli",
                            "target": "https://app.test/encoded-item",
                            "result": "vulnerable",
                        }
                    )
                ],
            }
        )
    )
    assert obs.entities[0].key == ("endpoint", "https://app.test/encoded-item")
    assert obs.relations[0].source == ("endpoint", "https://app.test/encoded-item")
    assert obs.techniques[0].result == "vulnerable"


def test_extractor_decodes_json_stringified_target_and_result_objects() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "endpoint", "name": "https://app.test/decoded-fields"}
                ],
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "target": json.dumps(
                            {
                                "type": "endpoint",
                                "name": "https://app.test/decoded-fields",
                            }
                        ),
                        "result": json.dumps({"is_vulnerable": "yes"}),
                    }
                ],
            }
        )
    )
    result = obs.techniques[0]
    assert result.target_key == ("endpoint", "https://app.test/decoded-fields")
    assert result.result == "vulnerable"


def test_accepted_envelope_accepts_json_stringified_data_mapping() -> None:
    from cairn.dispatcher.contracts import validate_probe_payload

    payload = {
        "accepted": True,
        "data": json.dumps(
            {
                "description": "stringified data",
                "techniques": [],
                "entities": [{"type": "host", "name": "10.0.0.50"}],
            }
        ),
    }
    assert validate_probe_payload(payload)[0] == "fact"
    obs = extract_observation(json.dumps(payload))
    assert obs.entities[0].key == ("host", "10.0.0.50")


def test_extractor_decodes_json_stringified_identity_object() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/authz_bypass",
                        "identity_id": json.dumps({"entity_id": "cred009"}),
                        "result": "vulnerable",
                    }
                ],
            }
        )
    )
    assert obs.techniques[0].identity_id == "cred009"


def test_extractor_decodes_json_stringified_follow_up_objects() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques": [],
                "follow_up_suggestions": [
                    json.dumps({"action": "Check admin authorization"}),
                    json.dumps({"description": "Review file upload handling"}),
                ],
            }
        )
    )
    assert obs.follow_ups == [
        "Check admin authorization",
        "Review file upload handling",
    ]


def test_extractor_treats_wildcard_identity_as_unspecified_scope() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "identity_id": " * ",
                        "result": "vulnerable",
                    },
                    {
                        "technique": "web/xss",
                        "identity_id": "“`alice`”",
                        "result": "not_vulnerable",
                    },
                ],
            }
        )
    )
    assert obs.techniques[0].identity_id is None
    assert obs.techniques[1].identity_id == "alice"
    wrapped = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "identity_id": "<cred001>",
                        "result": "not_vulnerable",
                    }
                ],
            }
        )
    )
    assert wrapped.techniques[0].identity_id == "cred001"


def test_extractor_rejects_punctuation_only_module_attribute() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/invalid-module",
                        "attributes": {"module": "..."},
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert "module" not in obs.entities[0].attributes


def test_canonical_attribute_keys_trim_unmatched_wrapper_edges() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/unmatched-attr-key",
                        "attributes": {
                            "`content_type": "`image/png`",
                            "methods**": ["get"],
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attributes = obs.entities[0].attributes
    assert attributes["content_type"] == "image/png"
    assert attributes["methods"] == ["GET"]


def test_verified_metadata_accepts_confirmed_and_invalid_words() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "credential",
                        "name": "frank:secret",
                        "attributes": {"verified": "**confirmed**"},
                    },
                    {
                        "type": "credential",
                        "name": "grace:secret",
                        "attributes": {"verified": "`invalid`"},
                    },
                ],
                "techniques": [],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert by_key[("credential", "frank:secret")].attributes["verified"] is True
    assert by_key[("credential", "grace:secret")].attributes["verified"] is False


def test_innovator_resolves_case_insensitive_credential_and_target_ids() -> None:
    endpoint = _entity("e001", "endpoint", "https://app.test/case-id")
    credential = _entity("e005", "credential", "alice:secret")
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "target": "E001",
                        "identity_id": "E005",
                        "result": "vulnerable",
                    }
                ],
            }
        )
    )
    [innovation] = detect_innovations(
        obs, _state(entities=[endpoint, credential])
    ).innovations
    assert innovation.details["identity_id"] == "e005"
    assert innovation.entity_id == "e001"


def test_extractor_promotes_flat_standard_header_fields_into_headers() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/flat-headers",
                        "Location": "/flat-next",
                        "Allow": "GET, PATCH",
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.name == "https://app.test/flat-headers")
    assert endpoint.attributes["headers"] == {
        "Location": "/flat-next",
        "Allow": "GET, PATCH",
    }
    assert endpoint.attributes["methods"] == ["GET", "PATCH"]
    assert ("endpoint", "https://app.test/flat-next") in [e.key for e in obs.entities]


def test_extractor_promotes_flat_redirect_header_alias_fields() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/redirect-source",
                        "redirectUrl": "“`/redirect-target`”",
                    }
                ],
                "techniques": [],
            }
        )
    )
    source = next(e for e in obs.entities if e.name == "https://app.test/redirect-source")
    assert source.attributes["headers"] == {"redirectUrl": "“`/redirect-target`”"}
    assert ("endpoint", "https://app.test/redirect-target") in [e.key for e in obs.entities]


def test_header_lookup_normalizes_spaced_and_underscored_header_names() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/spaced-header",
                        "attributes": {
                            "headers": {
                                "Access Control Allow Methods": "`GET, POST`",
                                "Content - Type:": "text/css",
                                "<Location>": "/angle-next",
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = obs.entities[0]
    assert endpoint.attributes["methods"] == ["GET", "POST"]
    assert endpoint.attributes["headers"]["Content - Type:"] == "text/css"
    assert ("endpoint", "https://app.test/angle-next") in [e.key for e in obs.entities]


def test_extractor_preserves_unknown_flat_entity_metadata_fields() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/flat-metadata",
                        "product": "nginx",
                        "version": "1.24",
                        "methods": ["get"],
                    }
                ],
                "techniques": [],
            }
        )
    )
    attributes = obs.entities[0].attributes
    assert attributes["product"] == "nginx"
    assert attributes["version"] == "1.24"
    assert attributes["methods"] == ["GET"]
    assert "type" not in attributes and "name" not in attributes


def test_extractor_accepts_type_specific_entity_name_keys() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "host", "host": "**10.0.0.70**"},
                    {"type": "domain", "domain": "`App.Example.Test`"},
                    {"type": "service", "service": "“10.0.0.70:443/tcp”"},
                    {"type": "module", "module": "`billing`"},
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.key for entity in obs.entities] == [
        ("host", "10.0.0.70"),
        ("domain", "app.example.test"),
        ("service", "10.0.0.70:443/tcp"),
        ("module", "billing"),
    ]
    assert all("host" not in entity.attributes for entity in obs.entities)
    assert all("domain" not in entity.attributes for entity in obs.entities)
    assert all("service" not in entity.attributes for entity in obs.entities)
    assert all("module" not in entity.attributes for entity in obs.entities)


def test_extractor_accepts_credential_type_name_key_and_secret_password_alias() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "credential",
                        "credential": "`alice:secret`",
                        "secret": " secret ",
                    }
                ],
                "techniques": [],
            }
        )
    )
    credential = obs.entities[0]
    assert credential.key == ("credential", "alice:secret")
    assert credential.attributes["password"] == " secret "


def test_extractor_synthesizes_service_names_from_host_port_fields() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "service",
                        "host": "<app.test>",
                        "port": 443,
                        "protocol": "**TCP**",
                    },
                    {
                        "type": "service",
                        "hostname": "10.0.0.80",
                        "port": "8443/tcp",
                    },
                    {
                        "type": "service",
                        "host": "**2001:db8::1**",
                        "port": 443,
                    },
                    {
                        "type": "service",
                        "name": "<legacy.example.test>",
                        "host": "legacy.example.test",
                        "port": 8443,
                    },
                    {
                        "type": "service",
                        "name": "`name-port.example.test`",
                        "port": 8080,
                    },
                    {
                        "type": "service",
                        "host": "scheme.example.test",
                        "port": 443,
                        "protocol": "https",
                    },
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.key for entity in obs.entities] == [
        ("service", "app.test:443/tcp"),
        ("service", "10.0.0.80:8443/tcp"),
        ("service", "[2001:db8::1]:443/tcp"),
        ("service", "legacy.example.test:8443/tcp"),
        ("service", "name-port.example.test:8080/tcp"),
        ("service", "scheme.example.test:443/tcp"),
    ]


def test_compact_and_nested_technique_flags_accept_exploited_and_confirmed() -> None:
    from cairn.dispatcher.contracts import validate_probe_payload

    compact = {
        "description": "exploited compact",
        "technique": "web/sqli",
        "exploited": True,
    }
    assert validate_probe_payload(compact)[0] == "fact"
    assert extract_observation(json.dumps(compact)).techniques[0].result == "vulnerable"
    nested = extract_observation(
        json.dumps(
            {
                "description": "confirmed nested",
                "techniques_applied": [
                    {
                        "technique": "web/xss",
                        "result": {"confirmed": "**yes**"},
                    }
                ],
            }
        )
    )
    assert nested.techniques[0].result == "vulnerable"


def test_extractor_falls_back_to_status_when_result_object_is_empty() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "result": {},
                        "outcome": "**vulnerable**",
                    }
                ],
            }
        )
    )
    assert obs.techniques[0].result == "vulnerable"


def test_stringified_lists_and_items_strip_leading_bom() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": "\ufeff"
                + json.dumps([{"type": "host", "name": "10.0.0.90"}]),
                "techniques_applied": [
                    "\ufeff"
                    + json.dumps({"technique": "web/sqli", "result": "vulnerable"})
                ],
            }
        )
    )
    assert obs.entities[0].key == ("host", "10.0.0.90")
    assert obs.techniques[0].result == "vulnerable"


def test_canonical_attribute_keys_accept_query_parameter_and_request_header_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/query-params-alias",
                        "attributes": {
                            "queryParams": ["`id`"],
                            "pathParams": ["q"],
                            "requestHeaders": {"X-Test": "1"},
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attributes = obs.entities[0].attributes
    assert attributes["params"] == ["id", "q"]
    assert attributes["headers"] == {"X-Test": "1"}


def test_extractor_decodes_bom_prefixed_stringified_technique_fields() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "endpoint", "name": "https://app.test/bom-field"}
                ],
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "target": "\ufeff"
                        + json.dumps(
                            {"type": "endpoint", "name": "https://app.test/bom-field"}
                        ),
                        "identity_id": "\ufeff" + json.dumps({"id": "cred007"}),
                        "result": "\ufeff" + json.dumps({"is_vulnerable": "yes"}),
                    }
                ],
            }
        )
    )
    result = obs.techniques[0]
    assert result.target_key == ("endpoint", "https://app.test/bom-field")
    assert result.identity_id == "cred007"
    assert result.result == "vulnerable"


def test_output_parser_decodes_bom_prefixed_encoded_fenced_payload() -> None:
    payload = {"accepted": True, "data": {"description": "bom encoded", "techniques": []}}
    raw = "Answer:\n```json\n\ufeff" + json.dumps(json.dumps(payload)) + "\n```"
    assert extract_json_object(raw) == payload


def test_extractor_accepts_uri_base_url_and_camel_case_host_name_keys() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "endpoint", "baseUrl": "`https://app.test/base`"},
                    {"type": "endpoint", "uri": "https://app.test/uri"},
                    {"type": "host", "hostName": "**10.0.0.100**"},
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.key for entity in obs.entities] == [
        ("endpoint", "https://app.test/base"),
        ("endpoint", "https://app.test/uri"),
        ("host", "10.0.0.100"),
    ]


def test_unknown_attribute_keys_strip_markdown_wrappers() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "service",
                        "name": "10.0.0.110:443/tcp",
                        "attributes": {
                            "“product”": "nginx",
                            "**version**": "1.24",
                            "`vendor": "acme",
                            "product": "existing",
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attributes = obs.entities[0].attributes
    assert attributes["product"] == "existing"
    assert attributes["version"] == "1.24"
    assert attributes["vendor"] == "acme"
    assert "“product”" not in attributes
    assert "**version**" not in attributes


def test_nested_response_unknown_keys_strip_markdown_wrappers() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/response-unknown-key",
                        "response": {
                            "“X-Custom”": "value",
                            "**content_type**": "text/css",
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    response = obs.entities[0].attributes["response"]
    assert response["X-Custom"] == "value"
    assert response["content_type"] == "text/css"


def test_string_relation_endpoints_unwrap_url_style_wrappers() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "relations": [
                    {
                        "source": "<https://app.test/child>",
                        "target": "(https://app.test/parent)",
                        "relation_type": "discovered_from",
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert obs.relations[0].source == ("endpoint", "https://app.test/child")
    assert obs.relations[0].target == ("endpoint", "https://app.test/parent")


def test_entity_names_unwrap_url_style_wrappers_without_altering_wildcards() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "domain", "name": "<(app.example.test)>"},
                    {"type": "host", "name": "(10.0.0.120)"},
                    {"type": "service", "name": "<10.0.0.120:443/tcp>"},
                    {"type": "domain", "name": "*.app.example.test"},
                    {"type": "credential", "name": "<alice:secret>"},
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.key for entity in obs.entities] == [
        ("domain", "app.example.test"),
        ("host", "10.0.0.120"),
        ("service", "10.0.0.120:443/tcp"),
        ("domain", "*.app.example.test"),
        ("credential", "alice:secret"),
    ]


def test_scalar_metadata_and_flags_unwrap_angle_and_parenthesis_tokens() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "credential",
                        "name": "henry:secret",
                        "attributes": {
                            "role": "<admin>",
                            "username": "(henry)",
                            "verified": "<confirmed>",
                        },
                    }
                ],
                "techniques_applied": [
                    {"technique": "web/sqli", "result": {"confirmed": "<yes>"}}
                ],
            }
        )
    )
    attributes = obs.entities[0].attributes
    assert attributes["role"] == "admin"
    assert attributes["username"] == "henry"
    assert attributes["verified"] is True
    assert obs.techniques[0].result == "vulnerable"


def test_extractor_accepts_user_login_identity_and_detail_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "identity_id": {"login": "`alice`"},
                        "detail": "boolean payload confirmed injection",
                        "result": "vulnerable",
                    },
                    {
                        "technique": "web/xss",
                        "user": "bob",
                        "result": "not_vulnerable",
                    },
                ],
            }
        )
    )
    assert obs.techniques[0].identity_id == "alice"
    assert obs.techniques[0].details == "boolean payload confirmed injection"
    assert obs.techniques[1].identity_id == "bob"


def test_identifier_normalizers_unwrap_angle_and_parenthesis_pairs() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [{"entityType": "<IP Address>", "name": "10.0.0.140"}],
                "relations": [
                    {
                        "source": {"type": "host", "name": "10.0.0.140"},
                        "target": {"type": "domain", "name": "app.test"},
                        "relationType": "(discoveredFrom)",
                    }
                ],
                "techniques_applied": [
                    {
                        "technique": "<Web SQL Injection>",
                        "result": "(vulnerable)",
                    }
                ],
            }
        )
    )
    assert obs.entities[0].key == ("host", "10.0.0.140")
    assert obs.relations[0].relation_type == "discovered_from"
    assert obs.techniques[0].technique == "web/sqli"
    assert obs.techniques[0].result == "vulnerable"


def test_extractor_normalizes_angle_wrapped_target_ids() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [{"type": "endpoint", "name": "https://app.test/wrapped-target"}],
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "target": "<e001>",
                        "result": "vulnerable",
                    },
                    {
                        "technique": "web/xss",
                        "target": {"id": "(e001)"},
                        "result": "not_vulnerable",
                    },
                ],
            }
        )
    )
    assert obs.techniques[0].target_id == "e001"
    assert obs.techniques[1].target_id == "e001"


def test_extractor_accepts_pair_array_relation_endpoints() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "relations": [
                    {
                        "source": ["endpoint", "https://app.test/pair-source"],
                        "target": ["host", "10.0.0.150"],
                        "relation_type": "adjacent_to",
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert obs.relations[0].source == ("endpoint", "https://app.test/pair-source")
    assert obs.relations[0].target == ("host", "10.0.0.150")


def test_extractor_accepts_pair_array_entity_items() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    ["host", "10.0.0.160"],
                    ["endpoint", "https://app.test/pair-entity"],
                    json.dumps(["domain", "pair.example.test"]),
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.key for entity in obs.entities] == [
        ("host", "10.0.0.160"),
        ("endpoint", "https://app.test/pair-entity"),
        ("domain", "pair.example.test"),
    ]


def test_extractor_falls_back_to_valid_identifier_alias_when_name_is_descriptive() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "Login page",
                        "url": "https://app.test/login",
                    },
                    {
                        "type": "host",
                        "name": "Primary host",
                        "ip": "10.0.0.170",
                    },
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.key for entity in obs.entities] == [
        ("endpoint", "https://app.test/login"),
        ("host", "10.0.0.170"),
    ]


def test_extractor_accepts_certainty_alias_for_confidence() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "host",
                        "name": "10.0.0.180",
                        "certainty": "<75%>",
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert obs.entities[0].confidence == 0.75


def test_strip_url_wrappers_removes_unmatched_leading_angle_wrapper() -> None:
    from cairn.dispatcher.observer.extractor import normalize_endpoint_url

    assert normalize_endpoint_url("<https://app.test/unclosed") == (
        "https://app.test/unclosed"
    )
    assert normalize_endpoint_url("<<https://app.test/double") == (
        "https://app.test/double"
    )


def test_normalize_parameter_name_decodes_encoded_and_optional_template_forms() -> None:
    from cairn.dispatcher.observer.extractor import extract_url_params, normalize_parameter_name

    assert normalize_parameter_name("%7Bslug%7D") == "slug"
    assert normalize_parameter_name("&amp;page=2") == "page"
    assert normalize_parameter_name("<int:user_id>") == "user_id"
    assert normalize_parameter_name("$account") == "account"
    assert normalize_parameter_name(":order_id?") == "order_id"
    assert normalize_parameter_name("{item_id?}") == "item_id"
    assert extract_url_params(
        "https://app.test/items/%7Bslug%7D/%3Cint:item_id%3E/%5Bsku%3F%5D?q=1&amp;page=2"
    ) == ["item_id", "page", "q", "sku", "slug"]


def test_extractor_accepts_wrapped_allow_tokens_and_header_values_alias() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/allow-alias",
                        "attributes": {
                            "headers": [
                                {"name": "Allow", "values": ["<GET>", "{PATCH}"]},
                                {"name": "Location", "values": ["/alias-next"]},
                            ]
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.name == "https://app.test/allow-alias")
    assert endpoint.attributes["methods"] == ["GET", "PATCH"]
    assert ("endpoint", "https://app.test/alias-next") in [e.key for e in obs.entities]


def test_extractor_trims_edge_punctuation_from_methods_and_parameters() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/edge-punctuation",
                        "attributes": {
                            "methods": ["`GET,`", "**POST.**"],
                            "params": ["id;", "`q`."],
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = obs.entities[0]
    assert endpoint.attributes["methods"] == ["GET", "POST"]
    assert endpoint.attributes["params"] == ["id", "q"]


def test_normalizers_unwrap_punctuated_wrappers() -> None:
    from cairn.dispatcher.observer.extractor import normalize_relation_type

    assert normalize_entity_type("`endpoint`.") == "endpoint"
    assert normalize_technique_id("**web/sqli**.") == "web/sqli"
    assert normalize_relation_type("`discovered_from`.") == "discovered_from"
    assert normalize_relation_type("/**Runs On**/") == "runs_on"


def test_output_parser_tolerates_trailing_commas_in_json_strings() -> None:
    raw = 'Final:\\n```json\\n{"accepted": true, "data": {"description": "comma", "values": [1, 2,],},}\\n```'
    assert extract_json_object(raw) == {
        "accepted": True,
        "data": {"description": "comma", "values": [1, 2]},
    }
    assert extract_json_object('{"accepted": true, "note": "a, }", "entities": [],}') == {
        "accepted": True,
        "note": "a, }",
        "entities": [],
    }


def test_extractor_collects_follow_ups_nested_in_technique_results() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "target": "https://app.test/search",
                        "result": "not_vulnerable",
                        "follow_ups": [
                            {"suggestion": "Test the login parameter next"},
                            "Test the login parameter next",
                        ],
                    }
                ],
                "follow_up_suggestions": ["Review session cookies"],
            }
        )
    )
    assert obs.follow_ups == [
        "Test the login parameter next",
        "Review session cookies",
    ]


def test_extractor_trims_nested_wrappers_and_punctuation_from_confidence() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/confidence",
                        "confidence": "**85%**.",
                    },
                    {
                        "type": "host",
                        "name": "10.0.0.9",
                        "confidence": "``.5``.",
                    },
                ],
                "techniques": [],
            }
        )
    )
    by_type = {entity.entity_type: entity for entity in obs.entities}
    assert abs(by_type["endpoint"].confidence - 0.85) < 1e-6
    assert abs(by_type["host"].confidence - 0.5) < 1e-6


def test_extractor_cleans_nested_wrappers_from_results_and_verified_flags() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "credential",
                        "name": "user:pass",
                        "attributes": {"verified": "**`confirmed`**."},
                    }
                ],
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "target": "https://app.test/result-wrappers",
                        "result": "(Vulnerable).",
                    }
                ],
            }
        )
    )
    assert obs.entities[0].attributes["verified"] is True
    assert obs.techniques[0].result == "vulnerable"


def test_extractor_cleans_nested_wrappers_on_header_lookup_and_unknown_keys() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/wrapped-keys",
                        "attributes": {
                            "headers": {
                                "**`Content-Type`**.": "`text/css`",
                                "**Allow**:": "<GET>, POST",
                            },
                            "**Custom Key**.": "value",
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = obs.entities[0]
    assert endpoint.attributes["methods"] == ["GET", "POST"]
    assert endpoint.attributes["Custom Key"] == "value"
    assert any(
        str(key).strip("`*.").lower() == "content-type"
        and value == "`text/css`"
        for key, value in endpoint.attributes["headers"].items()
    )


def test_extractor_cleans_nested_wrappers_on_module_role_and_username() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/meta-wrappers",
                        "attributes": {"module": "**`catalog`**."},
                    },
                    {
                        "type": "credential",
                        "username": "**alice**.",
                        "password": "p.",
                        "role": "(admin).",
                    },
                ],
                "techniques": [],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.entity_type == "endpoint")
    credential = next(e for e in obs.entities if e.entity_type == "credential")
    assert endpoint.attributes["module"] == "catalog"
    assert credential.attributes["username"] == "alice"
    assert credential.attributes["role"] == "admin"
    assert credential.attributes["password"] == "p."
    assert credential.name == "alice:p."


def test_extractor_synthesizes_entity_names_from_nested_metadata_fields() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "credential",
                        "attributes": {
                            "username": "**alice**",
                            "password": "**s3cret**",
                        },
                    },
                    {
                        "type": "service",
                        "attributes": {
                            "host": "<app.test>",
                            "port": 443,
                            "protocol": "https",
                        },
                    },
                ],
                "techniques": [],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert ("credential", "alice:s3cret") in by_key
    assert ("service", "app.test:443/tcp") in by_key


def test_extractor_accepts_singular_entity_relationship_and_followups_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entity": {
                    "type": "endpoint",
                    "name": "https://app.test/alias-entity",
                },
                "relationships": {
                    "from": {"type": "endpoint", "name": "https://app.test/alias-entity"},
                    "to": {"type": "endpoint", "name": "https://app.test/alias-child"},
                    "relation_type": "links_to",
                },
                "followups": ["Check the child endpoint"],
                "techniques": [],
            }
        )
    )
    assert ("endpoint", "https://app.test/alias-entity") in [e.key for e in obs.entities]
    assert obs.relations[0].relation_type == "links_to"
    assert obs.follow_ups == ["Check the child endpoint"]


def test_extractor_tolerates_trailing_commas_in_stringified_nested_json() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": '[{"type": "endpoint", "name": "https://app.test/lenient", "attributes": {"headers": {"Allow": "GET,",},},},]',
                "techniques": [],
            }
        )
    )
    assert obs.entities[0].key == ("endpoint", "https://app.test/lenient")
    assert obs.entities[0].attributes.get("methods") == ["GET"]


def test_extractor_accepts_common_verified_and_login_attribute_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "credential",
                        "name": "alias:user",
                        "attributes": {
                            "login": "<alice>",
                            "isVerified": "confirmed",
                        },
                    },
                    {
                        "type": "credential",
                        "name": "alias:other",
                        "attributes": {"verificationStatus": "unverified"},
                    },
                ],
                "techniques": [],
            }
        )
    )
    attrs = obs.entities[0].attributes
    assert attrs["username"] == "alice"
    assert "login" not in attrs
    assert attrs["verified"] is True
    assert obs.entities[1].attributes["verified"] is False


def test_extractor_splits_method_and_parameter_strings_with_query_and_pipe_separators() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/string-lists",
                        "attributes": {
                            "methods": "GET|POST",
                            "params": "?id=1&page=2|sort=asc",
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attrs = obs.entities[0].attributes
    assert attrs["methods"] == ["GET", "POST"]
    assert attrs["params"] == ["id", "page", "sort"]


def test_innovator_resolves_identity_from_credential_name_username_prefix() -> None:
    credential = _entity("e005", "credential", "alice:secret")
    endpoint = _entity("e001", "endpoint", "https://app.test/prefix-identity")
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "target": "e001",
                        "identity_id": "alice",
                        "result": "vulnerable",
                    }
                ],
            }
        )
    )
    [innovation] = detect_innovations(
        obs, _state(entities=[endpoint, credential])
    ).innovations
    assert innovation.details["identity_id"] == "e005"


def test_normalize_technique_id_accepts_expanded_web_aliases() -> None:
    assert normalize_technique_id("directory traversal") == "web/path_traversal"
    assert normalize_technique_id("web/local-file-inclusion") == "web/path_traversal"
    assert normalize_technique_id("Remote Code Execution") == "web/command_injection"
    assert normalize_technique_id("access_control_bypass") == "web/authz_bypass"


def test_normalize_entity_type_accepts_plural_and_api_endpoint_aliases() -> None:
    assert normalize_entity_type("routes") == "endpoint"
    assert normalize_entity_type("path") == "endpoint"
    assert normalize_entity_type("links") == "endpoint"
    assert normalize_entity_type("api route") == "endpoint"
    assert normalize_entity_type("API Endpoint") == "endpoint"
    assert normalize_entity_type("hostnames") == "host"
    assert normalize_entity_type("fqdns") == "domain"
    assert normalize_entity_type("subdomains") == "domain"
    assert normalize_entity_type("users") == "credential"
    assert normalize_entity_type("accounts") == "credential"


def test_extractor_normalizes_nested_wrappers_and_punctuation_on_content_type() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/content-type-wrappers",
                        "attributes": {
                            "content_type": "**application/json; charset=utf-8**.",
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert (
        obs.entities[0].attributes["content_type"]
        == "application/json; charset=utf-8"
    )


def test_extractor_accepts_additional_method_param_and_role_attribute_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/alias-attrs",
                        "attributes": {
                            "requestMethods": ["GET", "POST"],
                            "queryString": "id=1&page=2",
                        },
                    },
                    {
                        "type": "credential",
                        "name": "alias:role",
                        "attributes": {"privilege": "(admin)."},
                    },
                ],
                "techniques": [],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.entity_type == "endpoint")
    credential = next(e for e in obs.entities if e.entity_type == "credential")
    assert endpoint.attributes["methods"] == ["GET", "POST"]
    assert endpoint.attributes["params"] == ["id", "page"]
    assert credential.attributes["role"] == "admin"


def test_extractor_maps_word_and_numeric_result_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "target": "e001",
                        "result": "true",
                    },
                    {
                        "technique": "web/xss",
                        "target": "e001",
                        "result": "0",
                    },
                    {
                        "technique": "web/ssrf",
                        "target": "e001",
                        "result": "yes",
                    },
                ],
            }
        )
    )
    assert [item.result for item in obs.techniques] == [
        "vulnerable",
        "not_vulnerable",
        "vulnerable",
    ]


def test_extractor_strips_bom_from_nested_tokens_and_wrappers() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "\ufeff`https://app.test/bom-token`",
                        "attributes": {
                            "headers": {"\ufeffAllow": "GET"},
                            "params": ["\ufeff`id`"],
                        },
                    }
                ],
                "techniques_applied": [
                    {
                        "technique": "\ufeff**web/sqli**",
                        "target": "https://app.test/bom-token",
                        "result": "\ufeffvulnerable",
                    }
                ],
            }
        )
    )
    endpoint = obs.entities[0]
    assert endpoint.name == "https://app.test/bom-token"
    assert endpoint.attributes["methods"] == ["GET"]
    assert endpoint.attributes["params"] == ["id"]
    assert obs.techniques[0].technique == "web/sqli"
    assert obs.techniques[0].result == "vulnerable"


def test_normalize_technique_id_accepts_common_discovery_and_auth_aliases() -> None:
    assert normalize_technique_id("idor") == "web/authz_bypass"
    assert normalize_technique_id("weak credentials") == "auth/default_credentials"
    assert normalize_technique_id("directory enumeration") == "web/content_discovery"
    assert normalize_technique_id("credential stuffing") == "auth/credential_reuse"
    assert normalize_technique_id("CVE check") == "vuln/known_cve"
    assert normalize_technique_id("banner grabbing") == "recon/service_version"


def test_extractor_creates_credentials_from_basic_authorization_headers() -> None:
    import base64

    token = base64.b64encode(b"alice:s3cret").decode("ascii")
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/basic-auth",
                        "attributes": {
                            "headers": {
                                "Authorization": f"**Basic {token}**.",
                                "Proxy-Authorization": "Bearer not-basic",
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    credential = by_key[("credential", "alice:s3cret")]
    assert credential.attributes["username"] == "alice"
    assert credential.attributes["password"] == "s3cret"
    assert any(
        relation.source == ("credential", "alice:s3cret")
        and relation.target == ("endpoint", "https://app.test/basic-auth")
        and relation.relation_type == "found_on"
        for relation in obs.relations
    )


def test_extractor_creates_credentials_from_endpoint_url_userinfo() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://alice:s3cret@app.test/embedded-auth",
                    }
                ],
                "techniques": [],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert ("credential", "alice:s3cret") in by_key
    assert by_key[("credential", "alice:s3cret")].attributes["username"] == "alice"
    assert any(
        relation.source == ("credential", "alice:s3cret")
        and relation.target == ("endpoint", "https://alice:s3cret@app.test/embedded-auth")
        and relation.relation_type == "found_on"
        for relation in obs.relations
    )


def test_extractor_uses_request_metadata_for_methods_and_basic_credentials() -> None:
    import base64

    token = base64.b64encode(b"bob:hunter2").decode("ascii")
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/request-metadata",
                        "attributes": {
                            "request": {
                                "httpMethod": "PATCH",
                                "headers": {"Authorization": f"Basic {token}"},
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.entity_type == "endpoint")
    assert endpoint.attributes["methods"] == ["PATCH"]
    assert any(e.key == ("credential", "bob:hunter2") for e in obs.entities)


def test_extractor_extracts_parameters_from_nested_request_metadata() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/request-params",
                        "attributes": {
                            "request": {
                                "url": "https://app.test/request-params?q=1",
                                "query": {"filter": "name", "page": 2},
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.entity_type == "endpoint")
    assert endpoint.attributes["params"] == ["filter", "page", "q"]


def test_extractor_extracts_parameters_from_request_body_metadata() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/request-body-params",
                        "attributes": {
                            "request": {
                                "json": {"username": "alice", "role": "admin"},
                                "form": "remember=1&next=%2Fhome",
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.entity_type == "endpoint")
    assert endpoint.attributes["params"] == ["next", "remember", "role", "username"]


def test_extractor_preserves_plain_secret_punctuation_but_unwraps_wrapped_secrets() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "credential",
                        "name": "plain:secret",
                        "attributes": {"password": "secret."},
                    },
                    {
                        "type": "credential",
                        "name": "wrapped:secret",
                        "attributes": {"password": "**`secret`**."},
                    },
                ],
                "techniques": [],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert by_key[("credential", "plain:secret")].attributes["password"] == "secret."
    assert by_key[("credential", "wrapped:secret")].attributes["password"] == "secret"


def test_strip_markdown_wrappers_unwraps_with_trailing_punctuation_but_preserves_plain_text() -> None:
    from cairn.dispatcher.observer.extractor import strip_markdown_wrappers

    assert strip_markdown_wrappers("**`user:pass`**.") == "user:pass"
    assert strip_markdown_wrappers("user:pass.") == "user:pass."
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "credential", "name": "**`user:pass`**."},
                    {"type": "credential", "name": "plain:pass."},
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.name for entity in obs.entities] == ["user:pass", "plain:pass."]


def test_extractor_maps_confidence_words_to_scores() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "host", "name": "10.0.0.1", "confidence": "High."},
                    {"type": "host", "name": "10.0.0.2", "confidence": "moderate"},
                    {"type": "host", "name": "10.0.0.3", "confidence": "**low**"},
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.confidence for entity in obs.entities] == [1.0, 0.7, 0.4]


def test_extractor_strips_bom_from_header_values() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/bom-header-value",
                        "attributes": {
                            "headers": {
                                "X-Test": "\ufeffvalue",
                                "Location": "\ufeff/path",
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = obs.entities[0]
    assert endpoint.attributes["headers"]["X-Test"] == "value"
    assert endpoint.attributes["headers"]["Location"] == "/path"


def test_extractor_extracts_parameters_from_route_template_metadata() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/users",
                        "attributes": {
                            "pathTemplate": "/users/{user_id}/posts/<int:post_id>",
                            "route": "/items/:item_id",
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = obs.entities[0]
    assert endpoint.attributes["params"] == ["item_id", "post_id", "user_id"]


def test_normalize_endpoint_url_trims_trailing_dot_host_with_empty_port() -> None:
    from cairn.dispatcher.observer.extractor import normalize_endpoint_url

    assert (
        normalize_endpoint_url("https://Example.Test.:/path")
        == "https://example.test/path"
    )


def test_confidence_word_variants_and_synonyms_map_consistently() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {"type": "host", "name": "10.0.0.31", "confidence": "very-high"},
                    {"type": "host", "name": "10.0.0.32", "confidence": "likely"},
                    {"type": "host", "name": "10.0.0.33", "confidence": "possible"},
                    {"type": "host", "name": "10.0.0.34", "confidence": "unlikely"},
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.confidence for entity in obs.entities] == [1.0, 0.9, 0.7, 0.4]


def test_extractor_infers_methods_from_request_line_metadata() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/request-line",
                        "attributes": {
                            "requestLine": "POST /api/users HTTP/1.1",
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert obs.entities[0].attributes["methods"] == ["POST"]


def test_extractor_infers_methods_from_method_override_headers() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/method-override",
                        "attributes": {
                            "headers": {
                                "X-HTTP-Method-Override": "PATCH",
                                "X-HTTP-Method": "DELETE",
                            },
                            "response": {"headers": {"X-Method-Override": "PUT"}},
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert obs.entities[0].attributes["methods"] == ["DELETE", "PATCH", "PUT"]


def test_extractor_ignores_malformed_json_request_parameter_values() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/malformed-request-params",
                        "attributes": {"request": {"query": "[not json"}},
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert "params" not in obs.entities[0].attributes


def test_extractor_decodes_urlsafe_and_whitespace_wrapped_basic_tokens() -> None:
    import base64

    standard = base64.b64encode(b"alice:???").decode("ascii")
    urlsafe = standard.replace("+", "-").replace("/", "_")
    assert urlsafe != standard
    wrapped = urlsafe[:4] + "\n" + urlsafe[4:]
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/urlsafe-basic",
                        "attributes": {
                            "headers": {"Authorization": f"Basic {wrapped}"}
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert any(e.key == ("credential", "alice:???") for e in obs.entities)


def test_extractor_uses_summary_and_details_description_aliases_with_bom() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "summary": "\ufeffsummary description",
                "techniques": [],
            }
        )
    )
    assert obs.description == "summary description"
    fact_obs = extract_observation(
        json.dumps(
            {
                "fact": {"details": "\ufefffact details"},
                "entities": [],
            }
        )
    )
    assert fact_obs.description == "fact details"


def test_extractor_strips_bom_from_follow_up_suggestions() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques": [],
                "follow_up_suggestions": ["\ufeffNext check admin", "  second  "],
            }
        )
    )
    assert obs.follow_ups == ["Next check admin", "second"]


def test_extractor_synthesizes_service_and_served_by_for_explicit_port_endpoint() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "http://app.test:8080/api/users",
                        "attributes": {},
                    }
                ],
            }
        )
    )
    keys = {entity.key for entity in obs.entities}
    assert ("service", "app.test:8080/tcp") in keys
    assert any(
        relation.source == ("endpoint", "http://app.test:8080/api/users")
        and relation.target == ("service", "app.test:8080/tcp")
        and relation.relation_type == "served_by"
        for relation in obs.relations
    )


def test_extractor_discovers_soap_and_wadl_resource_endpoints() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/service.wsdl",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<wsdl:definitions>"
                                    "<soap:address location='https://app.test/ws?wsdl=1'/>"
                                    "<resource href='/api/soap'/>"
                                    "<xsd:import schemaLocation='/schemas/service.xsd'/>"
                                    "</wsdl:definitions>"
                                )
                            }
                        },
                    }
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert by_key[("endpoint", "https://app.test/ws")].attributes["params"] == [
        "wsdl"
    ]
    assert ("endpoint", "https://app.test/api/soap") in by_key
    assert ("endpoint", "https://app.test/schemas/service.xsd") in by_key


def test_extractor_discovers_namespaced_sitemap_loc_endpoints() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/sitemap.xml",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<urlset xmlns:image='http://www.google.com/schemas/sitemap-image/1.1'>"
                                    "<url><loc>https://app.test/page</loc>"
                                    "<image:loc>https://app.test/image.png</image:loc>"
                                    "<video:content_loc><![CDATA[https://app.test/videos/clip.mp4]]></video:content_loc>"
                                    "<video:thumbnail_loc>https://app.test/thumbs/clip.jpg</video:thumbnail_loc>"
                                    "</url></urlset>"
                                    "<rss><channel><link>/feed?lang=en</link></channel></rss>"
                                )
                            }
                        },
                    }
                ],
            }
        )
    )
    keys = {entity.key for entity in obs.entities}
    assert ("endpoint", "https://app.test/page") in keys
    assert ("endpoint", "https://app.test/image.png") in keys
    assert ("endpoint", "https://app.test/videos/clip.mp4") in keys
    assert ("endpoint", "https://app.test/thumbs/clip.jpg") in keys
    assert ("endpoint", "https://app.test/feed") in keys


def test_extractor_discovers_endpoints_from_media_and_button_html_attributes() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/page",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<button formaction='/submit' formmethod='post'>Go</button>"
                                    "<img src='/asset/pixel.png'>"
                                    "<video src='/media/clip.mp4' poster='/media/poster.jpg'></video>"
                                    "<blockquote cite='/quote'></blockquote>"
                                    "<a href='/go' ping='/track1 /track2'>Go</a>"
                                    "<svg><use href='/icons.svg#a'></use></svg>"
                                    "<img data-src='/img/lazy.png'>"
                                    "<div data-url='/widget'></div>"
                                )
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert by_key[("endpoint", "https://app.test/submit")].attributes["methods"] == [
        "POST"
    ]
    for path in (
        "https://app.test/asset/pixel.png",
        "https://app.test/media/clip.mp4",
        "https://app.test/media/poster.jpg",
        "https://app.test/quote",
        "https://app.test/track1",
        "https://app.test/track2",
        "https://app.test/icons.svg",
        "https://app.test/img/lazy.png",
        "https://app.test/widget",
    ):
        assert ("endpoint", path) in by_key


def test_extractor_discovers_srcset_and_css_url_endpoints() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/page",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<img srcset='data:image/png;base64,AAAA 1x, /img/small.png 1x, /img/large.png 2x'>"
                                    "<input type='image' src='/img/button.png'>"
                                    "<input type='image' src='/img/submit-btn.png' formaction='/img-submit'>"
                                    "<svg><a xlink:href='/svg-link'><text>x</text></a></svg>"
                                    "<svg><script href='/svg-script.js'></script></svg>"
                                    "<style>@import '/theme.css'; body { background: url('/bg.png'); "
                                    "background-image: image-set('/img/set.png' 1x, "
                                    "/img/unquoted.png 2x); }</style>"
                                )
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    keys = {entity.key for entity in obs.entities}
    assert not any(name.endswith("/AAAA") for _, name in keys)
    for path in (
        "https://app.test/img/small.png",
        "https://app.test/img/large.png",
        "https://app.test/img/button.png",
        "https://app.test/img/submit-btn.png",
        "https://app.test/img-submit",
        "https://app.test/svg-link",
        "https://app.test/svg-script.js",
        "https://app.test/theme.css",
        "https://app.test/bg.png",
        "https://app.test/img/set.png",
        "https://app.test/img/unquoted.png",
    ):
        assert ("endpoint", path) in keys


def test_extractor_discovers_surface_and_links_inside_iframe_srcdoc() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/page",
                        "attributes": {
                            "response": {
                                "body": (
                                    '<iframe srcdoc="&lt;form method=\'post\' action=\'/inner\'&gt;'
                                    '&lt;input name=\'field\'&gt;&lt;/form&gt;'
                                    '&lt;a href=\'/inner-link\'&gt;x&lt;/a&gt;"></iframe>'
                                )
                            }
                        },
                    }
                ],
            }
        )
    )
    keys = {entity.key for entity in obs.entities}
    assert ("endpoint", "https://app.test/inner") in keys
    assert ("endpoint", "https://app.test/inner-link") in keys
    page = next(e for e in obs.entities if e.key == ("endpoint", "https://app.test/page"))
    assert "field" in page.attributes["params"]
    assert "POST" in page.attributes["methods"]


def test_extractor_discovers_endpoints_from_meta_location_and_canonical_urls() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/page",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<meta http-equiv='location' content='/moved'>"
                                    "<meta http-equiv='Redirect' content='url=/redirected'>"
                                    "<meta property='og:url' content='https://app.test/og-page'>"
                                    "<meta property='og:image' content='/img/og.png'>"
                                    "<meta property='og:video' content='/media/og-video.mp4'>"
                                    "<meta name='msapplication-config' content='/browserconfig.xml'>"
                                    "<meta http-equiv='Content-Security-Policy' "
                                    "content=\"default-src 'self'; script-src /meta/app.js "
                                    "https://app.test/csp-api https://cdn.test/lib.js\">"
                                )
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    keys = {entity.key for entity in obs.entities}
    assert ("endpoint", "https://app.test/moved") in keys
    assert ("endpoint", "https://app.test/redirected") in keys
    assert ("endpoint", "https://app.test/og-page") in keys
    assert ("endpoint", "https://app.test/img/og.png") in keys
    assert ("endpoint", "https://app.test/media/og-video.mp4") in keys
    assert ("endpoint", "https://app.test/browserconfig.xml") in keys
    assert ("endpoint", "https://app.test/meta/app.js") in keys
    assert ("endpoint", "https://app.test/csp-api") in keys
    assert not any("cdn.test" in name for _, name in keys)


def test_extractor_extracts_form_methods_and_parameters_from_html_bodies() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/login-page",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<form method='post'>"
                                    "<input name=\"username\" data-name='ignored'>"
                                    "<textarea name='password'></textarea>"
                                    "</form>"
                                    "<form action='/search'><input name=q></form>"
                                )
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attrs = obs.entities[0].attributes
    assert attrs["methods"] == ["GET", "POST"]
    assert attrs["params"] == ["password", "q", "username"]


def test_extractor_discovers_htmx_request_endpoints_and_methods() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/page",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<button hx-post='/api/click?mode=fast'>Go</button>"
                                    "<div data-hx-delete='/api/item/1'></div>"
                                )
                            }
                        },
                    }
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert by_key[("endpoint", "https://app.test/api/click")].attributes[
        "methods"
    ] == ["POST"]
    assert by_key[("endpoint", "https://app.test/api/click")].attributes[
        "params"
    ] == ["mode"]
    assert by_key[("endpoint", "https://app.test/api/item/1")].attributes[
        "methods"
    ] == ["DELETE"]


def test_extractor_discovers_action_from_unclosed_form_markup() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/page",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<form method='post' action='/unclosed'>"
                                    "<input name='field'>"
                                )
                            }
                        },
                    }
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert by_key[("endpoint", "https://app.test/unclosed")].attributes[
        "methods"
    ] == ["POST"]


def test_extractor_extracts_prefilled_html_login_form_credentials() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/login",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<form method='post' action='/login'>"
                                    "<input name='username' value='alice'>"
                                    "<input type='password' name='password' value='s3cret'>"
                                    "</form>"
                                    "<form method='post' action='/login'>"
                                    "<input type='email' name='identifier' autocomplete='username' value='bob'>"
                                    "<input type='password' name='secret' value='pw'>"
                                    "</form>"
                                )
                            }
                        },
                    }
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    credential = by_key[("credential", "alice:s3cret")]
    assert credential.attributes["username"] == "alice"
    assert credential.attributes["password"] == "s3cret"
    bob_credential = by_key[("credential", "bob:pw")]
    assert bob_credential.attributes["password"] == "pw"
    assert any(
        relation.source == ("credential", "alice:s3cret")
        and relation.target == ("endpoint", "https://app.test/login")
        and relation.relation_type == "found_on"
        for relation in obs.relations
    )


def test_extractor_reads_button_formmethod_and_name_from_html() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/page",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<form action='/submit' method='get'>"
                                    "<button name='commit' formmethod='patch'>Save</button>"
                                    "<input type='submit' name='preview' formmethod='post'>"
                                    "</form>"
                                    "<form data-method='delete' action='/form-del'></form>"
                                    "<button data-method='put' formaction='/data-action'>Run</button>"
                                )
                            }
                        },
                    }
                ],
            }
        )
    )
    page = next(e for e in obs.entities if e.key == ("endpoint", "https://app.test/page"))
    assert set(page.attributes["methods"]) >= {"DELETE", "GET", "PATCH", "POST", "PUT"}
    assert set(page.attributes["params"]) >= {"commit", "preview"}
    form_del = next(
        e for e in obs.entities if e.key == ("endpoint", "https://app.test/form-del")
    )
    assert form_del.attributes["methods"] == ["DELETE"]
    data_action = next(
        e
        for e in obs.entities
        if e.key == ("endpoint", "https://app.test/data-action")
    )
    assert data_action.attributes["methods"] == ["PUT"]
    submit = next(
        e for e in obs.entities if e.key == ("endpoint", "https://app.test/submit")
    )
    assert "GET" in submit.attributes["methods"]


def test_extractor_button_formaction_inherits_enclosing_form_method() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/page",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<form method='post' action='/search'>"
                                    "<input name='q'>"
                                    "<button formaction='/advanced'>Go</button>"
                                    "</form>"
                                )
                            }
                        },
                    }
                ],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert by_key[("endpoint", "https://app.test/advanced")].attributes[
        "methods"
    ] == ["POST"]


def test_extractor_discovers_endpoints_and_form_details_from_html_bodies() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/page",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<a href='/next?page=2'>Next</a>"
                                    "<a data-method='delete' href='/item/1'>Delete</a>"
                                    "<a href='https://other.test/ext'>External</a>"
                                    "<form method='post' action='/login'>"
                                    "<input name='user'><input name='_method' value='PATCH'>"
                                    "</form>"
                                    "<script src='/app.js'></script>"
                                    "<meta http-equiv='refresh' content='0; url=/refreshed'>"
                                    "<!-- <form method='post' action='/ignored'><input name='hidden'></form> -->"
                                    "<urlset><url><loc>https://app.test/sitemap-entry</loc></url></urlset>"
                                    "<embed src='/widget'><object data='/document.pdf'></object>"
                                )
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert ("endpoint", "https://app.test/next") in by_key
    assert by_key[("endpoint", "https://app.test/next")].attributes["params"] == [
        "page"
    ]
    assert ("endpoint", "https://app.test/login") in by_key
    assert ("endpoint", "https://app.test/app.js") in by_key
    assert ("endpoint", "https://app.test/refreshed") in by_key
    assert by_key[("endpoint", "https://app.test/item/1")].attributes["methods"] == [
        "DELETE"
    ]
    assert ("endpoint", "https://app.test/ignored") not in by_key
    assert ("endpoint", "https://other.test/ext") not in by_key
    login = by_key[("endpoint", "https://app.test/login")]
    assert login.attributes["methods"] == ["PATCH", "POST"]
    assert login.attributes["params"] == ["user"]
    assert any(
        rel.source == ("endpoint", "https://app.test/login")
        and rel.target == ("endpoint", "https://app.test/page")
        and rel.relation_type == "discovered_from"
        for rel in obs.relations
    )


def test_extractor_synthesizes_service_names_from_wrapped_host_port_metadata() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "service",
                        "host": "**app.test**.",
                        "port": "(443).",
                        "protocol": "**HTTPS**.",
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.key for entity in obs.entities] == [
        ("service", "app.test:443/tcp")
    ]


def test_extractor_reads_html_surface_from_body_text_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/body-text-alias",
                        "attributes": {
                            "response": {
                                "bodyText": "<form method='post'><input name='token'></form>"
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attrs = obs.entities[0].attributes
    assert attrs["methods"] == ["POST"]
    assert attrs["params"] == ["token"]


def test_identifier_normalizers_unwrap_bracket_and_brace_wrappers() -> None:
    from cairn.dispatcher.observer.extractor import normalize_relation_type

    assert normalize_entity_type("[endpoint]") == "endpoint"
    assert normalize_technique_id("{web/sqli}") == "web/sqli"
    assert normalize_relation_type("[discovered from]") == "discovered_from"


def test_confidence_percent_with_wrappers_around_number_only() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "host",
                        "name": "10.0.0.51",
                        "confidence": "**85**%.",
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert abs(obs.entities[0].confidence - 0.85) < 1e-6


def test_output_parser_tolerates_raw_control_newlines_inside_json_strings() -> None:
    raw = '{"accepted": true, "data": {"description": "line1\nline2", "techniques": []}}'
    assert extract_json_object(raw) == {
        "accepted": True,
        "data": {"description": "line1\nline2", "techniques": []},
    }


def test_output_parser_tolerates_json_comments_outside_strings() -> None:
    raw = (
        '// probe output\n'
        '{"accepted": true, /* inline */ "data": {'
        '"description": "see https://app.test/path", "techniques": [],},}'
    )
    assert extract_json_object(raw) == {
        "accepted": True,
        "data": {
            "description": "see https://app.test/path",
            "techniques": [],
        },
    }


def test_static_asset_detection_supports_extended_style_image_and_script_types() -> None:
    from cairn.dispatcher.observer.extractor import is_static_asset

    assert is_static_asset("https://app.test/styles.scss")
    assert is_static_asset("https://app.test/photo.jxl")
    assert is_static_asset(
        "https://app.test/handler", {"content_type": "application/ecmascript"}
    )
    assert is_static_asset(
        "https://app.test/font", {"content_type": "application/vnd.ms-opentype"}
    )


def test_extractor_cleans_edge_punctuation_from_technique_target_ids() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "techniques_applied": [
                    {
                        "technique": "web/sqli",
                        "target": "https://app.test/target.",
                        "result": "not_vulnerable",
                    },
                    {
                        "technique": "web/xss",
                        "target": {"id": "(e007)."},
                        "result": "not_vulnerable",
                    },
                ],
            }
        )
    )
    assert obs.techniques[0].target_id == "https://app.test/target"
    assert obs.techniques[1].target_id == "e007"


def test_extractor_accepts_singularish_typed_entity_group_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "routes": ["/api/routes"],
                "hostnames": ["10.0.0.70"],
                "fqdns": ["app.example.test"],
                "subdomains": ["shop.app.example.test"],
                "accounts": [{"username": "alice", "password": "pw"}],
                "techniques": [],
            }
        )
    )
    keys = {entity.key for entity in obs.entities}
    assert ("endpoint", "/api/routes") in keys
    assert ("host", "10.0.0.70") in keys
    assert ("domain", "app.example.test") in keys
    assert ("domain", "shop.app.example.test") in keys
    assert ("credential", "alice:pw") in keys


def test_extractor_resolves_html_relative_links_against_base_href() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/page",
                        "attributes": {
                            "response": {
                                "body": (
                                    "<base href='/app/'>"
                                    "<a href='next'>Next</a>"
                                    "<form action='login' method='post'>"
                                    "<input name='user'></form>"
                                )
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert ("endpoint", "https://app.test/app/next") in by_key
    assert ("endpoint", "https://app.test/app/login") in by_key


def test_extractor_creates_credentials_from_structured_auth_metadata() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/structured-auth",
                        "attributes": {
                            "request": {
                                "auth": {
                                    "username": "**bob**.",
                                    "password": "`s3cret`.",
                                }
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    by_key = {entity.key: entity for entity in obs.entities}
    assert ("credential", "bob:s3cret") in by_key
    assert any(
        relation.source == ("credential", "bob:s3cret")
        and relation.target == ("endpoint", "https://app.test/structured-auth")
        and relation.relation_type == "found_on"
        for relation in obs.relations
    )


def test_extractor_parses_json_stringified_nested_request_auth_and_response_markup() -> None:
    from cairn.dispatcher.observer.extractor import is_static_asset

    auth_json = json.dumps({"auth": {"username": "dana", "password": "pw"}})
    nested_response = json.dumps(
        {
            "body": "<form method='post'><input name='token'></form>",
            "headers": {"Content-Type": "application/javascript"},
        }
    )
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/nested-json-meta",
                        "attributes": {
                            "request": auth_json,
                            "response": {"response": nested_response},
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.entity_type == "endpoint")
    assert any(e.key == ("credential", "dana:pw") for e in obs.entities)
    assert endpoint.attributes["methods"] == ["POST"]
    assert endpoint.attributes["params"] == ["token"]
    assert is_static_asset(endpoint.name, endpoint.attributes)


def test_extractor_accepts_descriptor_mappings_for_methods_and_parameters() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/descriptor-lists",
                        "attributes": {
                            "methods": [{"method": "POST"}],
                            "params": [
                                {"name": "id", "in": "query"},
                                {"name": "filter[name]"},
                            ],
                            "request": {
                                "query": [{"name": "page", "in": "query"}]
                            },
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attrs = obs.entities[0].attributes
    assert attrs["methods"] == ["POST"]
    assert attrs["params"] == ["filter[name]", "id", "page"]


def test_extractor_drops_http_methods_with_embedded_whitespace() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/bad-methods",
                        "attributes": {"methods": ["GET", "BAD METHOD", "POST"]},
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert obs.entities[0].attributes["methods"] == ["GET", "POST"]


def test_extractor_discovers_paths_from_robots_txt_body() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/robots.txt",
                        "attributes": {
                            "response": {
                                "body": (
                                    "User-agent: *\n"
                                    "Disallow: /secret\n"
                                    "Allow: /public\n"
                                    "Disallow: /*.json\n"
                                    "Sitemap: https://app.test/sitemap.xml\n"
                                )
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    keys = {entity.key for entity in obs.entities}
    assert ("endpoint", "https://app.test/secret") in keys
    assert ("endpoint", "https://app.test/public") in keys
    assert ("endpoint", "https://app.test/sitemap.xml") in keys
    assert not any("*.json" in name for _, name in keys)


def test_extractor_reads_html_surface_from_data_and_payload_markup_fields() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/data-markup",
                        "attributes": {
                            "response": {
                                "data": "<form method='post'><input name='id'></form>",
                                "payload": "<a href='/next-data'>Next</a>",
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attrs = obs.entities[0].attributes
    assert attrs["methods"] == ["POST"]
    assert attrs["params"] == ["id"]
    assert ("endpoint", "https://app.test/next-data") in {
        e.key for e in obs.entities
    }


def test_extractor_recurses_data_and_payload_wrappers_for_headers_markup_and_auth() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/data-wrapper",
                        "attributes": {
                            "response": {
                                "payload": {
                                    "headers": {"Location": "/from-payload"},
                                    "html": "<form method='post'><input name='token'></form>",
                                    "auth": {"username": "eve", "password": "pw"},
                                }
                            },
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.entity_type == "endpoint")
    assert endpoint.attributes["methods"] == ["POST"]
    assert endpoint.attributes["params"] == ["token"]
    assert ("endpoint", "https://app.test/from-payload") in {
        e.key for e in obs.entities
    }
    assert any(e.key == ("credential", "eve:pw") for e in obs.entities)


def test_extractor_maps_scheme_protocol_with_version_suffix_to_tcp() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "service",
                        "host": "app.test",
                        "port": 443,
                        "protocol": "HTTP/2",
                    }
                ],
                "techniques": [],
            }
        )
    )
    assert [entity.key for entity in obs.entities] == [("service", "app.test:443/tcp")]


def test_extractor_accepts_module_and_argument_attribute_aliases() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/module-alias",
                        "attributes": {
                            "component": "**catalog**.",
                            "arguments": ["id", "q"],
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    attrs = obs.entities[0].attributes
    assert attrs["module"] == "catalog"
    assert attrs["params"] == ["id", "q"]


def test_extractor_handles_greater_than_inside_quoted_html_attributes() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/quoted-gt",
                        "attributes": {
                            "response": {
                                "body": (
                                    '<form title="a > b" method="post" action="/quoted-action">'
                                    '<input title="x > y" name="field"></form>'
                                    '<a title="p > q" href="/quoted-link">Next</a>'
                                )
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    endpoint = next(e for e in obs.entities if e.entity_type == "endpoint")
    assert endpoint.attributes["methods"] == ["POST"]
    assert endpoint.attributes["params"] == ["field"]
    keys = {e.key for e in obs.entities}
    assert ("endpoint", "https://app.test/quoted-action") in keys
    assert ("endpoint", "https://app.test/quoted-link") in keys


def test_extractor_uses_static_prefix_from_wildcard_robots_rules() -> None:
    obs = extract_observation(
        json.dumps(
            {
                "description": "d",
                "entities": [
                    {
                        "type": "endpoint",
                        "name": "https://app.test/robots.txt",
                        "attributes": {
                            "response": {
                                "body": (
                                    "Disallow: /admin/*\n"
                                    "Disallow: /*.json\n"
                                )
                            }
                        },
                    }
                ],
                "techniques": [],
            }
        )
    )
    keys = {entity.key for entity in obs.entities}
    assert any(
        entity_type == "endpoint" and name.rstrip("/") == "https://app.test/admin"
        for entity_type, name in keys
    )
    assert not any("*.json" in name for _, name in keys)


def test_extractor_preserves_evidence_conditions_and_verification() -> None:
    raw = _wrapped(
        description="SQLi confirmed",
        techniques_applied=[
            {
                "target": "e001",
                "technique": "web/sqli",
                "result": "vulnerable",
                "details": "boolean payload confirmed",
                "verified": True,
                "scope_conditions": {"identity": "alice", "method": "GET"},
                "request": {"method": "GET", "url": "https://app.test/item?id=1"},
                "response": {"status": 200, "body": "sql error"},
            }
        ],
        entities=[],
        relations=[],
    )
    observation = extract_observation(raw)
    result = observation.techniques[0]
    assert result.verification == "verified"
    assert result.scope_conditions == {"identity": "alice", "method": "GET"}
    assert len(observation.evidence) == 1
    evidence = observation.evidence[0]
    assert evidence.technique == "web/sqli"
    assert evidence.target_entity_id == "e001"
    assert evidence.request["method"] == "GET"
    assert evidence.response["status"] == 200


def test_processor_stores_evidence_and_updates_posterior_coverage(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    endpoint, _ = client.upsert_entity(
        pid,
        "endpoint",
        "https://app.test/evidence-items",
        {"methods": ["GET"], "params": ["id"]},
    )
    raw = _wrapped(
        description="Confirmed SQL injection with evidence.",
        techniques_applied=[
            {
                "target": endpoint.id,
                "technique": "web/sqli",
                "identity_id": "anonymous",
                "http_method": "GET",
                "parameter": "id",
                "result": "vulnerable",
                "details": "boolean and time payloads",
                "verified": True,
                "scope_conditions": {"identity": "anonymous", "method": "GET"},
                "request": {"method": "GET", "url": "https://app.test/evidence-items?id=1"},
                "response": {"status": 200, "body": "SQL syntax error"},
                "evidence": [
                    {
                        "request": {"method": "GET", "url": "https://app.test/evidence-items?id=1"},
                        "response": {"status": 200, "body": "SQL syntax error"},
                        "summary": "syntax error payload",
                        "tool": "http",
                    }
                ],
            }
        ],
        entities=[],
        relations=[],
    )
    process_worker_output(
        client,
        pid,
        "w1",
        raw,
        intent_id="i001",
        fact_id="f001",
        default_target_id=endpoint.id,
    )
    state = client.get_system_state(pid)
    cell = next(
        cell
        for cell in state.coverage
        if cell.target_entity_id == endpoint.id and cell.technique == "web/sqli"
    )
    assert cell.status == "vulnerable"
    assert cell.verification == "verified"
    assert cell.evidence_ids
    assert cell.scope_conditions == {"identity": "anonymous", "method": "GET"}
    assert cell.confidence == pytest.approx(0.85)
    evidence = client.list_evidence(pid, target_entity_id=endpoint.id, technique="web/sqli")
    assert evidence
    assert evidence[0].request["method"] == "GET"
    assert evidence[0].response["status"] == 200


def test_content_discovery_vulnerable_claim_is_downgraded_to_coverage(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    endpoint, _ = client.upsert_entity(
        pid, "endpoint", "https://app.test/discovery-claim", {"methods": ["GET"]}
    )
    raw = _wrapped(
        description="Found reachable paths",
        techniques_applied=[
            {
                "target": endpoint.id,
                "technique": "web/content_discovery",
                "identity_id": "anonymous",
                "result": "vulnerable",
                "details": "Discovered reachable linked pages",
            }
        ],
        entities=[],
        relations=[],
    )
    process_worker_output(
        client,
        pid,
        "w1",
        raw,
        intent_id="i001",
        fact_id="f001",
        default_target_id=endpoint.id,
        default_identity_id="anonymous",
    )
    state = client.get_system_state(pid)
    cell = next(
        cell
        for cell in state.coverage
        if cell.target_entity_id == endpoint.id
        and cell.technique == "web/content_discovery"
    )
    assert cell.status == "not_vulnerable"
    assert cell.verification == "unverified"


def test_verified_contradiction_downgrades_previous_vulnerability(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    endpoint, _ = client.upsert_entity(
        pid, "endpoint", "https://app.test/contradict", {"methods": ["GET"]}
    )
    first = _wrapped(
        description="Claimed XSS",
        techniques_applied=[
            {
                "target": endpoint.id,
                "technique": "web/xss",
                "identity_id": "anonymous",
                "http_method": "GET",
                "parameter": "q",
                "result": "vulnerable",
                "details": "reflection seen",
            }
        ],
        entities=[],
        relations=[],
    )
    process_worker_output(
        client,
        pid,
        "w1",
        first,
        intent_id="i001",
        fact_id="f001",
        default_target_id=endpoint.id,
    )
    profile = {
        "request": {"method": "GET", "url": "https://app.test/contradict?q=%3Cscript%3E"},
        "response": {"status": 200, "body": "escaped"},
        "summary": "no reflection",
    }
    second = _wrapped(
        description="Independent verification contradicted the claim",
        techniques_applied=[
            {
                "target": endpoint.id,
                "technique": "web/xss",
                "identity_id": "anonymous",
                "http_method": "GET",
                "parameter": "q",
                "result": "not_vulnerable",
                "details": "output escaped on retest",
                "verification": "contradicted",
                "evidence": [profile],
            }
        ],
        entities=[],
        relations=[],
    )
    process_worker_output(
        client,
        pid,
        "w2",
        second,
        intent_id="i002",
        fact_id="f002",
        default_target_id=endpoint.id,
        default_identity_id="anonymous",
        default_http_method="GET",
        default_parameter="q",
    )
    state = client.get_system_state(pid)
    cell = next(
        cell
        for cell in state.coverage
        if cell.target_entity_id == endpoint.id and cell.technique == "web/xss"
    )
    assert cell.status == "not_vulnerable"
    assert cell.verification == "contradicted"
    assert cell.evidence_ids


def test_processor_ingests_bootstrap_structured_claims_and_evidence(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    endpoint, _ = client.upsert_entity(
        pid, "endpoint", "https://app.test/bootstrap-claim", {"methods": ["GET"]}
    )
    raw = _wrapped(
        fact={"description": "Bootstrap confirmed an authorization bypass."},
        complete={"description": "Administrator access demonstrated."},
        techniques_applied=[
            {
                "target": endpoint.id,
                "technique": "web/authz_bypass",
                "identity_id": "anonymous",
                "http_method": "GET",
                "parameter": "",
                "result": "vulnerable",
                "details": "GET /bootstrap-claim returned admin panel anonymously",
                "verified": True,
                "scope_conditions": {"identity": "anonymous", "method": "GET"},
                "evidence": [
                    {
                        "request": {"method": "GET", "url": "https://app.test/bootstrap-claim"},
                        "response": {"status": 200, "body": "admin panel"},
                        "summary": "admin panel exposed",
                        "verdict": "vulnerable",
                        "tool": "http",
                    }
                ],
            }
        ],
        entities=[],
        relations=[],
    )
    process_worker_output(
        client,
        pid,
        "bootstrap-worker",
        raw,
        intent_id="i001",
        fact_id="f001",
        default_target_id=endpoint.id,
    )
    state = client.get_system_state(pid)
    cell = next(
        cell
        for cell in state.coverage
        if cell.target_entity_id == endpoint.id
        and cell.technique == "web/authz_bypass"
    )
    assert cell.status == "vulnerable"
    assert cell.verification == "verified"
    assert cell.evidence_ids
    evidence = client.list_evidence(
        pid, target_entity_id=endpoint.id, technique="web/authz_bypass"
    )
    assert evidence
    assert evidence[0].request["method"] == "GET"
    assert evidence[0].response["status"] == 200


def test_bootstrap_claim_with_url_target_materializes_endpoint_and_verified_coverage(
    live_server,
) -> None:
    client, pid = live_server.client, live_server.project_id
    raw = _wrapped(
        fact={"description": "Confirmed JWKS private key exposure."},
        complete={"description": "Administrator access demonstrated."},
        techniques_applied=[
            {
                "technique": "web/information_disclosure/jwks_private_key_exposure",
                "target": "https://app.test/.well-known/jwks.json",
                "identity_id": "anonymous",
                "http_method": "GET",
                "result": "vulnerable",
                "details": "JWKS exposes RSA private key parameters",
                "verified": True,
                "scope_conditions": {"identity": "anonymous", "method": "GET"},
                "evidence": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://app.test/.well-known/jwks.json",
                        },
                        "response": {"status": 200, "body": "{\"keys\":[{\"d\":\"...\"}]}"},
                        "summary": "private key parameters exposed",
                        "verdict": "vulnerable",
                    }
                ],
            }
        ],
        entities=[],
        relations=[],
    )
    process_worker_output(
        client,
        pid,
        "bootstrap-worker",
        raw,
        intent_id="i001",
        fact_id="f001",
    )
    state = client.get_system_state(pid)
    endpoint = next(
        entity
        for entity in state.entities
        if entity.entity_type == "endpoint"
        and entity.name == "https://app.test/.well-known/jwks.json"
    )
    assert any(
        method in endpoint.attributes.get("methods", []) for method in ("GET",)
    )
    cell = next(
        cell
        for cell in state.coverage
        if cell.target_entity_id == endpoint.id
        and cell.technique == "web/information_disclosure/jwks_private_key_exposure"
    )
    assert cell.status == "vulnerable"
    assert cell.verification == "verified"
    assert cell.evidence_ids


def test_evidence_linkage_matches_request_url_only_to_matching_target(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    ep_one, _ = client.upsert_entity(
        pid, "endpoint", "https://app.test/one", {"methods": ["GET"], "params": ["id"]}
    )
    ep_two, _ = client.upsert_entity(
        pid, "endpoint", "https://app.test/two", {"methods": ["GET"], "params": ["id"]}
    )
    raw = _wrapped(
        description="Two claims with one shared evidence record",
        techniques_applied=[
            {
                "target": ep_one.id,
                "technique": "web/sqli",
                "identity_id": "anonymous",
                "http_method": "GET",
                "parameter": "id",
                "result": "vulnerable",
                "details": "first target confirmed",
                "verified": True,
            },
            {
                "target": ep_two.id,
                "technique": "web/sqli",
                "identity_id": "anonymous",
                "http_method": "GET",
                "parameter": "id",
                "result": "vulnerable",
                "details": "second target claimed",
                "verified": True,
            },
        ],
        evidence=[
            {
                "request": {"method": "GET", "url": "https://app.test/one?id=1"},
                "response": {"status": 200, "body": "first proof"},
                "summary": "proof for first endpoint",
            }
        ],
        entities=[],
        relations=[],
    )
    process_worker_output(client, pid, "w1", raw, intent_id="i001", fact_id="f001")
    state = client.get_system_state(pid)
    by_target = {
        cell.target_entity_id: cell
        for cell in state.coverage
        if cell.technique == "web/sqli"
    }
    assert by_target[ep_one.id].status == "vulnerable"
    assert by_target[ep_two.id].status == "vulnerable"
    assert by_target[ep_one.id].evidence_ids
    assert by_target[ep_two.id].evidence_ids == []
    assert by_target[ep_one.id].verification == "verified"
    evidence = client.list_evidence(pid, target_entity_id=ep_one.id)
    assert evidence and evidence[0].content_hash.startswith("sha256:")
    assert evidence[0].http_method == "GET"


def test_processor_dedupes_identical_evidence_records(live_server) -> None:
    client, pid = live_server.client, live_server.project_id
    endpoint, _ = client.upsert_entity(
        pid, "endpoint", "https://app.test/dedupe-evidence", {"methods": ["GET"]}
    )
    evidence = {
        "request": {"method": "GET", "url": "https://app.test/dedupe-evidence"},
        "response": {"status": 200, "body": "same proof"},
        "summary": "identical evidence",
    }
    raw = _wrapped(
        description="Duplicate evidence should collapse to one artifact.",
        techniques_applied=[
            {
                "target": endpoint.id,
                "technique": "web/sqli",
                "identity_id": "anonymous",
                "http_method": "GET",
                "result": "vulnerable",
                "verified": True,
                "evidence": [dict(evidence)],
            }
        ],
        evidence=[dict(evidence)],
        entities=[],
        relations=[],
    )
    process_worker_output(
        client,
        pid,
        "w1",
        raw,
        intent_id="i001",
        fact_id="f001",
        default_target_id=endpoint.id,
        default_identity_id="anonymous",
        default_http_method="GET",
    )
    artifacts = client.list_evidence(pid, target_entity_id=endpoint.id)
    assert len(artifacts) == 1
    state = client.get_system_state(pid)
    cell = next(
        cell
        for cell in state.coverage
        if cell.target_entity_id == endpoint.id and cell.technique == "web/sqli"
    )
    assert cell.evidence_ids == [artifacts[0].id]
