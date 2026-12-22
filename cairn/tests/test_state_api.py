from __future__ import annotations

import json

from fastapi.testclient import TestClient
import pytest

from cairn.server import db
from cairn.server.app import app


@pytest.fixture
def client(tmp_path, monkeypatch) -> TestClient:
    monkeypatch.setattr(db, "_db_path", None)
    db.configure(tmp_path / "cairn.db")
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def project_id(client: TestClient) -> str:
    response = client.post(
        "/projects", json={"title": "t", "origin": "10.0.0.1", "goal": "find vulns"}
    )
    assert response.status_code == 201
    return response.json()["project"]["id"]


def _entity(client: TestClient, project_id: str, **body) -> dict:
    response = client.post(f"/projects/{project_id}/state/entities", json=body)
    assert response.status_code == 200, response.text
    return response.json()


def test_update_coverage_service_normalizes_target_and_technique(
    client: TestClient, project_id: str
) -> None:
    from cairn.server.db import get_conn
    from cairn.server.state_models import UpdateCoverageRequest
    from cairn.server.state_services import update_coverage

    eid = _entity(client, project_id, entity_type="host", name="10.0.0.1")["entity"]["id"]
    with get_conn() as conn:
        cell = update_coverage(
            conn,
            project_id,
            f" {eid} ",
            " Recon/Port_Scan ",
            UpdateCoverageRequest(status="not_vulnerable"),
        )
    assert cell.target_entity_id == eid
    assert cell.technique == "recon/port_scan"
    with get_conn() as conn:
        with pytest.raises(Exception):
            update_coverage(
                conn,
                project_id,
                eid,
                "   ",
                UpdateCoverageRequest(status="not_vulnerable"),
            )


def test_create_relation_service_normalizes_and_validates_type(
    client: TestClient, project_id: str
) -> None:
    from cairn.server.db import get_conn
    from cairn.server.state_services import create_relation

    a = _entity(client, project_id, entity_type="host", name="10.0.0.1")["entity"]["id"]
    b = _entity(client, project_id, entity_type="service", name="10.0.0.1:443/tcp")["entity"]["id"]
    with get_conn() as conn:
        relation = create_relation(conn, project_id, f" {a} ", f" {b} ", "  Served_By ")
    assert relation.relation_type == "served_by"
    assert relation.from_entity_id == a
    assert relation.to_entity_id == b
    with get_conn() as conn:
        with pytest.raises(Exception):
            create_relation(conn, project_id, a, b, "   ")


def test_upsert_entity_rejects_invalid_network_names(client: TestClient, project_id: str) -> None:
    for bad_name in ("not-a-network", "10.0.0.0/33", "2001:db8::/200"):
        response = client.post(
            f"/projects/{project_id}/state/entities",
            json={"entity_type": "network", "name": bad_name, "attributes": {}},
        )
        assert response.status_code == 422, (bad_name, response.status_code, response.text)


def test_upsert_entity_rejects_blank_trimmed_name(client: TestClient, project_id: str) -> None:
    response = client.post(
        f"/projects/{project_id}/state/entities",
        json={"entity_type": "host", "name": "   ", "attributes": {}},
    )
    assert response.status_code == 422
    created = _entity(client, project_id, entity_type="host", name=" 10.0.0.2 ")
    assert created["entity"]["name"] == "10.0.0.2"


def test_upsert_entity_canonicalizes_domain_and_network_names(client: TestClient, project_id: str) -> None:
    domain = _entity(client, project_id, entity_type="domain", name=" Example.COM. ")["entity"]
    assert domain["name"] == "example.com"
    network = _entity(client, project_id, entity_type="network", name="10.0.0.7/24")["entity"]
    assert network["name"] == "10.0.0.0/24"
    duplicate = _entity(client, project_id, entity_type="network", name="10.0.0.0/24")
    assert duplicate["created"] is False


def test_state_api_normalizes_entity_type_and_coverage_status(client: TestClient, project_id: str) -> None:
    entity = _entity(
        client, project_id, entity_type=" ENDPOINT ", name="https://app.test/api/items"
    )["entity"]
    assert entity["entity_type"] == "endpoint"
    updated = client.put(
        f"/projects/{project_id}/state/coverage/{entity['id']}/web/sqli",
        json={"status": " NOT_VULNERABLE "},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["status"] == "not_vulnerable"
    normalized = client.put(
        f"/projects/{project_id}/state/coverage/{entity['id']}/web/sqli",
        json={"status": " (<**Not-Vulnerable.**>) "},
    )
    assert normalized.status_code == 200, normalized.text
    assert normalized.json()["status"] == "not_vulnerable"


def test_upsert_entity_canonicalizes_service_names(client: TestClient, project_id: str) -> None:
    first = _entity(client, project_id, entity_type="service", name=" App.Test : 443 / TCP ")["entity"]
    assert first["name"] == "app.test:443/tcp"
    second = _entity(client, project_id, entity_type="service", name="app.test:443/tcp")
    assert second["created"] is False
    assert second["entity"]["id"] == first["id"]


def test_upsert_entity_cleans_source_fact_id(client: TestClient, project_id: str) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="host",
        name="10.0.0.9",
        source_fact_id="  f001  ",
    )["entity"]
    assert entity["source_fact_id"] == "f001"
    blank = _entity(
        client,
        project_id,
        entity_type="host",
        name="10.0.0.10",
        source_fact_id="   ",
    )["entity"]
    assert blank["source_fact_id"] is None


def test_upsert_entity_canonicalizes_host_names(client: TestClient, project_id: str) -> None:
    host = _entity(
        client, project_id, entity_type="host", name=" App.Example.Test. "
    )["entity"]
    assert host["name"] == "app.example.test"
    duplicate = _entity(
        client, project_id, entity_type="host", name="app.example.test"
    )
    assert duplicate["created"] is False
    assert duplicate["entity"]["id"] == host["id"]
    ipv6 = _entity(
        client, project_id, entity_type="host", name="[2001:DB8::1]"
    )["entity"]
    assert ipv6["name"] == "2001:db8::1"
    plain_ipv6 = _entity(
        client, project_id, entity_type="host", name="2001:0DB8::0001"
    )
    assert plain_ipv6["created"] is False
    assert plain_ipv6["entity"]["id"] == ipv6["id"]


def test_upsert_domain_canonicalizes_idna(client: TestClient, project_id: str) -> None:
    domain = _entity(
        client, project_id, entity_type="domain", name="BÜCHER.Example "
    )["entity"]
    assert domain["name"] == "xn--bcher-kva.example"
    wildcard = _entity(
        client, project_id, entity_type="domain", name="*.Example.COM."
    )["entity"]
    assert wildcard["name"] == "*.example.com"
    unicode_wildcard = _entity(
        client, project_id, entity_type="domain", name="*.BÜCHER.Example"
    )["entity"]
    assert unicode_wildcard["name"] == "*.xn--bcher-kva.example"
    symbol_domain = _entity(
        client, project_id, entity_type="domain", name="☃.net"
    )["entity"]
    assert symbol_domain["name"] == "xn--n3h.net"


def test_upsert_host_and_service_canonicalize_idna(client: TestClient, project_id: str) -> None:
    host = _entity(client, project_id, entity_type="host", name="BÜCHER.Example")["entity"]
    assert host["name"] == "xn--bcher-kva.example"
    service = _entity(
        client, project_id, entity_type="service", name="BÜCHER.Example:443/TCP"
    )["entity"]
    assert service["name"] == "xn--bcher-kva.example:443/tcp"


def test_upsert_new_entity_drops_explicit_null_attributes(client: TestClient, project_id: str) -> None:
    cred = _entity(
        client,
        project_id,
        entity_type="credential",
        name="nulls@app.test",
        attributes={"role": None, "username": None, "verified": None},
    )["entity"]
    assert cred["attributes"] == {}
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/null-content",
        attributes={"content_type": None, "mime_type": None, "module": None},
    )["entity"]
    assert endpoint["attributes"] == {}


def test_credential_blank_verified_clears_previous_value(client: TestClient, project_id: str) -> None:
    cred = _entity(
        client,
        project_id,
        entity_type="credential",
        name="alice@app.test",
        attributes={"verified": True},
    )["entity"]
    assert cred["attributes"]["verified"] is True
    cleared = _entity(
        client,
        project_id,
        entity_type="credential",
        name="alice@app.test",
        attributes={"Verified": "  "},
    )["entity"]
    assert cleared["id"] == cred["id"]
    assert "verified" not in cleared["attributes"]


def test_upsert_endpoint_canonicalizes_numeric_port_spellings(client: TestClient, project_id: str) -> None:
    cases = {
        "https://app.test:0443/api": "https://app.test/api",
        "http://app.test:080/health": "http://app.test/health",
        "http://[2001:db8::1]:080/": "http://[2001:db8::1]/",
        "https://app.test:08443/login": "https://app.test:8443/login",
        "http://[2001:db8::1]:08443/login": "http://[2001:db8::1]:8443/login",
    }
    for raw_name, expected in cases.items():
        entity = _entity(client, project_id, entity_type="endpoint", name=raw_name)["entity"]
        assert entity["name"] == expected


def test_upsert_entity_clears_and_replaces_across_content_type_key_spellings(
    client: TestClient, project_id: str
) -> None:
    _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/content-spelling",
        attributes={"content_type": "image/png"},
    )
    replaced = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/content-spelling",
        attributes={"content-type": "text/plain"},
    )["entity"]
    assert "content_type" not in replaced["attributes"]
    assert replaced["attributes"]["content-type"] == "text/plain"
    cleared = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/content-spelling",
        attributes={"ContentType": "  "},
    )["entity"]
    assert "content_type" not in cleared["attributes"]
    assert "content-type" not in cleared["attributes"]


def test_upsert_entity_omits_empty_normalized_header_and_response_maps(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/empty-headers",
        attributes={
            "headers": [],
            "response_headers": {},
            "response": {"headers": []},
        },
    )["entity"]
    assert entity["attributes"] == {}


def test_upsert_entity_drops_invalid_known_attribute_types(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/invalid-attrs",
        attributes={
            "methods": 5,
            "params": {"a": 1},
            "headers": "not-a-map",
            "response": "not-a-map",
            "module": 7,
            "content_type": 9,
            "verified": 1,
        },
    )["entity"]
    assert entity["attributes"] == {}


def test_upsert_entity_omits_empty_normalized_methods_and_params(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/no-methods",
        attributes={"methods": [], "params": [], "module": "api"},
    )["entity"]
    assert entity["attributes"] == {"module": "api"}


def test_upsert_entity_ignores_non_string_methods_and_params(client: TestClient, project_id: str) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/surface-hygiene",
        attributes={"methods": [" get ", None, 5], "params": [" id ", None, 7]},
    )["entity"]
    assert entity["attributes"]["methods"] == ["GET"]
    assert entity["attributes"]["params"] == ["id"]


def test_upsert_entity_recovers_valid_scalar_metadata_over_invalid_alias(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/scalar-recovery",
        attributes={
            "module": 7,
            "Module": "billing",
            "content_type": 9,
            "ContentType": " image/png ",
        },
    )["entity"]
    assert entity["attributes"]["module"] == "billing"
    assert entity["attributes"]["content_type"] == "image/png"


def test_upsert_entity_normalizes_singular_attribute_aliases_and_header_text(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/singular-aliases",
        attributes={
            "Method": "GET",
            "Param": "id",
            "Header": " X-Test : 1\nX-Second: 2 ",
        },
    )["entity"]
    assert entity["attributes"]["methods"] == ["GET"]
    assert entity["attributes"]["params"] == ["id"]
    assert entity["attributes"]["headers"] == {"X-Test": "1", "X-Second": "2"}


def test_upsert_entity_normalizes_camel_case_attribute_key_aliases(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/aliases",
        attributes={
            "ContentType": " image/png ",
            "content_type": "   ",
            "MimeType": "image/png",
            "ResponseHeaders": ["X-A: 1"],
        },
    )["entity"]
    assert entity["attributes"]["content_type"] == "image/png"
    assert entity["attributes"]["mime_type"] == "image/png"
    assert entity["attributes"]["response_headers"] == {"X-A": "1"}
    cleared = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/aliases",
        attributes={"ContentType": "  ", "MimeType": None},
    )["entity"]
    assert "content_type" not in cleared["attributes"]
    assert "mime_type" not in cleared["attributes"]


def test_upsert_entity_normalizes_case_variant_known_attribute_keys(client: TestClient, project_id: str) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/keyed",
        attributes={
            "Methods": "get, post",
            "Params": "id",
            "Headers": {" Content-Type ": " image/png "},
            "Module": " reporting ",
        },
    )["entity"]
    assert entity["attributes"]["methods"] == ["GET", "POST"]
    assert entity["attributes"]["params"] == ["id"]
    assert entity["attributes"]["headers"] == {"Content-Type": "image/png"}
    assert entity["attributes"]["module"] == "reporting"


def test_upsert_service_rejects_out_of_range_ports(client: TestClient, project_id: str) -> None:
    for bad_port in ("0", "65536", "99999"):
        response = client.post(
            f"/projects/{project_id}/state/entities",
            json={
                "entity_type": "service",
                "name": f"app.test:{bad_port}/tcp",
                "attributes": {},
            },
        )
        assert response.status_code == 422, (bad_port, response.status_code, response.text)


def test_upsert_entity_creates_then_merges_attributes(client: TestClient, project_id: str) -> None:
    first = _entity(client, project_id, entity_type="host", name="10.0.0.1", attributes={"os": "linux"})
    assert first["created"] is True
    assert first["entity"]["id"] == "e001"

    second = _entity(
        client, project_id, entity_type="host", name="10.0.0.1", attributes={"ports": [22]}
    )
    assert second["created"] is False
    assert second["entity"]["id"] == "e001"
    assert second["entity"]["attributes"] == {"os": "linux", "ports": [22]}


def test_upsert_entity_unions_endpoint_methods_and_params(client: TestClient, project_id: str) -> None:
    _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/users",
        attributes={"methods": ["GET"], "params": ["id"]},
    )
    merged = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/users",
        attributes={"methods": ["POST"], "params": ["role", "id"]},
    )
    assert merged["entity"]["attributes"] == {
        "methods": ["GET", "POST"],
        "params": ["id", "role"],
    }


def test_upsert_entity_normalizes_methods_and_params(client: TestClient, project_id: str) -> None:
    created = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/orders",
        attributes={"methods": ["post", " get ", "POST"], "params": [" id ", "q", "id"]},
    )
    assert created["entity"]["attributes"] == {
        "methods": ["GET", "POST"],
        "params": ["id", "q"],
    }


def test_upsert_entity_merges_trailing_slash_endpoint_variants(
    client: TestClient, project_id: str
) -> None:
    first = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/catalog/",
        attributes={"params": ["id"]},
    )
    second = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/catalog",
        attributes={"params": ["q"]},
    )
    assert second["created"] is False
    assert second["entity"]["id"] == first["entity"]["id"]
    assert second["entity"]["name"] == "https://app.test/catalog/"
    assert second["entity"]["attributes"]["params"] == ["id", "q"]
    state = client.get(f"/projects/{project_id}/state").json()
    assert len([e for e in state["entities"] if e["entity_type"] == "endpoint"]) == 1


def test_upsert_relative_endpoint_normalizes_query_params(client: TestClient, project_id: str) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name=" /search?q=test&role=admin#frag ",
    )["entity"]
    assert entity["name"] == "/search"
    assert entity["attributes"] == {"params": ["q", "role"]}


def test_upsert_endpoint_normalizes_url_query_params(client: TestClient, project_id: str) -> None:
    first = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name=" `https://app.test/search?q=test&role=admin#top` ",
        attributes={"methods": [" get "]},
    )["entity"]
    assert first["name"] == "https://app.test/search"
    assert first["attributes"] == {"methods": ["GET"], "params": ["q", "role"]}
    second = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/search/?page=2",
    )
    assert second["created"] is False
    assert second["entity"]["id"] == first["id"]
    assert second["entity"]["attributes"]["params"] == ["page", "q", "role"]
    wrapped = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name=" `https://app.test/clean` ",
    )["entity"]
    assert wrapped["name"] == "https://app.test/clean"
    wrapped_flag = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name=" `https://app.test/flags?debug` ",
    )["entity"]
    assert wrapped_flag["name"] == "https://app.test/flags"
    assert wrapped_flag["attributes"]["params"] == ["debug"]



def test_create_relation_normalizes_type(client: TestClient, project_id: str) -> None:
    source = _entity(client, project_id, entity_type="endpoint", name="https://app.test/a")["entity"]
    target = _entity(client, project_id, entity_type="service", name="app.test:443/tcp")["entity"]
    response = client.post(
        f"/projects/{project_id}/state/relations",
        json={
            "from_entity_id": source["id"],
            "to_entity_id": target["id"],
            "relation_type": " served_by ",
        },
    )
    assert response.status_code == 201, response.text
    assert response.json()["relation_type"] == "served_by"

def test_upsert_endpoint_trims_module_attribute(client: TestClient, project_id: str) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/billing",
        attributes={"module": "  billing  "},
    )["entity"]
    assert entity["attributes"]["module"] == "billing"
    state = client.get(f"/projects/{project_id}/state").json()
    assert any(e["entity_type"] == "module" and e["name"] == "billing" for e in state["entities"])


def test_upsert_credential_normalizes_verified_string(client: TestClient, project_id: str) -> None:
    cred = _entity(
        client,
        project_id,
        entity_type="credential",
        name="carol@app.test",
        attributes={"verified": "no"},
    )["entity"]
    assert cred["attributes"]["verified"] is False


def test_upsert_credential_clears_role_and_username(client: TestClient, project_id: str) -> None:
    cred = _entity(
        client,
        project_id,
        entity_type="credential",
        name="bob@app.test",
        attributes={"role": " admin ", "username": " bob "},
    )["entity"]
    assert cred["attributes"] == {"role": "admin", "username": "bob"}
    cleared = _entity(
        client,
        project_id,
        entity_type="credential",
        name="bob@app.test",
        attributes={"role": "   ", "username": None},
    )["entity"]
    assert cleared["id"] == cred["id"]
    assert "role" not in cleared["attributes"]
    assert "username" not in cleared["attributes"]




def test_upsert_service_rejects_malformed_host_names(client: TestClient, project_id: str) -> None:
    for bad_name in (
        "[bad:1]:443/tcp",
        "[127.0.0.1]:443/tcp",
        "bad host:443/tcp",
        "bad..test:443/tcp",
        "2001:db8::1:443/tcp",
        "bad!host:443/tcp",
        "bad!service",
        "bad service",
        "bad..test",
    ):
        response = client.post(
            f"/projects/{project_id}/state/entities",
            json={"entity_type": "service", "name": bad_name, "attributes": {}},
        )
        assert response.status_code == 422, (bad_name, response.status_code, response.text)


def test_upsert_service_canonicalizes_ip_literals(client: TestClient, project_id: str) -> None:
    first = _entity(
        client,
        project_id,
        entity_type="service",
        name="[2001:0DB8::1] : 08443 / TCP",
    )["entity"]
    assert first["name"] == "[2001:db8::1]:8443/tcp"
    duplicate = _entity(
        client,
        project_id,
        entity_type="service",
        name="[2001:db8::1]:8443/tcp",
    )
    assert duplicate["created"] is False
    assert duplicate["entity"]["id"] == first["id"]

def test_upsert_service_strips_trailing_dot_from_host(client: TestClient, project_id: str) -> None:
    first = _entity(
        client,
        project_id,
        entity_type="service",
        name="App.Example.Test.:443/TCP",
    )["entity"]
    assert first["name"] == "app.example.test:443/tcp"
    duplicate = _entity(
        client,
        project_id,
        entity_type="service",
        name="app.example.test:443/tcp",
    )
    assert duplicate["created"] is False
    assert duplicate["entity"]["id"] == first["id"]
    blank = client.post(
        f"/projects/{project_id}/state/entities",
        json={"entity_type": "service", "name": ".:443/tcp"},
    )
    assert blank.status_code == 422


def test_upsert_endpoint_clears_module_and_removes_relation(client: TestClient, project_id: str) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/billing",
        attributes={"module": "billing"},
    )["entity"]
    cleared = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/billing",
        attributes={"Module": "  "},
    )["entity"]
    assert cleared["id"] == endpoint["id"]
    assert "module" not in cleared["attributes"]
    state = client.get(f"/projects/{project_id}/state").json()
    assert not [
        r for r in state["relations"]
        if r["from_entity_id"] == endpoint["id"] and r["relation_type"] == "belongs_to"
    ]


def test_upsert_entity_trims_content_type_metadata(client: TestClient, project_id: str) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/media/logo",
        attributes={"content_type": "  image/png; charset=binary  "},
    )["entity"]
    assert entity["attributes"]["content_type"] == "image/png; charset=binary"
    cleared = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/media/logo",
        attributes={"content_type": "   "},
    )["entity"]
    assert "content_type" not in cleared["attributes"]


def test_upsert_entity_deduplicates_case_variant_headers_on_create(client: TestClient, project_id: str) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/headers-dedupe",
        attributes={"headers": {"Content-Type": "text/html", "content-type": "application/json"}},
    )["entity"]
    assert entity["attributes"]["headers"] == {"content-type": "application/json"}


def test_upsert_entity_trims_header_names_and_values(client: TestClient, project_id: str) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/headers-trim",
        attributes={"headers": {" Content-Type ": "  text/css  "}},
    )["entity"]
    assert entity["attributes"]["headers"] == {"Content-Type": "text/css"}


def test_upsert_entity_normalizes_nested_response_content_type_alias(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/response-content-type",
        attributes={
            "response": {
                "content_type": "  ",
                "ContentType": " image/png ",
                "mime_type": 9,
                "Status": 200,
            }
        },
    )["entity"]
    assert entity["attributes"]["response"] == {
        "content_type": "image/png",
        "Status": 200,
    }


def test_upsert_entity_recovers_valid_response_map_over_invalid_alias(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/response-recovery",
        attributes={
            "response": "not-a-map",
            "Response": {"status": 200, "headers": {"X-A": "1"}},
        },
    )["entity"]
    assert entity["attributes"]["response"] == {
        "status": 200,
        "headers": {"X-A": "1"},
    }


def test_upsert_entity_normalizes_nested_response_header_aliases(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/response-alias",
        attributes={
            "response": {
                "ResponseHeaders": ["X-A: 1"],
                "headers": {"Content-Type": "text/plain"},
            }
        },
    )["entity"]
    response = entity["attributes"]["response"]
    assert response["response_headers"] == {"X-A": "1"}
    assert response["headers"] == {"Content-Type": "text/plain"}


def test_upsert_entity_drops_invalid_nested_response_header_values(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/invalid-nested-headers",
        attributes={
            "response": {
                "status": 200,
                "headers": "not-a-map",
                "response_headers": None,
            }
        },
    )["entity"]
    assert entity["attributes"]["response"] == {"status": 200}


def test_upsert_entity_merges_nested_response_headers(client: TestClient, project_id: str) -> None:
    _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/nested",
        attributes={
            "response": {
                "status": 200,
                "headers": {" Content-Type ": " text/html ", "X-A": "1"},
            }
        },
    )
    merged = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/nested",
        attributes={
            "response": {
                "status": 304,
                "headers": {"content-type": " application/json "},
            }
        },
    )["entity"]
    response = merged["attributes"]["response"]
    assert response["status"] == 304
    assert response["headers"] == {"X-A": "1", "content-type": "application/json"}


def test_upsert_entity_recovers_valid_duplicate_headers_over_invalid_alias(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/header-recovery",
        attributes={
            "headers": "not-a-map",
            "Headers": {"X-A": "1"},
        },
    )["entity"]
    assert entity["attributes"]["headers"] == {"X-A": "1"}


def test_upsert_entity_merges_case_variant_surface_attribute_keys(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/merged-keys",
        attributes={
            "Methods": "GET",
            "methods": ["POST"],
            "Params": "id",
            "params": ["role"],
            "Headers": {"X-A": "1"},
            "headers": {"Content-Type": "text/plain"},
        },
    )["entity"]
    assert entity["attributes"]["methods"] == ["GET", "POST"]
    assert entity["attributes"]["params"] == ["id", "role"]
    assert entity["attributes"]["headers"] == {
        "X-A": "1",
        "Content-Type": "text/plain",
    }


def test_upsert_entity_normalizes_case_variant_response_map(client: TestClient, project_id: str) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/response-map",
        attributes={
            "Response": {
                "status": 200,
                "Headers": {" Content-Type ": " text/html "},
            }
        },
    )["entity"]
    assert "Response" not in entity["attributes"]
    assert entity["attributes"]["response"] == {
        "status": 200,
        "headers": {"Content-Type": "text/html"},
    }


def test_upsert_entity_merges_response_header_maps(client: TestClient, project_id: str) -> None:
    _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/headers",
        attributes={"headers": {"Content-Type": "application/json", "X-Frame-Options": "DENY"}},
    )
    merged = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/headers",
        attributes={
            "headers": {
                "X-Content-Type-Options": "nosniff",
                "content-type": "text/html",
            }
        },
    )["entity"]
    assert merged["attributes"]["headers"] == {
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "content-type": "text/html",
    }


def test_upsert_endpoint_accepts_string_surface_lists(client: TestClient, project_id: str) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/string-lists",
        attributes={"methods": "get; post", "params": "id, q"},
    )["entity"]
    assert entity["attributes"]["methods"] == ["GET", "POST"]
    assert entity["attributes"]["params"] == ["id", "q"]


def test_upsert_endpoint_rejects_blank_after_normalization(client: TestClient, project_id: str) -> None:
    for bad_name in ("`", ".", "<>", "?x=1", "()", "[]", "{}"):
        response = client.post(
            f"/projects/{project_id}/state/entities",
            json={"entity_type": "endpoint", "name": bad_name, "attributes": {}},
        )
        assert response.status_code == 422, (bad_name, response.status_code, response.text)




def test_upsert_endpoint_rejects_absolute_urls_without_valid_host(client: TestClient, project_id: str) -> None:
    for bad_name in (
        "http://",
        "https:///path",
        "http://app.test:99999/",
        "http://app.test:0/",
        "http://[bad/",
        "http://[bad:1]/",
        "https://bad host.test/",
        "https://bad..test/",
        "https://bad!host.test/",
    ):
        response = client.post(
            f"/projects/{project_id}/state/entities",
            json={"entity_type": "endpoint", "name": bad_name, "attributes": {}},
        )
        assert response.status_code == 422, (bad_name, response.status_code, response.text)


def test_upsert_rejects_blank_normalized_domain_and_host_names(client: TestClient, project_id: str) -> None:
    domain = client.post(
        f"/projects/{project_id}/state/entities",
        json={"entity_type": "domain", "name": "...", "attributes": {}},
    )
    assert domain.status_code == 422
    host = client.post(
        f"/projects/{project_id}/state/entities",
        json={"entity_type": "host", "name": "...", "attributes": {}},
    )
    assert host.status_code == 422
    for bad_domain in (
        "bad:1",
        "bad domain.test",
        "bad..test",
        "bad[1].test",
        "bad.test/path",
        "bad!host.test",
        "bad$host.test",
    ):
        response = client.post(
            f"/projects/{project_id}/state/entities",
            json={"entity_type": "domain", "name": bad_domain, "attributes": {}},
        )
        assert response.status_code == 422, (bad_domain, response.status_code, response.text)
    for bad_host in (
        "bad:1",
        "[bad:1]",
        "[]",
        "[bad]",
        "app[1].test",
        "bad host.test",
        "bad..test",
        "bad.test/path",
        "bad!host.test",
        "bad@host.test",
    ):
        response = client.post(
            f"/projects/{project_id}/state/entities",
            json={"entity_type": "host", "name": bad_host, "attributes": {}},
        )
        assert response.status_code == 422, (bad_host, response.status_code, response.text)

def test_upsert_endpoint_with_module_creates_module_relation(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/invoices",
        attributes={"module": "billing"},
    )["entity"]
    state = client.get(f"/projects/{project_id}/state").json()
    dynamic = {(e["entity_type"], e["name"]): e for e in state["entities"]}
    assert ("module", "billing") in dynamic
    module = dynamic[("module", "billing")]
    assert any(
        r["from_entity_id"] == endpoint["id"]
        and r["to_entity_id"] == module["id"]
        and r["relation_type"] == "belongs_to"
        for r in state["relations"]
    )


def test_upsert_endpoint_replaces_stale_module_relation(client: TestClient, project_id: str) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/invoices",
        attributes={"module": "billing"},
    )["entity"]
    _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/api/invoices",
        attributes={"module": "reporting"},
    )
    state = client.get(f"/projects/{project_id}/state").json()
    modules = {
        e["name"]: e["id"]
        for e in state["entities"]
        if e["entity_type"] == "module"
    }
    belongs = [
        r for r in state["relations"]
        if r["from_entity_id"] == endpoint["id"] and r["relation_type"] == "belongs_to"
    ]
    assert len(belongs) == 1
    assert belongs[0]["to_entity_id"] == modules["reporting"]
    assert belongs[0]["to_entity_id"] != modules["billing"]


def test_same_name_different_type_is_distinct_entity(client: TestClient, project_id: str) -> None:
    host = _entity(client, project_id, entity_type="host", name="example.com")
    domain = _entity(client, project_id, entity_type="domain", name="example.com")
    assert host["entity"]["id"] != domain["entity"]["id"]


def test_entity_rejects_unknown_type(client: TestClient, project_id: str) -> None:
    response = client.post(
        f"/projects/{project_id}/state/entities", json={"entity_type": "toaster", "name": "x"}
    )
    assert response.status_code == 422


def test_policy_lists_and_weight_keys_are_normalized(client: TestClient, project_id: str) -> None:
    response = client.put(
        f"/projects/{project_id}/state/policy",
        json={
            "scope": [" *ginandjuice.shop* ", " *GINANDJUICE.shop* ", " ", ""],
            "allowed_categories": [" WEB ", "", "web", "**Recon.**", "`web/`"],
            "blocked_techniques": [" Web/XSS ", "web/xss"],
            "weights": {" WEB ": 2.0, " ": 3.0},
        },
    )
    assert response.status_code == 200, response.text
    policy = response.json()["policy"]
    assert policy["scope"] == ["*ginandjuice.shop*"]
    assert policy["allowed_categories"] == ["web", "recon"]
    assert policy["blocked_techniques"] == ["web/xss"]
    assert policy["weights"] == {"web": 2.0}


def test_state_on_missing_project_is_404(client: TestClient) -> None:
    assert client.get("/projects/proj_999/state").status_code == 404


def test_coverage_scope_inputs_are_normalized(client: TestClient, project_id: str) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="/api/normalize")["entity"]["id"]
    seeded = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": [
                {
                    "target_entity_id": f" {eid} ",
                    "technique": " web/sqli ",
                    "identity_id": " anon ",
                    "http_method": " get ",
                    "parameter": " id ",
                }
            ]
        },
    ).json()[0]
    assert seeded["target_entity_id"] == eid
    assert seeded["technique"] == "web/sqli"
    assert seeded["identity_id"] == "anon"
    wrapped_scoped = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": [
                {
                    "target_entity_id": eid,
                    "technique": "web/sqli",
                    "identity_id": "<anonymous>",
                }
            ]
        },
    ).json()[0]
    assert wrapped_scoped["identity_id"] == "anonymous"
    assert seeded["http_method"] == "GET"
    assert seeded["parameter"] == "id"

    updated = client.put(
        f"/projects/{project_id}/state/coverage/{eid}/web/sqli",
        json={
            "status": "not_vulnerable",
            "identity_id": " anon ",
            "http_method": " get ",
            "parameter": " id ",
        },
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["http_method"] == "GET"
    assert updated.json()["parameter"] == "id"


def test_coverage_update_resolves_credential_name_identity(client: TestClient, project_id: str) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="https://app.test/api/users")["entity"]["id"]
    cred = _entity(
        client, project_id, entity_type="credential", name="alice@example.test", attributes={"verified": True}
    )["entity"]
    response = client.put(
        f"/projects/{project_id}/state/coverage/{eid}/web/sqli",
        json={"status": "not_vulnerable", "identity_id": " alice@example.test ", "http_method": " get "},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["identity_id"] == cred["id"]
    assert body["http_method"] == "GET"


def test_coverage_update_resolves_case_variant_credential_identity(
    client: TestClient, project_id: str
) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="https://app.test/api/users")["entity"]["id"]
    cred = _entity(
        client,
        project_id,
        entity_type="credential",
        name="Alice@Example.Test",
        attributes={"username": "alice"},
    )["entity"]
    for raw_identity in ("alice@example.test", "ALICE"):
        response = client.put(
            f"/projects/{project_id}/state/coverage/{eid}/web/sqli",
            json={"status": "not_vulnerable", "identity_id": raw_identity},
        )
        assert response.status_code == 200, response.text
        assert response.json()["identity_id"] == cred["id"]


def test_coverage_update_resolves_credential_username_identity(
    client: TestClient, project_id: str
) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="https://app.test/api/users")["entity"]["id"]
    cred = _entity(
        client,
        project_id,
        entity_type="credential",
        name="alice@example.test",
        attributes={"username": "alice"},
    )["entity"]
    response = client.put(
        f"/projects/{project_id}/state/coverage/{eid}/web/sqli",
        json={"status": "not_vulnerable", "identity_id": "alice"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["identity_id"] == cred["id"]


def test_coverage_seed_resolves_credential_name_identity(client: TestClient, project_id: str) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="https://app.test/api/orders")["entity"]["id"]
    cred = _entity(client, project_id, entity_type="credential", name="bob@example.test")["entity"]
    response = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": [
                {
                    "target_entity_id": eid,
                    "technique": "web/sqli",
                    "identity_id": " bob@example.test ",
                    "http_method": " post ",
                    "parameter": " id ",
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    cell = response.json()[0]
    assert cell["identity_id"] == cred["id"]
    assert cell["http_method"] == "POST"
    assert cell["parameter"] == "id"


def test_coverage_seed_normalizes_technique_id(client: TestClient, project_id: str) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="https://app.test/api/z")["entity"]["id"]
    response = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={"cells": [{"target_entity_id": eid, "technique": " WEB/SQLi "}]},
    )
    assert response.status_code == 200, response.text
    assert response.json()[0]["technique"] == "web/sqli"


def test_coverage_update_cleans_optional_summary_text(client: TestClient, project_id: str) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="https://app.test/api/w")["entity"]["id"]
    updated = client.put(
        f"/projects/{project_id}/state/coverage/{eid}/web/sqli",
        json={
            "status": "not_vulnerable",
            "result_summary": "  parameterized  ",
            "worker_name": "  ",
            "source_fact_id": " f001 ",
        },
    )
    assert updated.status_code == 200, updated.text
    cell = updated.json()
    assert cell["result_summary"] == "parameterized"
    assert cell["worker_name"] is None
    assert cell["source_fact_id"] == "f001"


def test_coverage_seed_deduplicates_duplicate_cells(client: TestClient, project_id: str) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="https://app.test/api/d")["entity"]["id"]
    response = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": [
                {"target_entity_id": eid, "technique": "web/sqli", "priority": 0.4},
                {"target_entity_id": eid, "technique": " web/sqli ", "priority": 0.9},
            ]
        },
    )
    assert response.status_code == 200, response.text
    cells = response.json()
    assert len(cells) == 1
    assert cells[0]["priority"] == 0.9


def test_coverage_seed_raises_priority_without_overwriting_status(
    client: TestClient, project_id: str
) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="/api/users")["entity"]["id"]
    seed = {"cells": [{"target_entity_id": eid, "technique": "web/sqli", "priority": 0.4}]}
    first = client.post(f"/projects/{project_id}/state/coverage/seed", json=seed).json()[0]
    assert first["priority"] == 0.4

    client.put(
        f"/projects/{project_id}/state/coverage/{eid}/web/sqli",
        json={"status": "not_vulnerable", "result_summary": "parameterized"},
    )
    higher = {"cells": [{"target_entity_id": eid, "technique": "web/sqli", "priority": 0.9}]}
    second = client.post(f"/projects/{project_id}/state/coverage/seed", json=higher).json()[0]
    assert second["priority"] == 0.9
    assert second["status"] == "not_vulnerable"


def test_coverage_seed_does_not_overwrite_tested_cells(client: TestClient, project_id: str) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="/login")["entity"]["id"]
    seed = {"cells": [{"target_entity_id": eid, "technique": "web/sqli", "priority": 0.8}]}
    response = client.post(f"/projects/{project_id}/state/coverage/seed", json=seed)
    assert response.status_code == 200
    assert response.json()[0]["status"] == "untested"

    response = client.put(
        f"/projects/{project_id}/state/coverage/{eid}/web/sqli",
        json={"status": "not_vulnerable", "result_summary": "parameterized"},
    )
    assert response.status_code == 200
    assert response.json()["technique"] == "web/sqli"
    assert response.json()["priority"] == 0.8

    response = client.post(f"/projects/{project_id}/state/coverage/seed", json=seed)
    assert response.json()[0]["status"] == "not_vulnerable"


def test_coverage_for_unknown_entity_is_404(client: TestClient, project_id: str) -> None:
    response = client.put(
        f"/projects/{project_id}/state/coverage/e999/web/sqli", json={"status": "testing"}
    )
    assert response.status_code == 404


def test_coverage_summary_and_gaps_ordered_by_priority(client: TestClient, project_id: str) -> None:
    eid = _entity(client, project_id, entity_type="host", name="h")["entity"]["id"]
    cells = [
        {"target_entity_id": eid, "technique": "low", "priority": 0.1},
        {"target_entity_id": eid, "technique": "high", "priority": 0.9},
        {"target_entity_id": eid, "technique": "done", "priority": 1.0},
    ]
    client.post(f"/projects/{project_id}/state/coverage/seed", json={"cells": cells})
    client.put(f"/projects/{project_id}/state/coverage/{eid}/done", json={"status": "vulnerable"})

    summary = client.get(f"/projects/{project_id}/state/coverage").json()
    assert summary["total"] == 3
    assert summary["untested"] == 2
    assert summary["vulnerable"] == 1

    gaps = client.get(f"/projects/{project_id}/state/coverage/gaps", params={"limit": 5}).json()
    assert [gap["technique"] for gap in gaps] == ["high", "low"]


def test_empty_coverage_summary(client: TestClient, project_id: str) -> None:
    summary = client.get(f"/projects/{project_id}/state/coverage").json()
    assert summary["total"] == 0


def test_upsert_entity_request_accepts_label_props_and_fact_id_aliases() -> None:
    from cairn.server.state_models import UpsertEntityRequest

    body = UpsertEntityRequest.model_validate(
        {
            "kind": "endpoint",
            "label": "https://app.test/alias",
            "props": {"methods": ["GET"]},
            "factId": "f001",
        }
    )
    assert body.entity_type == "endpoint"
    assert body.name == "https://app.test/alias"
    assert body.attributes == {"methods": ["GET"]}
    assert body.source_fact_id == "f001"


def test_process_observation_request_accepts_structured_and_delta_aliases() -> None:
    from cairn.server.state_models import ProcessObservationRequest

    body = ProcessObservationRequest.model_validate(
        {"structured_data": {"entities": []}, "deltas": []}
    )
    assert body.structured == {"entities": []}
    assert body.innovations == []


def test_create_observation_request_accepts_intent_and_raw_content_aliases() -> None:
    from cairn.server.state_models import CreateObservationRequest

    body = CreateObservationRequest.model_validate(
        {"worker": "w1", "intent": "i001", "raw": "response text"}
    )
    assert body.worker_name == "w1"
    assert body.intent_id == "i001"
    assert body.raw_text == "response text"


def test_seed_coverage_item_accepts_entity_target_and_weight_aliases() -> None:
    from cairn.server.state_models import SeedCoverageItem

    item = SeedCoverageItem.model_validate(
        {
            "entity": "e001",
            "technique": "web/sqli",
            "method": "get",
            "param": "id",
            "weight": "80%",
        }
    )
    assert item.target_entity_id == "e001"
    assert item.http_method == "GET"
    assert item.parameter == "id"
    assert item.priority == pytest.approx(0.8)
    from cairn.server.state_models import SeedCoverageRequest

    request = SeedCoverageRequest.model_validate(
        {"entries": [{"entityId": "e002", "techniqueId": "web/xss"}]}
    )
    assert request.cells[0].target_entity_id == "e002"
    assert request.cells[0].technique == "web/xss"


def test_update_coverage_request_accepts_worker_and_summary_aliases() -> None:
    from cairn.server.state_models import UpdateCoverageRequest

    body = UpdateCoverageRequest.model_validate(
        {"verdict": "safe", "worker": "w1", "summary": "no findings", "weight": "40%"}
    )
    assert body.status == "not_vulnerable"
    assert body.worker_name == "w1"
    assert body.result_summary == "no findings"
    assert body.priority == pytest.approx(0.4)


def test_create_relation_trims_entity_ids(client: TestClient, project_id: str) -> None:
    source = _entity(client, project_id, entity_type="endpoint", name="https://app.test/src")["entity"]
    target = _entity(client, project_id, entity_type="service", name="app.test:8080/tcp")["entity"]
    response = client.post(
        f"/projects/{project_id}/state/relations",
        json={
            "from_entity_id": f" {source['id']} ",
            "to_entity_id": f" {target['id']} ",
            "relation_type": "served_by",
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["from_entity_id"] == source["id"]
    assert body["to_entity_id"] == target["id"]
    blank = client.post(
        f"/projects/{project_id}/state/relations",
        json={"from_entity_id": "  ", "to_entity_id": target["id"], "relation_type": "x"},
    )
    assert blank.status_code == 422


def test_relation_request_accepts_common_id_and_type_aliases(
    client: TestClient, project_id: str
) -> None:
    source = _entity(
        client, project_id, entity_type="endpoint", name="https://app.test/alias-src"
    )["entity"]
    target = _entity(
        client, project_id, entity_type="service", name="app.test:8080/tcp"
    )["entity"]
    response = client.post(
        f"/projects/{project_id}/state/relations",
        json={
            "sourceId": source["id"],
            "targetId": target["id"],
            "relationship": "served_by",
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["from_entity_id"] == source["id"]
    assert body["to_entity_id"] == target["id"]
    assert body["relation_type"] == "served_by"


def test_relation_requires_existing_entities(client: TestClient, project_id: str) -> None:
    host = _entity(client, project_id, entity_type="host", name="h")["entity"]["id"]
    svc = _entity(client, project_id, entity_type="service", name="h:22/ssh")["entity"]["id"]
    body = {"from_entity_id": svc, "to_entity_id": host, "relation_type": "runs_on"}
    response = client.post(f"/projects/{project_id}/state/relations", json=body)
    assert response.status_code == 201
    response = client.post(f"/projects/{project_id}/state/relations", json=body)
    assert response.status_code == 201

    state = client.get(f"/projects/{project_id}/state").json()
    assert len(state["relations"]) == 1

    bad = {"from_entity_id": svc, "to_entity_id": "e999", "relation_type": "runs_on"}
    assert client.post(f"/projects/{project_id}/state/relations", json=bad).status_code == 404


def test_observation_lifecycle_and_dashboard(client: TestClient, project_id: str) -> None:
    response = client.post(
        f"/projects/{project_id}/state/observations",
        json={"worker_name": "w1", "intent_id": "i001", "raw_text": "port 22 open"},
    )
    assert response.status_code == 201
    obs = response.json()
    assert obs["id"] == "o001"
    assert obs["processed_at"] is None

    response = client.post(
        f"/projects/{project_id}/state/observations/o001/processed",
        json={"structured": {"entities": []}, "innovations": [{"kind": "new_entity"}]},
    )
    assert response.status_code == 200
    assert response.json()["innovations"] == [{"kind": "new_entity"}]
    assert response.json()["processed_at"] is not None

    dashboard = client.get(f"/projects/{project_id}/state/dashboard").json()
    assert [o["id"] for o in dashboard["recent_observations"]] == ["o001"]
    assert dashboard["summary"]["total"] == 0


def test_observation_request_trims_worker_and_intent_fields(client: TestClient, project_id: str) -> None:
    response = client.post(
        f"/projects/{project_id}/state/observations",
        json={"worker_name": " w2 ", "intent_id": "   ", "raw_text": "  data  "},
    )
    assert response.status_code == 201, response.text
    obs = response.json()
    assert obs["worker_name"] == "w2"
    assert obs["intent_id"] is None
    assert obs["raw_text"] == "  data  "
    bad = client.post(
        f"/projects/{project_id}/state/observations",
        json={"worker_name": "   ", "raw_text": "data"},
    )
    assert bad.status_code == 422


def test_processing_unknown_observation_is_404(client: TestClient, project_id: str) -> None:
    response = client.post(
        f"/projects/{project_id}/state/observations/o404/processed",
        json={"structured": {}, "innovations": []},
    )
    assert response.status_code == 404


def test_deleting_project_removes_state(client: TestClient, project_id: str) -> None:
    _entity(client, project_id, entity_type="host", name="h")
    assert client.delete(f"/projects/{project_id}").status_code in (200, 204)
    with db.get_conn() as conn:
        rows = conn.execute("SELECT COUNT(*) FROM entities WHERE project_id = ?", (project_id,))
        assert rows.fetchone()[0] == 0


def test_upsert_entity_preserves_higher_confidence(client: TestClient, project_id: str) -> None:
    first = _entity(client, project_id, entity_type="host", name="10.0.0.1", confidence=0.95)
    assert first["entity"]["confidence"] == 0.95
    second = _entity(client, project_id, entity_type="host", name="10.0.0.1", confidence=0.5)
    assert second["entity"]["confidence"] == 0.95


def test_coverage_update_enforces_monotonicity_server_side(client: TestClient, project_id: str) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="https://app.test/a")["entity"]["id"]
    client.put(f"/projects/{project_id}/state/coverage/{eid}/web/sqli", json={"status": "not_vulnerable"})
    # Error cannot overwrite conclusive not_vulnerable
    res = client.put(
        f"/projects/{project_id}/state/coverage/{eid}/web/sqli",
        json={"status": "error", "result_summary": "timed out"},
    )
    assert res.json()["status"] == "not_vulnerable"
    # Vulnerable upgrades not_vulnerable
    res = client.put(
        f"/projects/{project_id}/state/coverage/{eid}/web/sqli",
        json={"status": "vulnerable", "result_summary": "confirmed"},
    )
    assert res.json()["status"] == "vulnerable"
    # Neither not_vulnerable nor error can downgrade vulnerable
    for bad in ("not_vulnerable", "error", "untested"):
        res = client.put(f"/projects/{project_id}/state/coverage/{eid}/web/sqli", json={"status": bad})
        assert res.json()["status"] == "vulnerable"


def test_coverage_cells_are_scoped_by_identity(client: TestClient, project_id: str) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="https://app.test/admin")["entity"]["id"]
    client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": [
                {"target_entity_id": eid, "technique": "web/authz_bypass", "identity_id": "anonymous"},
                {"target_entity_id": eid, "technique": "web/authz_bypass", "identity_id": "e002"},
            ]
        },
    )
    client.put(
        f"/projects/{project_id}/state/coverage/{eid}/web/authz_bypass",
        json={"status": "not_vulnerable", "identity_id": "anonymous", "result_summary": "403"},
    )
    state = client.get(f"/projects/{project_id}/state").json()
    by_id = {c["identity_id"]: c["status"] for c in state["coverage"]}
    assert by_id == {"anonymous": "not_vulnerable", "e002": "untested"}


def test_coverage_cells_scoped_by_method_and_parameter(client: TestClient, project_id: str) -> None:
    eid = _entity(client, project_id, entity_type="endpoint", name="https://app.test/search")["entity"]["id"]
    client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": [
                {"target_entity_id": eid, "technique": "web/sqli", "http_method": "GET", "parameter": "q"},
                {"target_entity_id": eid, "technique": "web/sqli", "http_method": "POST", "parameter": "filter"},
            ]
        },
    )
    client.put(
        f"/projects/{project_id}/state/coverage/{eid}/web/sqli",
        json={"status": "not_vulnerable", "http_method": "GET", "parameter": "q"},
    )
    state = client.get(f"/projects/{project_id}/state").json()
    by_scope = {(c["http_method"], c["parameter"]): c["status"] for c in state["coverage"]}
    assert by_scope == {("GET", "q"): "not_vulnerable", ("POST", "filter"): "untested"}


def test_inventory_rejects_blank_endpoint_url_and_credential_name(client: TestClient, project_id: str) -> None:
    endpoint = client.post(
        f"/projects/{project_id}/state/inventory",
        json={"endpoints": [{"url": "   "}]},
    )
    assert endpoint.status_code == 422
    credential = client.post(
        f"/projects/{project_id}/state/inventory",
        json={"credentials": [{"name": "   "}]},
    )
    assert credential.status_code == 422


def test_import_inventory_accepts_string_methods_and_params(client: TestClient, project_id: str) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "https://app.test/api/list",
                    "methods": "GET, POST",
                    "params": "id q",
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    ep = next(e for e in state["entities"] if e["entity_type"] == "endpoint")
    assert ep["attributes"]["methods"] == ["GET", "POST"]
    assert ep["attributes"]["params"] == ["id", "q"]


def test_inventory_rejects_endpoint_url_blank_after_normalization(client: TestClient, project_id: str) -> None:
    for bad_url in ("`", ".", "<>"):
        response = client.post(
            f"/projects/{project_id}/state/inventory",
            json={"endpoints": [{"url": bad_url}]},
        )
        assert response.status_code == 422, (bad_url, response.status_code, response.text)


def test_import_inventory_limits_static_asset_coverage(client: TestClient, project_id: str) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "https://app.test/static/app.js",
                    "methods": ["GET"],
                    "params": ["id"],
                }
            ],
            "credentials": [{"name": "alice@app.test", "role": "user"}],
        },
    )
    assert response.status_code == 200, response.text
    dashboard = client.get(f"/projects/{project_id}/state/dashboard").json()
    entities = {(e["entity_type"], e["name"]): e for e in dashboard["state"]["entities"]}
    ep_id = entities[("endpoint", "https://app.test/static/app.js")]["id"]
    techniques = {
        c["technique"] for c in dashboard["state"]["coverage"] if c["target_entity_id"] == ep_id
    }
    assert techniques == {"web/content_discovery"}


def test_import_inventory_uses_content_type_for_static_asset_limit(client: TestClient, project_id: str) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "https://app.test/media/banner",
                    "attributes": {"headers": {"Content-Type": "image/png; charset=binary"}},
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    ep = next(e for e in state["entities"] if e["entity_type"] == "endpoint")
    techniques = {c["technique"] for c in state["coverage"] if c["target_entity_id"] == ep["id"]}
    assert techniques == {"web/content_discovery"}


def test_import_inventory_accepts_header_list_for_static_detection(client: TestClient, project_id: str) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "https://app.test/media/icon",
                    "attributes": {
                        "headers": [
                            "Content-Type: text/css",
                            "content-type: image/png",
                            "X-Test: 1",
                        ]
                    },
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    ep = next(e for e in state["entities"] if e["entity_type"] == "endpoint")
    assert ep["attributes"]["headers"] == {"content-type": "image/png", "X-Test": "1"}
    techniques = {c["technique"] for c in state["coverage"] if c["target_entity_id"] == ep["id"]}
    assert techniques == {"web/content_discovery"}


def test_import_inventory_creates_module_from_endpoint_attribute_alias(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "https://app.test/billing",
                    "attributes": {"Module": " billing "},
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["entities_created"] == 2
    state = client.get(f"/projects/{project_id}/state").json()
    endpoint = next(e for e in state["entities"] if e["entity_type"] == "endpoint")
    module = next(e for e in state["entities"] if e["entity_type"] == "module")
    assert module["name"] == "billing"
    assert any(
        r["from_entity_id"] == endpoint["id"]
        and r["to_entity_id"] == module["id"]
        and r["relation_type"] == "belongs_to"
        for r in state["relations"]
    )


def test_import_inventory_merges_top_level_and_attribute_surface_scopes(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "https://app.test/merged-surface",
                    "methods": ["GET"],
                    "params": ["role"],
                    "attributes": {"Methods": "POST", "Params": "id"},
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    ep = next(e for e in state["entities"] if e["entity_type"] == "endpoint")
    assert ep["attributes"]["methods"] == ["GET", "POST"]
    assert ep["attributes"]["params"] == ["id", "role"]
    scopes = {
        (c["http_method"], c["parameter"])
        for c in state["coverage"]
        if c["target_entity_id"] == ep["id"] and c["technique"] == "web/sqli"
    }
    assert scopes == {
        ("GET", "id"),
        ("GET", "role"),
        ("POST", "id"),
        ("POST", "role"),
    }


def test_import_inventory_deduplicates_duplicate_endpoint_entries(client: TestClient, project_id: str) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {"url": "https://app.test/dup?x=1", "methods": ["GET"]},
                {"url": "https://app.test/dup/", "methods": ["POST"], "params": ["y"]},
            ]
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["entities_created"] == 1
    state = client.get(f"/projects/{project_id}/state").json()
    endpoints = [e for e in state["entities"] if e["entity_type"] == "endpoint"]
    assert len(endpoints) == 1
    assert endpoints[0]["attributes"]["methods"] == ["GET", "POST"]
    assert endpoints[0]["attributes"]["params"] == ["x", "y"]
    ep_id = endpoints[0]["id"]
    scopes = {
        (c["http_method"], c["parameter"])
        for c in state["coverage"]
        if c["target_entity_id"] == ep_id and c["technique"] == "web/sqli"
    }
    assert ("GET", "x") in scopes and ("POST", "y") in scopes


def test_import_inventory_seeds_surface_scopes_from_endpoint_attributes(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "https://app.test/attr-surface",
                    "attributes": {"Methods": "get, post", "Params": "id, role"},
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    ep = next(e for e in state["entities"] if e["entity_type"] == "endpoint")
    scopes = {
        (c["http_method"], c["parameter"])
        for c in state["coverage"]
        if c["target_entity_id"] == ep["id"] and c["technique"] == "web/sqli"
    }
    assert scopes == {
        ("GET", "id"),
        ("GET", "role"),
        ("POST", "id"),
        ("POST", "role"),
    }


def test_import_inventory_deduplicates_credentials(client: TestClient, project_id: str) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "credentials": [
                {"name": "alice@app.test", "role": "user"},
                {"name": " alice@app.test ", "role": "admin"},
            ]
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["entities_created"] == 1
    state = client.get(f"/projects/{project_id}/state").json()
    creds = [e for e in state["entities"] if e["entity_type"] == "credential"]
    assert len(creds) == 1
    assert creds[0]["attributes"]["role"] == "admin"


def test_import_inventory_seeds_modules_methods_params_and_sets_basis(
    client: TestClient, project_id: str
) -> None:
    assert client.get(f"/projects/{project_id}/state/dashboard").json()["coverage_basis"] == "discovered"

    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "modules": [" billing ", "billing", ""],
            "hosts": [" 10.0.0.1 ", "", "10.0.0.1"],
            "endpoints": [
                {
                    "url": "https://app.test/api/invoices?id=1",
                    "methods": ["GET", "POST"],
                    "params": ["id", "currency"],
                    "module": " billing ",
                }
            ],
            "credentials": [{"name": "alice@app.test", "role": " user "}],
        },
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["coverage_basis"] == "inventory"
    assert payload["entities_created"] == 4  # module, host, endpoint, credential
    assert payload["cells_seeded"] > 0

    dashboard = client.get(f"/projects/{project_id}/state/dashboard").json()
    assert dashboard["coverage_basis"] == "inventory"
    entities = {(e["entity_type"], e["name"]): e for e in dashboard["state"]["entities"]}
    assert ("module", "billing") in entities
    assert ("endpoint", "https://app.test/api/invoices") in entities
    assert ("credential", "alice@app.test") in entities
    assert entities[("credential", "alice@app.test")]["attributes"]["role"] == "user"
    cred_id = entities[("credential", "alice@app.test")]["id"]
    ep_id = entities[("endpoint", "https://app.test/api/invoices")]["id"]
    mod_id = entities[("module", "billing")]["id"]

    assert any(
        r["from_entity_id"] == ep_id and r["to_entity_id"] == mod_id and r["relation_type"] == "belongs_to"
        for r in dashboard["state"]["relations"]
    )
    sqli_scopes = {
        (c["identity_id"], c["http_method"], c["parameter"])
        for c in dashboard["state"]["coverage"]
        if c["target_entity_id"] == ep_id and c["technique"] == "web/sqli"
    }
    assert ("anonymous", "GET", "id") in sqli_scopes
    assert ("anonymous", "POST", "currency") in sqli_scopes
    assert (cred_id, "GET", "id") in sqli_scopes
    assert (cred_id, "POST", "currency") in sqli_scopes


def test_upsert_keeps_valid_content_type_when_alias_is_blank(
    client: TestClient, project_id: str
) -> None:
    _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/app.js",
        attributes={"content_type": "text/css"},
    )
    response = client.post(
        f"/projects/{project_id}/state/entities",
        json={
            "entity_type": "endpoint",
            "name": "https://app.test/app.js",
            "attributes": {"ContentType": "text/html", "content-type": ""},
        },
    )
    assert response.status_code == 200, response.text
    attributes = response.json()["entity"]["attributes"]
    assert attributes.get("content_type") == "text/html"
    assert "content-type" not in attributes


def test_upsert_infers_methods_from_cors_header_and_canonicalizes_portless_service(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/",
        attributes={"headers": {"Access-Control-Allow-Methods": "GET, PATCH"}},
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["GET", "PATCH"]
    service = _entity(
        client, project_id, entity_type="service", name="BÜCHER.Example/TCP"
    )["entity"]
    assert service["name"] == "xn--bcher-kva.example/tcp"
    invalid = client.post(
        f"/projects/{project_id}/state/entities",
        json={"entity_type": "service", "name": "app.test:abc/tcp", "attributes": {}},
    )
    assert invalid.status_code == 422


def test_upsert_rejects_malformed_dns_labels_and_canonicalizes_service_trailing_slash(
    client: TestClient, project_id: str
) -> None:
    bad_host = client.post(
        f"/projects/{project_id}/state/entities",
        json={"entity_type": "host", "name": "-bad.test", "attributes": {}},
    )
    assert bad_host.status_code == 422
    bad_domain = client.post(
        f"/projects/{project_id}/state/entities",
        json={"entity_type": "domain", "name": "bad-.test", "attributes": {}},
    )
    assert bad_domain.status_code == 422
    service = _entity(
        client, project_id, entity_type="service", name="app.test:443/tcp/"
    )["entity"]
    assert service["name"] == "app.test:443/tcp"


def test_upsert_normalizes_verified_words_and_direct_allow_methods(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/direct",
        attributes={"allow": "GET, DELETE"},
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["DELETE", "GET"]
    credential = _entity(
        client,
        project_id,
        entity_type="credential",
        name="carol@example.test",
        attributes={"verified": "verified"},
    )["entity"]
    assert credential["attributes"]["verified"] is True


def test_upsert_collapses_duplicate_content_type_aliases(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/aliases",
        attributes={"content_type": "text/css", "content-type": "image/png"},
    )["entity"]
    assert entity["attributes"].get("content_type") == "text/css"
    assert "content-type" not in entity["attributes"]


def test_upsert_replaces_nested_response_content_type_aliases(
    client: TestClient, project_id: str
) -> None:
    _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/nested",
        attributes={"response": {"content_type": "text/css"}},
    )
    updated = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/nested",
        attributes={"response": {"content-type": "image/png"}},
    )["entity"]
    assert updated["attributes"]["response"] == {"content-type": "image/png"}


def test_upsert_endpoint_rejects_whitespace_and_drops_null_headers(
    client: TestClient, project_id: str
) -> None:
    invalid = client.post(
        f"/projects/{project_id}/state/entities",
        json={
            "entity_type": "endpoint",
            "name": "https://app.test/bad path",
            "attributes": {},
        },
    )
    assert invalid.status_code == 422
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/headers",
        attributes={"headers": {"X-Ok": "1", "X-Null": None}},
    )["entity"]
    assert endpoint["attributes"]["headers"] == {"X-Ok": "1"}


def test_upsert_strips_markdown_wrappers_and_rejects_empty_wrapped_names(
    client: TestClient, project_id: str
) -> None:
    host = _entity(
        client, project_id, entity_type="host", name="`app.test`"
    )["entity"]
    assert host["name"] == "app.test"
    credential = _entity(
        client, project_id, entity_type="credential", name="**alice:secret**"
    )["entity"]
    assert credential["name"] == "alice:secret"
    blank = client.post(
        f"/projects/{project_id}/state/entities",
        json={"entity_type": "module", "name": "**", "attributes": {}},
    )
    assert blank.status_code == 422


def test_coverage_and_relation_entity_ids_accept_markdown_wrappers(
    client: TestClient, project_id: str
) -> None:
    first = _entity(client, project_id, entity_type="host", name="10.0.0.1")["entity"]["id"]
    second = _entity(client, project_id, entity_type="host", name="10.0.0.2")["entity"]["id"]
    seeded = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={"cells": [{"target_entity_id": f"`{first}`", "technique": "recon/port_scan"}]},
    )
    assert seeded.status_code == 200, seeded.text
    assert seeded.json()[0]["target_entity_id"] == first
    relation = client.post(
        f"/projects/{project_id}/state/relations",
        json={
            "from_entity_id": f"<{first}>",
            "to_entity_id": f"({second})",
            "relation_type": "**Adjacent to.**",
        },
    )
    assert relation.status_code == 201, relation.text
    assert relation.json()["relation_type"] == "adjacent_to"
    uppercase_relation = client.post(
        f"/projects/{project_id}/state/relations",
        json={
            "from_entity_id": first.upper(),
            "to_entity_id": second.upper(),
            "relation_type": "adjacent_to",
        },
    )
    assert uppercase_relation.status_code == 201, uppercase_relation.text
    assert uppercase_relation.json()["from_entity_id"] == first
    assert uppercase_relation.json()["to_entity_id"] == second


def test_import_inventory_strips_wrappers_from_endpoint_fields(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "`https://app.test/wrapped`",
                    "methods": ["`GET`"],
                    "params": ["**id**"],
                    "module": "`billing`",
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    endpoint = next(
        e for e in state["entities"] if e["entity_type"] == "endpoint"
    )
    assert endpoint["name"] == "https://app.test/wrapped"
    assert endpoint["attributes"]["methods"] == ["GET"]
    assert endpoint["attributes"]["params"] == ["id"]
    assert endpoint["attributes"]["module"] == "billing"


def test_upsert_wrapper_only_metadata_values_clear_previous_state(
    client: TestClient, project_id: str
) -> None:
    credential = _entity(
        client,
        project_id,
        entity_type="credential",
        name="dave@example.test",
        attributes={"verified": True},
    )["entity"]
    cleared = _entity(
        client,
        project_id,
        entity_type="credential",
        name=credential["name"],
        attributes={"verified": "**"},
    )["entity"]
    assert "verified" not in cleared["attributes"]
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/wrapper-clear",
        attributes={"content_type": "text/css"},
    )["entity"]
    cleared_endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name=endpoint["name"],
        attributes={"content_type": "``"},
    )["entity"]
    assert "content_type" not in cleared_endpoint["attributes"]
    restored = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name=endpoint["name"],
        attributes={"content_type": "**text/css**"},
    )["entity"]
    assert restored["attributes"]["content_type"] == "text/css"


def test_upsert_strips_markdown_wrappers_from_attribute_keys(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/wrapped-attribute-key",
        attributes={"`content_type`": "`application/javascript`", "**methods**": ["`get`"]},
    )["entity"]
    assert endpoint["attributes"]["content_type"] == "application/javascript"
    assert endpoint["attributes"]["methods"] == ["GET"]


def test_upsert_strips_wrappers_from_header_names(client: TestClient, project_id: str) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/wrapped-header-names",
        attributes={
            "headers": {
                "Content-Type": "text/html",
                "`Content-Type`": "application/json",
                "**`X-Test`**": "1",
            }
        },
    )["entity"]
    assert endpoint["attributes"]["headers"] == {
        "Content-Type": "application/json",
        "X-Test": "1",
    }


def test_upsert_accepts_header_name_and_value_aliases(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/header-aliases",
        attributes={
            "headers": [
                {"headerName": "Location", "headerValue": "/next"},
                {"field": "X-Test", "val": "1"},
            ]
        },
    )["entity"]
    assert endpoint["attributes"]["headers"] == {
        "Location": "/next",
        "X-Test": "1",
    }


def test_upsert_normalizes_wrapped_content_type_media_with_params(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/ctype-param-state",
        attributes={"content_type": "**application/javascript**; charset=utf-8"},
    )["entity"]
    assert endpoint["attributes"]["content_type"] == "application/javascript; charset=utf-8"


def test_state_coverage_and_inventory_normalize_parameter_query_syntax(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/param-syntax",
        attributes={"params": ["?id", "**q=1**", "``"]},
    )["entity"]
    assert endpoint["attributes"]["params"] == ["id", "q"]
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={"endpoints": [{"url": "https://app.test/inventory-param", "params": ["&page=2"]}]},
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    inv = next(e for e in state["entities"] if e["name"] == "https://app.test/inventory-param")
    assert inv["attributes"]["params"] == ["page"]


def test_state_and_inventory_split_wrapped_delimited_method_strings(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/delimited-state",
        attributes={"methods": "`get,patch`", "params": "`id`, **q**"},
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["GET", "PATCH"]
    assert endpoint["attributes"]["params"] == ["id", "q"]
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "https://app.test/delimited-inventory",
                    "methods": "`get,post`",
                    "params": "`id`, **page**",
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    inv = next(
        e for e in state["entities"] if e["name"] == "https://app.test/delimited-inventory"
    )
    assert inv["attributes"]["methods"] == ["GET", "POST"]
    assert inv["attributes"]["params"] == ["id", "page"]


def test_state_rejects_punctuation_only_module_and_credential_names(
    client: TestClient, project_id: str
) -> None:
    for entity_type, name in (("module", "*"), ("credential", ":")):
        response = client.post(
            f"/projects/{project_id}/state/entities",
            json={"entity_type": entity_type, "name": name, "attributes": {}},
        )
        assert response.status_code == 422


def test_upsert_normalizes_password_attribute_aliases_preserving_value(
    client: TestClient, project_id: str
) -> None:
    credential = _entity(
        client,
        project_id,
        entity_type="credential",
        name="carol:secret",
        attributes={"pass_wd": " new pass ", "`pwd`": "**override**"},
    )["entity"]
    assert credential["attributes"]["password"] == " new pass "
    stripped = _entity(
        client,
        project_id,
        entity_type="credential",
        name="dave:secret",
        attributes={"passwd": "`pw`"},
    )["entity"]
    assert stripped["attributes"]["password"] == "pw"


def test_import_inventory_normalizes_wrapped_list_items_and_dedupes(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "modules": ["`billing`", "billing", "**", "<billing>", "( )"],
            "hosts": '["`10.0.0.5`", "\u201c10.0.0.5\u201d", "**", "<>"]',
            "credentials": [{"name": "`alice:secret`"}],
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    by_type: dict[str, list[str]] = {}
    for entity in state["entities"]:
        by_type.setdefault(entity["entity_type"], []).append(entity["name"])
    assert by_type["module"] == ["billing"]
    assert by_type["host"] == ["10.0.0.5"]
    assert by_type["credential"] == ["alice:secret"]


def test_upsert_coerces_json_stringified_headers_and_response(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/json-string-state",
        attributes={
            "headers": json.dumps([{"name": "Content-Type", "value": "image/png"}]),
            "response": json.dumps({"headers": json.dumps({"X-Test": "1"})}),
        },
    )["entity"]
    assert endpoint["attributes"]["headers"] == {"Content-Type": "image/png"}
    assert endpoint["attributes"]["response"]["headers"] == {"X-Test": "1"}


def test_state_and_inventory_parse_json_stringified_surface_arrays(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/json-array-state",
        attributes={"methods": '["get", "patch"]', "params": '["id", "q"]'},
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["GET", "PATCH"]
    assert endpoint["attributes"]["params"] == ["id", "q"]
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "https://app.test/json-array-inventory",
                    "methods": '["get", "post"]',
                    "params": '["`id`", "page"]',
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    inv = next(
        e for e in state["entities"] if e["name"] == "https://app.test/json-array-inventory"
    )
    assert inv["attributes"]["methods"] == ["GET", "POST"]
    assert inv["attributes"]["params"] == ["id", "page"]


def test_upsert_entity_normalizes_wrapped_and_percentage_confidence(
    client: TestClient, project_id: str
) -> None:
    wrapped = _entity(
        client,
        project_id,
        entity_type="host",
        name="10.0.0.30",
        confidence="“**90%.**”",
    )["entity"]
    assert wrapped["confidence"] == 0.9
    numeric = _entity(
        client,
        project_id,
        entity_type="host",
        name="10.0.0.31",
        confidence="`.6`",
    )["entity"]
    assert numeric["confidence"] == 0.6
    invalid = client.post(
        f"/projects/{project_id}/state/entities",
        json={"entity_type": "host", "name": "10.0.0.32", "confidence": "bad"},
    )
    assert invalid.status_code == 422


def test_coverage_priority_accepts_wrapped_and_percentage_values(
    client: TestClient, project_id: str
) -> None:
    eid = _entity(
        client, project_id, entity_type="endpoint", name="https://app.test/priority-text"
    )["entity"]["id"]
    seeded = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": [
                {
                    "target_entity_id": eid,
                    "technique": "web/sqli",
                    "priority": "“**80%**”",
                }
            ]
        },
    )
    assert seeded.status_code == 200, seeded.text
    assert seeded.json()[0]["priority"] == 0.8
    updated = client.put(
        f"/projects/{project_id}/state/coverage/{eid}/web/sqli",
        json={"status": "not_vulnerable", "priority": "`0.7`"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["priority"] == 0.7
    invalid = client.put(
        f"/projects/{project_id}/state/coverage/{eid}/web/sqli",
        json={"status": "not_vulnerable", "priority": "bad"},
    )
    assert invalid.status_code == 422


def test_policy_normalizes_wrapped_and_percentage_weight_and_threshold(
    client: TestClient, project_id: str
) -> None:
    response = client.put(
        f"/projects/{project_id}/state/policy",
        json={
            "weights": {"`web/sqli`": "**1.5**", "web/xss": "“80%”"},
            "coverage_threshold": "`0.8`",
        },
    )
    assert response.status_code == 200, response.text
    policy = response.json()["policy"]
    assert policy["weights"] == {"web/sqli": 1.5, "web/xss": 0.8}
    assert policy["coverage_threshold"] == 0.8


def test_state_and_inventory_accept_json_stringified_attributes(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/string-attrs",
        attributes="\ufeff" + json.dumps({"methods": ["get"], "params": ["id"]}),
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["GET"]
    assert endpoint["attributes"]["params"] == ["id"]
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "https://app.test/string-inventory-attrs",
                    "attributes": json.dumps(
                        {"headers": {"Content-Type": "image/png"}}
                    ),
                }
            ],
            "credentials": [
                {
                    "name": "erin:secret",
                    "attributes": json.dumps({"username": "erin", "verified": "yes"}),
                }
            ],
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    by_name = {entity["name"]: entity for entity in state["entities"]}
    inv = by_name["https://app.test/string-inventory-attrs"]
    assert inv["attributes"]["headers"] == {"Content-Type": "image/png"}
    cred = by_name["erin:secret"]
    assert cred["attributes"]["username"] == "erin"
    assert cred["attributes"]["verified"] is True


def test_punctuation_only_module_attribute_creates_no_module_entity(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/no-invalid-module",
        attributes={"module": "..."},
    )["entity"]
    assert "module" not in endpoint["attributes"]
    state = client.get(f"/projects/{project_id}/state").json()
    assert all(entity["entity_type"] != "module" for entity in state["entities"])


def test_state_attribute_keys_trim_unmatched_wrapper_edges(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/unmatched-attr-state",
        attributes={"`content_type": "`text/css`", "params**": ["id"]},
    )["entity"]
    assert endpoint["attributes"]["content_type"] == "text/css"
    assert endpoint["attributes"]["params"] == ["id"]


def test_coverage_update_resolves_case_insensitive_credential_id(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client, project_id, entity_type="endpoint", name="https://app.test/case-id"
    )["entity"]["id"]
    credential = _entity(
        client, project_id, entity_type="credential", name="alice:secret"
    )["entity"]["id"]
    response = client.put(
        f"/projects/{project_id}/state/coverage/{endpoint}/web/sqli",
        json={"status": "not_vulnerable", "identity_id": credential.upper()},
    )
    assert response.status_code == 200, response.text
    assert response.json()["identity_id"] == credential


def test_inventory_surface_arrays_strip_leading_bom(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "https://app.test/bom-array",
                    "methods": "\ufeff" + '["get", "post"]',
                    "params": "\ufeff" + '["id"]',
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    endpoint = next(e for e in state["entities"] if e["name"] == "https://app.test/bom-array")
    assert endpoint["attributes"]["methods"] == ["GET", "POST"]
    assert endpoint["attributes"]["params"] == ["id"]


def test_state_unknown_attribute_keys_strip_markdown_wrappers(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/wrapped-unknown-key",
        attributes={"`product`": "nginx", "product": "existing"},
    )["entity"]
    assert endpoint["attributes"]["product"] == "existing"
    assert "`product`" not in endpoint["attributes"]


def test_upsert_entity_unwraps_angle_and_parenthesis_entity_names(
    client: TestClient, project_id: str
) -> None:
    host = _entity(
        client, project_id, entity_type="host", name="<(`10.0.0.130`)>"
    )["entity"]
    assert host["name"] == "10.0.0.130"
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="(https://app.test/wrapped-angle)",
    )["entity"]
    assert endpoint["name"] == "https://app.test/wrapped-angle"
    credential = _entity(
        client, project_id, entity_type="credential", name="<alice:secret>"
    )["entity"]
    assert credential["name"] == "alice:secret"


def test_state_verified_metadata_unwraps_angle_wrappers(
    client: TestClient, project_id: str
) -> None:
    credential = _entity(
        client,
        project_id,
        entity_type="credential",
        name="ivan:secret",
        attributes={"verified": "<confirmed>", "role": "(admin)", "username": "<ivan>"},
    )["entity"]
    assert credential["attributes"]["verified"] is True
    assert credential["attributes"]["role"] == "admin"
    assert credential["attributes"]["username"] == "ivan"


def test_import_inventory_accepts_json_stringified_endpoint_and_credential_lists(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": json.dumps(
                [
                    {
                        "url": "https://app.test/json-inventory-list",
                        "methods": ["get"],
                        "params": ["id"],
                    }
                ]
            ),
            "credentials": json.dumps([{"name": "jack:secret"}]),
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    names = {entity["name"] for entity in state["entities"]}
    assert "https://app.test/json-inventory-list" in names
    assert "jack:secret" in names


def test_coverage_seed_and_update_resolve_case_variant_target_entity_ids(
    client: TestClient, project_id: str
) -> None:
    eid = _entity(
        client, project_id, entity_type="endpoint", name="https://app.test/case-target"
    )["entity"]["id"]
    seeded = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": [
                {
                    "target_entity_id": eid.upper(),
                    "technique": "web/sqli",
                    "http_method": "GET",
                    "parameter": "id",
                }
            ]
        },
    )
    assert seeded.status_code == 200, seeded.text
    assert seeded.json()[0]["target_entity_id"] == eid
    updated = client.put(
        f"/projects/{project_id}/state/coverage/{eid.upper()}/web/sqli",
        json={"status": "not_vulnerable", "http_method": "GET", "parameter": "id"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["target_entity_id"] == eid


def test_coverage_seed_accepts_json_stringified_cells_list(
    client: TestClient, project_id: str
) -> None:
    eid = _entity(
        client, project_id, entity_type="endpoint", name="https://app.test/string-cells"
    )["entity"]["id"]
    response = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": json.dumps(
                [
                    {
                        "target_entity_id": eid,
                        "technique": "web/sqli",
                        "http_method": "get",
                        "parameter": "id",
                    }
                ]
            )
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()[0]["http_method"] == "GET"


def test_processed_observation_accepts_json_stringified_structured_and_innovations(
    client: TestClient, project_id: str
) -> None:
    stored = client.post(
        f"/projects/{project_id}/state/observations",
        json={"worker_name": "w1", "raw_text": "raw"},
    )
    assert stored.status_code == 201, stored.text
    oid = stored.json()["id"]
    response = client.post(
        f"/projects/{project_id}/state/observations/{oid}/processed",
        json={
            "structured": json.dumps({"entities": []}),
            "innovations": json.dumps([{"kind": "new_entity"}]),
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["structured"] == {"entities": []}
    assert body["innovations"] == [{"kind": "new_entity"}]


def test_upsert_accepts_header_list_values_alias_and_wrapped_allow_tokens(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/header-values-alias",
        attributes={
            "headers": [
                {"name": "Access-Control-Allow-Methods", "values": ["<GET>", "(PUT)"]}
            ]
        },
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["GET", "PUT"]


def test_state_coverage_and_attributes_trim_edge_punctuation_from_methods_and_params(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/edge-punctuation-state",
        attributes={"methods": ["GET,", "<POST>."], "params": ["id;", "q."]},
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["GET", "POST"]
    assert endpoint["attributes"]["params"] == ["id", "q"]
    seeded = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": [
                {
                    "target_entity_id": endpoint["id"],
                    "technique": "web/sqli",
                    "http_method": "(GET).",
                    "parameter": "`id`;",
                }
            ]
        },
    )
    assert seeded.status_code == 200, seeded.text
    cell = seeded.json()[0]
    assert cell["http_method"] == "GET"
    assert cell["parameter"] == "id"


def test_relation_request_normalizes_punctuated_wrapper_relation_type(
    client: TestClient, project_id: str
) -> None:
    source = _entity(
        client, project_id, entity_type="endpoint", name="https://app.test/rel-source"
    )["entity"]["id"]
    target = _entity(
        client, project_id, entity_type="endpoint", name="https://app.test/rel-target"
    )["entity"]["id"]
    relation = client.post(
        f"/projects/{project_id}/state/relations",
        json={
            "from_entity_id": source,
            "to_entity_id": target,
            "relation_type": "`discovered from`.",
        },
    )
    assert relation.status_code == 201, relation.text
    assert relation.json()["relation_type"] == "discovered_from"


def test_state_normalizes_wrapped_numeric_text_and_preserves_leading_decimal(
    client: TestClient, project_id: str
) -> None:
    entity = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/numeric-wrappers",
        confidence="(**75%**).",
    )["entity"]
    assert entity["confidence"] == pytest.approx(0.75)
    second = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/numeric-leading-dot",
        confidence="`.5`.",
    )["entity"]
    assert second["confidence"] == pytest.approx(0.5)


def test_state_status_and_verification_words_clean_nested_wrappers(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="credential",
        name="wrapped:words",
        attributes={"verified": "**`confirmed`**."},
    )["entity"]
    assert endpoint["attributes"]["verified"] is True
    target = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/wrapped-status",
    )["entity"]
    updated = client.put(
        f"/projects/{project_id}/state/coverage/{target['id']}/web/sqli",
        json={"status": "**not vulnerable**."},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["status"] == "not_vulnerable"


def test_state_cleans_nested_wrappers_on_wrapped_lookup_and_unknown_keys(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/state-wrapped-keys",
        attributes={
            "headers": {
                "**`Access-Control-Allow-Methods`**.": ["<GET>", "(PUT)"]
            },
            "**Custom Key**.": "value",
        },
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["GET", "PUT"]
    assert endpoint["attributes"]["Custom Key"] == "value"


def test_create_relation_service_normalizes_punctuated_wrappers(
    client: TestClient, project_id: str
) -> None:
    from cairn.server.db import get_conn
    from cairn.server.state_models import UpsertEntityRequest
    from cairn.server.state_services import create_relation, upsert_entity

    with get_conn() as conn:
        source, _ = upsert_entity(
            conn,
            project_id,
            UpsertEntityRequest(
                entity_type="endpoint", name="https://app.test/direct-source"
            ),
        )
        target, _ = upsert_entity(
            conn,
            project_id,
            UpsertEntityRequest(
                entity_type="endpoint", name="https://app.test/direct-target"
            ),
        )
        relation = create_relation(
            conn,
            project_id,
            source.id,
            target.id,
            "`discovered from`.",
        )
    assert relation.relation_type == "discovered_from"


def test_state_cleans_nested_wrappers_on_module_role_and_username_attributes(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/state-meta-wrappers",
        attributes={"module": "**`catalog`**."},
    )["entity"]
    assert endpoint["attributes"]["module"] == "catalog"
    credential = _entity(
        client,
        project_id,
        entity_type="credential",
        name="wrapped:meta",
        attributes={"username": "**alice**.", "role": "(admin)."},
    )["entity"]
    assert credential["attributes"]["username"] == "alice"
    assert credential["attributes"]["role"] == "admin"


def test_policy_allowed_categories_clean_nested_wrappers() -> None:
    from cairn.server.state_models import EngagementPolicy

    policy = EngagementPolicy(
        allowed_categories=["(**web**)./", " auth ", "[recon]."]
    )
    assert policy.allowed_categories == ["web", "auth", "recon"]


def test_state_accepts_trailing_commas_in_stringified_payload_fields(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/state-lenient-json",
        attributes='{"headers": {"Allow": "GET,",},}',
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["GET"]
    seeded = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": '[{"target_entity_id": "%s", "technique": "web/sqli", "http_method": "GET",},]'
            % endpoint["id"]
        },
    )
    assert seeded.status_code == 200, seeded.text
    assert seeded.json()[0]["http_method"] == "GET"


def test_coverage_update_accepts_status_aliases(client: TestClient, project_id: str) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/status-alias",
    )["entity"]
    updated = client.put(
        f"/projects/{project_id}/state/coverage/{endpoint['id']}/web/sqli",
        json={"status": "**safe**."},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["status"] == "not_vulnerable"
    inconclusive = client.put(
        f"/projects/{project_id}/state/coverage/{endpoint['id']}/web/xss",
        json={"status": "inconclusive"},
    )
    assert inconclusive.status_code == 200, inconclusive.text
    assert inconclusive.json()["status"] == "error"


def test_state_accepts_common_verified_and_login_attribute_aliases(
    client: TestClient, project_id: str
) -> None:
    credential = _entity(
        client,
        project_id,
        entity_type="credential",
        name="alias:state-user",
        attributes={"login": "<alice>", "isVerified": "confirmed"},
    )["entity"]
    assert credential["attributes"]["username"] == "alice"
    assert credential["attributes"]["verified"] is True


def test_state_splits_method_and_parameter_strings_with_query_and_pipe_separators(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/state-string-lists",
        attributes={
            "methods": "GET|POST",
            "params": "?id=1&page=2|sort=asc",
        },
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["GET", "POST"]
    assert endpoint["attributes"]["params"] == ["id", "page", "sort"]


def test_coverage_update_resolves_identity_from_credential_name_prefix(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/prefix-identity-state",
    )["entity"]
    credential = _entity(
        client,
        project_id,
        entity_type="credential",
        name="alice:secret",
    )["entity"]
    updated = client.put(
        f"/projects/{project_id}/state/coverage/{endpoint['id']}/web/sqli",
        json={"status": "vulnerable", "identity_id": "alice"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["identity_id"] == credential["id"]


def test_state_accepts_additional_method_param_and_role_attribute_aliases(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/state-alias-attrs",
        attributes={
            "supportedMethods": ["GET", "PATCH"],
            "pathParams": ["slug"],
        },
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["GET", "PATCH"]
    assert endpoint["attributes"]["params"] == ["slug"]
    credential = _entity(
        client,
        project_id,
        entity_type="credential",
        name="alias:state-role",
        attributes={"privileges": "(staff)."},
    )["entity"]
    assert credential["attributes"]["role"] == "staff"


def test_state_clear_markers_tolerate_nested_wrappers_and_punctuation(
    client: TestClient, project_id: str
) -> None:
    first = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/clear-marker",
        attributes={"module": "catalog", "role": "admin"},
    )["entity"]
    assert first["attributes"]["module"] == "catalog"
    cleared = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/clear-marker",
        attributes={"module": "**.**", "role": "(...)."},
    )["entity"]
    assert "module" not in cleared["attributes"]
    assert "role" not in cleared["attributes"]


def test_inventory_lists_clean_nested_wrappers_and_punctuation(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "modules": ["**`catalog`**."],
            "hosts": ["**app.test**."],
            "domains": ["`app.example.test`."],
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    names = {(entity["entity_type"], entity["name"]) for entity in state["entities"]}
    assert ("module", "catalog") in names
    assert ("host", "app.test") in names
    assert ("domain", "app.example.test") in names


def test_state_strips_bom_from_entity_names_and_scopes(client: TestClient, project_id: str) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="\ufeff`https://app.test/bom-state`",
        attributes={"methods": ["\ufeff`get`"], "params": ["\ufeffid"]},
    )["entity"]
    assert endpoint["name"] == "https://app.test/bom-state"
    assert endpoint["attributes"]["methods"] == ["GET"]
    assert endpoint["attributes"]["params"] == ["id"]


def test_state_derives_methods_from_nested_request_metadata(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/request-metadata-state",
        attributes={"request": {"method": "PATCH"}},
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["PATCH"]


def test_state_extracts_parameters_from_nested_request_metadata(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/request-params-state",
        attributes={
            "request": {
                "url": "https://app.test/request-params-state?q=1",
                "query": {"filter": "name", "page": 2},
            }
        },
    )["entity"]
    assert endpoint["attributes"]["params"] == ["filter", "page", "q"]


def test_state_extracts_parameters_from_request_body_metadata(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/request-body-params-state",
        attributes={
            "request": {
                "json": {"username": "alice", "role": "admin"},
                "form": "remember=1&next=%2Fhome",
            }
        },
    )["entity"]
    assert endpoint["attributes"]["params"] == ["next", "remember", "role", "username"]


def test_state_unwraps_entity_names_with_trailing_punctuation_but_preserves_plain_ones(
    client: TestClient, project_id: str
) -> None:
    wrapped = _entity(
        client,
        project_id,
        entity_type="credential",
        name="**`wrapped:pass`**.",
    )["entity"]
    plain = _entity(
        client,
        project_id,
        entity_type="credential",
        name="plain:pass.",
    )["entity"]
    assert wrapped["name"] == "wrapped:pass"
    assert plain["name"] == "plain:pass."


def test_state_maps_confidence_words_to_scores(client: TestClient, project_id: str) -> None:
    medium = _entity(
        client,
        project_id,
        entity_type="host",
        name="10.0.0.21",
        confidence="medium",
    )["entity"]
    low = _entity(
        client,
        project_id,
        entity_type="host",
        name="10.0.0.22",
        confidence="(low).",
    )["entity"]
    assert medium["confidence"] == pytest.approx(0.7)
    assert low["confidence"] == pytest.approx(0.4)


def test_state_strips_bom_from_header_values(client: TestClient, project_id: str) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/bom-header-value-state",
        attributes={"headers": {"X-Test": "\ufeffvalue"}},
    )["entity"]
    assert endpoint["attributes"]["headers"]["X-Test"] == "value"


def test_state_extracts_parameters_from_route_template_metadata(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/state-users",
        attributes={
            "pathTemplate": "/users/{user_id}/posts/<int:post_id>",
            "route": "/items/:item_id",
        },
    )["entity"]
    assert endpoint["attributes"]["params"] == ["item_id", "post_id", "user_id"]


def test_state_confidence_word_variants_and_synonyms_map_consistently(
    client: TestClient, project_id: str
) -> None:
    likely = _entity(
        client,
        project_id,
        entity_type="host",
        name="10.0.0.41",
        confidence="very-high",
    )["entity"]
    possible = _entity(
        client,
        project_id,
        entity_type="host",
        name="10.0.0.42",
        confidence="**possible**.",
    )["entity"]
    assert likely["confidence"] == pytest.approx(1.0)
    assert possible["confidence"] == pytest.approx(0.7)


def test_state_infers_methods_from_request_line_metadata(client: TestClient, project_id: str) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/request-line-state",
        attributes={"requestLine": "DELETE /api/users/1 HTTP/1.1"},
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["DELETE"]


def test_state_infers_methods_from_method_override_headers(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/method-override-state",
        attributes={"headers": {"X-HTTP-Method-Override": "PATCH"}},
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["PATCH"]


def test_state_ignores_malformed_json_request_parameter_values(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/malformed-request-params-state",
        attributes={"request": {"query": "[not json"}},
    )["entity"]
    assert "params" not in endpoint["attributes"]


def test_processed_observation_decodes_stringified_innovation_items(
    client: TestClient, project_id: str
) -> None:
    stored = client.post(
        f"/projects/{project_id}/state/observations",
        json={"worker_name": "w1", "raw_text": "raw"},
    )
    oid = stored.json()["id"]
    response = client.post(
        f"/projects/{project_id}/state/observations/{oid}/processed",
        json={
            "structured": '{"entities": [], }',
            "innovations": [
                '{"kind": "new_entity", "entity_id": "e001", }',
                {"kind": "attribute_update"},
            ],
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["structured"] == {"entities": []}
    assert body["innovations"] == [
        {"kind": "new_entity", "entity_id": "e001"},
        {"kind": "attribute_update"},
    ]


def test_state_extracts_form_methods_and_parameters_from_html_bodies(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/html-forms-state",
        attributes={
            "response": {
                "body": "<form method='post'><input name='username'></form><form><input name=q></form>"
            }
        },
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["GET", "POST"]
    assert endpoint["attributes"]["params"] == ["q", "username"]


def test_state_promotes_flat_standard_header_fields_into_headers(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/flat-header-state",
        attributes={"Allow": "GET, POST", "Location": "/next-state"},
    )["entity"]
    assert endpoint["attributes"]["headers"] == {
        "Allow": "GET, POST",
        "Location": "/next-state",
    }
    assert endpoint["attributes"]["methods"] == ["GET", "POST"]
    assert "Allow" not in endpoint["attributes"]
    assert "Location" not in endpoint["attributes"]


def test_policy_scope_cleans_nested_wrappers_and_trailing_punctuation() -> None:
    from cairn.server.state_models import EngagementPolicy

    policy = EngagementPolicy(
        scope=[
            "(**https://app.test/**).",
            "STEP 2: https://app.test/*,",
        ]
    )
    assert policy.scope == [
        "https://app.test/",
        "STEP 2: https://app.test/*",
    ]
    wildcard = EngagementPolicy(scope=["`https://app.test/*`."])
    assert wildcard.scope == ["https://app.test/*"]


def test_service_protocol_validation_and_trailing_slash_normalization(
    client: TestClient, project_id: str
) -> None:
    for bad_name in (
        "app.test:443/tcp/extra",
        "app.test:443/bad proto",
        "app.test:443/",
    ):
        if bad_name.endswith("/"):
            continue
        response = client.post(
            f"/projects/{project_id}/state/entities",
            json={"entity_type": "service", "name": bad_name, "attributes": {}},
        )
        assert response.status_code == 422, (bad_name, response.status_code)
    valid = _entity(
        client,
        project_id,
        entity_type="service",
        name="app.test:443/sctp/",
    )["entity"]
    assert valid["name"] == "app.test:443/sctp"


def test_coverage_seed_decodes_stringified_cell_items(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/stringified-cells",
    )["entity"]
    cell_json = (
        '{"target_entity_id": "%s", "technique": "web/sqli", "http_method": "GET",}'
        % endpoint["id"]
    )
    response = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={"cells": [cell_json]},
    )
    assert response.status_code == 200, response.text
    cell = response.json()[0]
    assert cell["technique"] == "web/sqli"
    assert cell["http_method"] == "GET"


def test_inventory_decodes_stringified_endpoint_and_credential_items(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                '{"url": "https://app.test/stringified-inventory", "methods": "GET|POST",}'
            ],
            "credentials": ['{"name": "stringified:cred", }'],
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    names = {(e["entity_type"], e["name"]) for e in state["entities"]}
    assert ("endpoint", "https://app.test/stringified-inventory") in names
    assert ("credential", "stringified:cred") in names


def test_state_confidence_percent_with_wrappers_around_number_only(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="host",
        name="10.0.0.52",
        confidence="(**75**)%;",
    )["entity"]
    assert endpoint["confidence"] == pytest.approx(0.75)


def test_observation_request_strips_bom_from_names_and_rejects_bom_only_raw_text(
    client: TestClient, project_id: str
) -> None:
    stored = client.post(
        f"/projects/{project_id}/state/observations",
        json={"worker_name": "\ufeffw1 ", "raw_text": "raw"},
    )
    assert stored.status_code == 201, stored.text
    assert stored.json()["worker_name"] == "w1"
    blank = client.post(
        f"/projects/{project_id}/state/observations",
        json={"worker_name": "w1", "raw_text": "\ufeff   "},
    )
    assert blank.status_code == 422


def test_state_seed_and_relation_entity_ids_trim_edge_punctuation(
    client: TestClient, project_id: str
) -> None:
    source = _entity(
        client,
        project_id,
        entity_type="host",
        name="10.0.0.61",
    )["entity"]["id"]
    target = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/edge-ids-target",
    )["entity"]["id"]
    seeded = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": [
                {
                    "target_entity_id": f"({target}).",
                    "technique": "web/sqli",
                }
            ]
        },
    )
    assert seeded.status_code == 200, seeded.text
    assert seeded.json()[0]["target_entity_id"] == target
    relation = client.post(
        f"/projects/{project_id}/state/relations",
        json={
            "from_entity_id": f"({source}).",
            "to_entity_id": f"**{target}**.",
            "relation_type": "points_to",
        },
    )
    assert relation.status_code == 201, relation.text
    assert relation.json()["from_entity_id"] == source
    assert relation.json()["to_entity_id"] == target


def test_state_accepts_descriptor_mappings_for_methods_and_parameters(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/descriptor-lists-state",
        attributes={
            "methods": [{"method": "PATCH"}],
            "params": [{"name": "id", "in": "query"}],
            "request": {"query": [{"name": "page", "in": "query"}]},
        },
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["PATCH"]
    assert endpoint["attributes"]["params"] == ["id", "page"]
    inventory = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "url": "https://app.test/descriptor-inventory",
                    "methods": '[{"method": "DELETE"}]',
                    "params": '[{"name": "slug", "in": "path"}]',
                }
            ]
        },
    )
    assert inventory.status_code == 200, inventory.text
    state = client.get(f"/projects/{project_id}/state").json()
    target = next(
        e for e in state["entities"] if e["name"] == "https://app.test/descriptor-inventory"
    )
    assert target["attributes"]["methods"] == ["DELETE"]
    assert target["attributes"]["params"] == ["slug"]


def test_state_drops_http_methods_with_embedded_whitespace(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/bad-methods-state",
        attributes={"methods": ["GET", "BAD METHOD", "POST"]},
    )["entity"]
    assert endpoint["attributes"]["methods"] == ["GET", "POST"]


def test_inventory_accepts_string_endpoint_and_credential_items(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": ["https://app.test/string-endpoint"],
            "credentials": ["string:credential"],
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"/projects/{project_id}/state").json()
    names = {(e["entity_type"], e["name"]) for e in state["entities"]}
    assert ("endpoint", "https://app.test/string-endpoint") in names
    assert ("credential", "string:credential") in names


def test_upsert_entity_accepts_certainty_and_score_confidence_aliases(
    client: TestClient, project_id: str
) -> None:
    certainty = _entity(
        client,
        project_id,
        entity_type="host",
        name="10.0.0.81",
        certainty="**85%**.",
    )["entity"]
    score = _entity(
        client,
        project_id,
        entity_type="host",
        name="10.0.0.82",
        score=0.6,
    )["entity"]
    assert certainty["confidence"] == pytest.approx(0.85)
    assert score["confidence"] == pytest.approx(0.6)


def test_upsert_entity_accepts_common_field_aliases(client: TestClient, project_id: str) -> None:
    response = client.post(
        f"/projects/{project_id}/state/entities",
        json={
            "type": "endpoint",
            "value": "https://app.test/alias-fields",
            "metadata": {"methods": ["get"], "params": ["id"]},
            "certainty": "high",
            "sourceFactId": "f001",
        },
    )
    assert response.status_code == 200, response.text
    entity = response.json()["entity"]
    assert entity["entity_type"] == "endpoint"
    assert entity["name"] == "https://app.test/alias-fields"
    assert entity["attributes"]["methods"] == ["GET"]
    assert entity["attributes"]["params"] == ["id"]
    assert entity["confidence"] == pytest.approx(1.0)
    assert entity["source_fact_id"] == "f001"


def test_state_scope_and_relation_requests_accept_common_field_aliases(
    client: TestClient, project_id: str
) -> None:
    source = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/alias-source",
    )["entity"]["id"]
    target = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/alias-target",
    )["entity"]["id"]
    seeded = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": [
                {
                    "targetEntityId": target,
                    "techniqueId": "web/sqli",
                    "httpMethod": "get",
                    "param": "id",
                    "score": 0.7,
                }
            ]
        },
    )
    assert seeded.status_code == 200, seeded.text
    cell = seeded.json()[0]
    assert cell["target_entity_id"] == target
    assert cell["http_method"] == "GET"
    assert cell["parameter"] == "id"
    assert cell["priority"] == pytest.approx(0.7)
    updated = client.put(
        f"/projects/{project_id}/state/coverage/{target}/web/sqli",
        json={
            "result": "safe",
            "httpMethod": "GET",
            "param": "id",
            "details": "checked",
        },
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["status"] == "not_vulnerable"
    assert updated.json()["http_method"] == "GET"
    assert updated.json()["parameter"] == "id"
    relation = client.post(
        f"/projects/{project_id}/state/relations",
        json={"from": source, "to": target, "kind": "links_to"},
    )
    assert relation.status_code == 201, relation.text
    observation = client.post(
        f"/projects/{project_id}/state/observations",
        json={"workerName": "w1", "rawText": "observed"},
    )
    assert observation.status_code == 201, observation.text
    assert observation.json()["worker_name"] == "w1"


def test_policy_and_inventory_models_accept_common_field_aliases(
    client: TestClient, project_id: str
) -> None:
    policy = client.put(
        f"/projects/{project_id}/state/policy",
        json={
            "allowedCategories": ["web"],
            "blockedTechniques": ["web/xss"],
            "coverageThreshold": "90%.",
        },
    )
    assert policy.status_code == 200, policy.text
    body = policy.json()["policy"]
    assert body["allowed_categories"] == ["web"]
    assert body["blocked_techniques"] == ["web/xss"]
    assert body["coverage_threshold"] == pytest.approx(0.9)
    inventory = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "uri": "https://app.test/alias-inventory",
                    "verbs": "GET|POST",
                    "parameters": [{"name": "id"}],
                    "metadata": {"module": "aliasmod"},
                }
            ],
            "credentials": [
                {
                    "value": "alias:cred",
                    "privilege": "staff",
                    "attrs": {"verified": "confirmed"},
                }
            ],
        },
    )
    assert inventory.status_code == 200, inventory.text
    state = client.get(f"/projects/{project_id}/state").json()
    endpoint = next(
        e for e in state["entities"] if e["name"] == "https://app.test/alias-inventory"
    )
    assert endpoint["attributes"]["methods"] == ["GET", "POST"]
    assert endpoint["attributes"]["params"] == ["id"]
    assert endpoint["attributes"]["module"] == "aliasmod"
    credential = next(
        e for e in state["entities"] if e["name"] == "alias:cred"
    )
    assert credential["attributes"]["role"] == "staff"
    assert credential["attributes"]["verified"] is True


def test_inventory_request_accepts_common_collection_aliases(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "hostnames": ["10.0.0.91"],
            "fqdns": ["alias.example.test"],
            "cidrs": ["10.0.0.92/32"],
            "svcs": ["10.0.0.91:80/tcp"],
            "urls": ["https://app.test/alias-url"],
            "creds": ["alias-collection:cred"],
        },
    )
    assert response.status_code == 200, response.text
    names = {
        (entity["entity_type"], entity["name"])
        for entity in client.get(f"/projects/{project_id}/state").json()["entities"]
    }
    assert ("host", "10.0.0.91") in names
    assert ("domain", "alias.example.test") in names
    assert ("network", "10.0.0.92/32") in names
    assert ("service", "10.0.0.91:80/tcp") in names
    assert ("endpoint", "https://app.test/alias-url") in names
    assert ("credential", "alias-collection:cred") in names


def test_processed_observation_accepts_field_aliases(client: TestClient, project_id: str) -> None:
    stored = client.post(
        f"/projects/{project_id}/state/observations",
        json={"workerName": "w1", "rawText": "raw"},
    )
    oid = stored.json()["id"]
    response = client.post(
        f"/projects/{project_id}/state/observations/{oid}/processed",
        json={
            "data": {"entities": []},
            "updates": [{"kind": "attribute_update"}],
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["structured"] == {"entities": []}
    assert body["innovations"] == [{"kind": "attribute_update"}]


def test_inventory_endpoint_accepts_uri_method_and_param_field_aliases(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "endpoints": [
                {
                    "endpointUrl": "https://app.test/alias-openapi",
                    "httpMethods": "GET|POST",
                    "queryParams": {"id": "query", "page": 2},
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    endpoint = next(
        entity
        for entity in client.get(f"/projects/{project_id}/state").json()["entities"]
        if entity["name"] == "https://app.test/alias-openapi"
    )
    assert endpoint["attributes"]["methods"] == ["GET", "POST"]
    assert endpoint["attributes"]["params"] == ["id", "page"]


def test_inventory_credential_synthesizes_name_and_metadata_from_auth_fields(
    client: TestClient, project_id: str
) -> None:
    response = client.post(
        f"/projects/{project_id}/state/inventory",
        json={
            "credentials": [
                {
                    "username": "**dana**.",
                    "password": "`secret`.",
                    "role": "user",
                }
            ]
        },
    )
    assert response.status_code == 200, response.text
    credential = next(
        entity
        for entity in client.get(f"/projects/{project_id}/state").json()["entities"]
        if entity["entity_type"] == "credential"
    )
    assert credential["name"] == "dana:secret"
    assert credential["attributes"]["username"] == "dana"
    assert credential["attributes"]["password"] == "secret"
    assert credential["attributes"]["role"] == "user"


def test_state_accepts_module_and_argument_attribute_aliases(
    client: TestClient, project_id: str
) -> None:
    endpoint = _entity(
        client,
        project_id,
        entity_type="endpoint",
        name="https://app.test/module-alias-state",
        attributes={"moduleName": "catalog", "args": ["id", "q"]},
    )["entity"]
    assert endpoint["attributes"]["module"] == "catalog"
    assert endpoint["attributes"]["params"] == ["id", "q"]


def test_evidence_frontier_budget_supervisor_and_policy_history_api(
    client: TestClient, project_id: str
) -> None:
    endpoint_id = _entity(
        client, project_id, entity_type="endpoint", name="https://app.test/api/items"
    )["entity"]["id"]
    seed = client.post(
        f"/projects/{project_id}/state/coverage/seed",
        json={
            "cells": [
                {
                    "target_entity_id": endpoint_id,
                    "technique": "web/sqli",
                    "http_method": "GET",
                    "parameter": "id",
                    "priority": 0.8,
                }
            ]
        },
    )
    assert seed.status_code == 200, seed.text
    initial = client.put(
        f"/projects/{project_id}/state/coverage/{endpoint_id}/web/sqli",
        json={
            "status": "vulnerable",
            "identity_id": "anonymous",
            "http_method": "GET",
            "parameter": "id",
            "confidence": 0.6,
            "verification": "claimed",
        },
    )
    assert initial.status_code == 200, initial.text
    assert initial.json()["attempts"] == 1

    evidence_response = client.post(
        f"/projects/{project_id}/state/evidence",
        json={
            "worker_name": "w1",
            "kind": "http",
            "target_entity_id": endpoint_id,
            "technique": "web/sqli",
            "identity_id": "anonymous",
            "http_method": "GET",
            "parameter": "id",
            "verdict": "vulnerable",
            "request": {"method": "GET", "url": "https://app.test/api/items?id=1"},
            "response": {"status": 200, "body": "sql error"},
            "summary": "boolean/time payload confirmed SQLi",
            "content_hash": "sha256:abc",
            "tool": "http",
        },
    )
    assert evidence_response.status_code == 201, evidence_response.text
    evidence = evidence_response.json()
    assert evidence["id"] == "ev001"
    assert evidence["request"]["method"] == "GET"
    assert evidence["response"]["status"] == 200

    listed = client.get(
        f"/projects/{project_id}/state/evidence",
        params={"target_entity_id": endpoint_id, "technique": "web/sqli"},
    )
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()] == ["ev001"]

    verified = client.put(
        f"/projects/{project_id}/state/coverage/{endpoint_id}/web/sqli",
        json={
            "status": "vulnerable",
            "identity_id": "anonymous",
            "http_method": "GET",
            "parameter": "id",
            "confidence": "85%",
            "verification": "verified",
            "evidence_ids": ["ev001"],
            "scope_conditions": {"identity": "anonymous", "method": "GET"},
        },
    )
    assert verified.status_code == 200, verified.text
    verified_body = verified.json()
    assert verified_body["verification"] == "verified"
    assert verified_body["confidence"] == pytest.approx(0.85)
    assert verified_body["evidence_ids"] == ["ev001"]
    assert verified_body["scope_conditions"] == {
        "identity": "anonymous",
        "method": "GET",
    }

    policy = client.put(
        f"/projects/{project_id}/state/policy",
        params={"author": "copilot", "note": "enable verification"},
        json={
            "mode": "hybrid",
            "require_verification": True,
            "max_probes": 10,
            "max_wall_seconds": 600,
            "risk_threshold": 0.2,
            "scheduler": "voi",
        },
    )
    assert policy.status_code == 200, policy.text
    assert policy.json()["version"] == 1
    second_policy = client.put(
        f"/projects/{project_id}/state/policy",
        params={"author": "human", "note": "tighten"},
        json={"mode": "coverage", "risk_threshold": 0.1},
    )
    assert second_policy.json()["version"] == 2
    history = client.get(f"/projects/{project_id}/state/policy/history").json()
    assert [item["version"] for item in history] == [2, 1]
    assert history[1]["author"] == "copilot"
    assert history[1]["note"] == "enable verification"

    frontier = client.get(f"/projects/{project_id}/state/frontier").json()
    assert frontier["total_cells"] == 1
    assert frontier["verified_vulnerable_cells"] == 1
    assert frontier["unverified_vulnerable_cells"] == 0
    assert frontier["by_technique"]["web/sqli"]["verified_vulnerable"] == 1

    budget = client.get(f"/projects/{project_id}/state/budget").json()
    assert budget["probes_used"] == 1
    assert budget["max_probes"] is None

    evaluation = client.get(f"/projects/{project_id}/state/evaluation").json()
    assert evaluation["verified_vulnerable"] == 1
    assert evaluation["total_cells"] == 1
    assert evaluation["convergence_ready"] is True

    supervisor = client.get(f"/projects/{project_id}/state/supervisor").json()
    assert supervisor["policy_version"] == 2
    assert supervisor["verified_vulnerable"] == 1
    assert supervisor["evaluation"]["verified_vulnerable"] == 1
    assert supervisor["recommendations"]

    dashboard = client.get(
        f"/projects/{project_id}/state/dashboard", params={"observations": 5}
    ).json()
    assert dashboard["frontier"]["verified_vulnerable_cells"] == 1
    assert dashboard["budget"]["probes_used"] == 1
    assert dashboard["supervisor"]["policy_version"] == 2


def test_verified_contradiction_can_downgrade_false_positive_claim(
    client: TestClient, project_id: str
) -> None:
    endpoint_id = _entity(
        client, project_id, entity_type="endpoint", name="https://app.test/false-positive"
    )["entity"]["id"]
    url = f"/projects/{project_id}/state/coverage/{endpoint_id}/web/xss"
    claimed = client.put(
        url,
        json={"status": "vulnerable", "identity_id": "anonymous", "parameter": "q"},
    )
    assert claimed.status_code == 200
    corrected = client.put(
        url,
        json={
            "status": "not_vulnerable",
            "identity_id": "anonymous",
            "parameter": "q",
            "verification": "contradicted",
            "result_summary": "independent verification found no reflection",
        },
    )
    assert corrected.status_code == 200, corrected.text
    assert corrected.json()["status"] == "not_vulnerable"
    assert corrected.json()["verification"] == "contradicted"
    frontier = client.get(f"/projects/{project_id}/state/frontier").json()
    assert frontier["contradicted_or_false_positive_cells"] == 1
    supervisor = client.get(f"/projects/{project_id}/state/supervisor").json()
    assert supervisor["false_positive_claims"] == 1


def test_usage_endpoint_accumulates_tokens_tools_and_exhausts_token_budget(
    client: TestClient, project_id: str
) -> None:
    policy = client.put(
        f"/projects/{project_id}/state/policy", json={"max_tokens": 100}
    )
    assert policy.status_code == 200
    first = client.post(
        f"/projects/{project_id}/state/usage",
        json={
            "prompt_tokens": 40,
            "completion_tokens": 40,
            "tool_calls": 3,
            "worker_runs": 1,
            "wall_ms": 250,
        },
    )
    assert first.status_code == 200, first.text
    first_body = first.json()
    assert first_body["tokens_used"] == 80
    assert first_body["max_tokens"] == 100
    assert first_body["remaining_tokens"] == 20
    assert first_body["tool_calls"] == 3
    assert first_body["exhausted"] is False
    second = client.post(
        f"/projects/{project_id}/state/usage",
        json={"total_tokens": 20, "tool_calls": 2, "worker_runs": 1},
    )
    assert second.status_code == 200, second.text
    second_body = second.json()
    assert second_body["tokens_used"] == 100
    assert second_body["remaining_tokens"] == 0
    assert second_body["tool_calls"] == 5
    assert second_body["exhausted"] is True
    assert second_body["exhaustion_reason"] == "token budget exhausted"
    budget = client.get(f"/projects/{project_id}/state/budget").json()
    assert budget["tokens_used"] == 100
    assert budget["exhausted"] is True
