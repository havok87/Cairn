from __future__ import annotations

from fastapi.testclient import TestClient
import pytest

from cairn.server import db
from cairn.server.app import app
from cairn.server.models import CompleteRequest, CreateIntentRequest, UpdateProjectStatusRequest


@pytest.fixture
def client(tmp_path, monkeypatch) -> TestClient:
    monkeypatch.setattr(db, "_db_path", None)
    db.configure(tmp_path / "cairn.db")
    with TestClient(app) as test_client:
        yield test_client


def _create_project(client: TestClient) -> str:
    response = client.post(
        "/projects",
        json={
            "title": "test",
            "origin": "starting point",
            "goal": "finish",
            "hints": [{"content": "initial clue", "creator": "human"}],
        },
    )
    assert response.status_code == 201
    assert response.json()["project"]["bootstrap_enabled"] is True
    return response.json()["project"]["id"]


def test_project_workflow_create_conclude_complete_and_reopen(client: TestClient) -> None:
    project_id = _create_project(client)

    response = client.post(
        f"/projects/{project_id}/intents",
        json={"from": ["origin"], "description": "investigate", "creator": "reasoner", "worker": None},
    )
    assert response.status_code == 201
    assert response.json()["id"] == "i001"

    response = client.post(
        f"/projects/{project_id}/intents/i001/heartbeat",
        json={"worker": "explorer"},
    )
    assert response.status_code == 200
    assert response.json()["worker"] == "explorer"

    response = client.post(
        f"/projects/{project_id}/intents/i001/conclude",
        json={"worker": "explorer", "description": "new fact"},
    )
    assert response.status_code == 200
    assert response.json()["fact"] == {"id": "f001", "description": "new fact"}

    response = client.post(
        f"/projects/{project_id}/complete",
        json={"from": ["f001"], "description": "solved", "worker": "reasoner"},
    )
    assert response.status_code == 200
    assert response.json()["to"] == "goal"

    response = client.post(
        f"/projects/{project_id}/reopen",
        json={"description": "human correction", "creator": "human"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["project"]["status"] == "active"
    assert payload["fact"] == {"id": "f002", "description": "human correction"}
    assert payload["intent"]["from"] == ["f001"]
    assert payload["intent"]["to"] == "f002"


def test_create_project_deduplicates_inline_hints(client: TestClient) -> None:
    response = client.post(
        "/projects",
        json={
            "title": "dup hints",
            "origin": "10.0.0.1",
            "goal": "assess",
            "hints": [
                {"content": "check login", "creator": "human"},
                {"content": " check login ", "creator": "human"},
                {"content": "CHECK LOGIN", "creator": "HUMAN"},
                {"content": "check login", "creator": "other"},
            ],
        },
    )
    assert response.status_code == 201, response.text
    hints = response.json()["hints"]
    assert [(h["content"], h["creator"]) for h in hints] == [
        ("check login", "human"),
        ("check login", "other"),
    ]


def test_update_project_status_normalizes_case_and_whitespace() -> None:
    assert UpdateProjectStatusRequest(status=" STOPPED ").status == "stopped"
    assert UpdateProjectStatusRequest(status="“<**ACTIVE.**>”").status == "active"


def test_project_hints_keep_creation_order_with_same_timestamp(client: TestClient) -> None:
    response = client.post(
        "/projects",
        json={
            "title": "ordered hints",
            "origin": "10.0.0.1",
            "goal": "assess",
            "hints": [
                {"content": "first hint", "creator": "human"},
                {"content": "second hint", "creator": "human"},
            ],
        },
    )
    assert response.status_code == 201, response.text
    pid = response.json()["project"]["id"]
    fetched = client.get(f"/projects/{pid}").json()
    assert [h["content"] for h in fetched["hints"]] == ["first hint", "second hint"]
    exported = client.get(f"/projects/{pid}/export?format=yaml").text
    assert exported.index("first hint") < exported.index("second hint")


def test_intent_and_complete_requests_deduplicate_fact_ids() -> None:
    intent = CreateIntentRequest.model_validate(
        {"from": [" f002 ", "f002", "f001"], "description": "d", "creator": "c"}
    )
    assert intent.from_ == ["f002", "f001"]
    completion = CompleteRequest.model_validate(
        {"from": ["f001", " f001 ", "f002"], "description": "done", "worker": "w"}
    )
    assert completion.from_ == ["f001", "f002"]


def test_stopping_project_releases_claims_and_reason_but_keeps_hints_writable(client: TestClient) -> None:
    project_id = _create_project(client)
    client.post(
        f"/projects/{project_id}/intents",
        json={"from": ["origin"], "description": "work", "creator": "worker-a", "worker": "worker-a"},
    )
    client.post(
        f"/projects/{project_id}/reason/claim",
        json={"worker": "worker-b", "trigger": "facts:2->3"},
    )

    response = client.put(f"/projects/{project_id}/status", json={"status": "stopped"})
    assert response.status_code == 200
    assert response.json()["reason"] is None

    detail = client.get(f"/projects/{project_id}").json()
    assert detail["intents"][0]["worker"] is None
    assert client.post(
        f"/projects/{project_id}/hints",
        json={"content": "manual note", "creator": "human"},
    ).status_code == 201
    assert client.post(
        f"/projects/{project_id}/intents",
        json={"from": ["origin"], "description": "blocked", "creator": "reasoner", "worker": None},
    ).status_code == 403


def test_intent_creation_rejects_goal_source_and_mismatched_initial_worker(client: TestClient) -> None:
    project_id = _create_project(client)

    assert client.post(
        f"/projects/{project_id}/intents",
        json={"from": ["goal"], "description": "invalid", "creator": "reasoner", "worker": None},
    ).status_code == 400
    assert client.post(
        f"/projects/{project_id}/intents",
        json={"from": ["origin"], "description": "invalid", "creator": "reasoner", "worker": "explorer"},
    ).status_code == 400


def test_settings_and_export_are_backed_by_the_same_database(client: TestClient) -> None:
    project_id = _create_project(client)

    response = client.put("/settings", json={"intent_timeout": 30, "reason_timeout": 45})
    assert response.status_code == 200
    assert client.get("/settings").json() == {"intent_timeout": 30, "reason_timeout": 45}

    exported = client.get(f"/projects/{project_id}/export?format=yaml")
    assert exported.status_code == 200
    assert "origin: starting point" in exported.text
    assert "goal: finish" in exported.text
    assert client.get(f"/projects/{project_id}/export?format=YAML").status_code == 200
    assert client.get(f"/projects/{project_id}/export?format=invalid").status_code == 400


def test_expired_intent_and_reason_leases_can_be_reclaimed(client: TestClient) -> None:
    project_id = _create_project(client)
    client.post(
        f"/projects/{project_id}/intents",
        json={"from": ["origin"], "description": "work", "creator": "worker-a", "worker": "worker-a"},
    )
    client.post(
        f"/projects/{project_id}/reason/claim",
        json={"worker": "worker-a", "trigger": "bootstrap"},
    )
    with db.get_conn() as conn:
        conn.execute(
            "UPDATE intents SET last_heartbeat_at = '2000-01-01T00:00:00Z' WHERE project_id = ?",
            (project_id,),
        )
        conn.execute(
            "UPDATE projects SET reason_last_heartbeat_at = '2000-01-01T00:00:00Z' WHERE id = ?",
            (project_id,),
        )

    response = client.post(
        f"/projects/{project_id}/intents/i001/heartbeat",
        json={"worker": "worker-b"},
    )
    assert response.status_code == 200
    assert response.json()["worker"] == "worker-b"

    response = client.post(
        f"/projects/{project_id}/reason/claim",
        json={"worker": "worker-b", "trigger": "facts:2->3"},
    )
    assert response.status_code == 200
    assert response.json()["reason"]["worker"] == "worker-b"


def test_live_reason_lease_rejects_competing_worker(client: TestClient) -> None:
    project_id = _create_project(client)
    assert client.post(
        f"/projects/{project_id}/reason/claim",
        json={"worker": "worker-a", "trigger": "bootstrap"},
    ).status_code == 200

    response = client.post(
        f"/projects/{project_id}/reason/claim",
        json={"worker": "worker-b", "trigger": "facts:2->3"},
    )

    assert response.status_code == 409
    assert "worker-a" in response.json()["detail"]


def test_project_creation_persists_disabled_bootstrap_and_exports_it(client: TestClient) -> None:
    response = client.post(
        "/projects",
        json={
            "title": "no bootstrap",
            "origin": "start",
            "goal": "finish",
            "bootstrap_enabled": False,
        },
    )

    assert response.status_code == 201
    project_id = response.json()["project"]["id"]
    assert client.get(f"/projects/{project_id}").json()["project"]["bootstrap_enabled"] is False
    assert "bootstrap_enabled: false" in client.get(f"/projects/{project_id}/export?format=yaml").text


def test_project_creation_rejects_invalid_bootstrap_enabled(client: TestClient) -> None:
    response = client.post(
        "/projects",
        json={
            "title": "invalid bootstrap",
            "origin": "start",
            "goal": "finish",
            "bootstrap_enabled": "sometimes",
        },
    )

    assert response.status_code == 422


def test_models_strip_bom_from_required_text_fields() -> None:
    from cairn.server.models import (
        CreateHintRequest,
        CreateProjectRequest,
        UpdateProjectTitleRequest,
    )

    hint = CreateHintRequest(content="\ufeffcheck login", creator="\ufeffalice")
    assert hint.content == "check login"
    assert hint.creator == "alice"
    project = CreateProjectRequest(
        title="\ufeffAssessment",
        origin="\ufeffhttps://app.test/",
        goal="\ufeffFind issues",
    )
    assert project.title == "Assessment"
    assert project.origin == "https://app.test/"
    assert project.goal == "Find issues"
    assert UpdateProjectTitleRequest(title="\ufeffNew title").title == "New title"


def test_models_strip_bom_and_wrappers_from_worker_text_and_fact_ids() -> None:
    from cairn.server.models import (
        CompleteRequest,
        ConcludeRequest,
        HeartbeatRequest,
        ReasonClaimRequest,
    )

    assert HeartbeatRequest(worker="\ufeffw1").worker == "w1"
    assert ReasonClaimRequest(worker="\ufeffw1", trigger="\ufeffmanual").trigger == "manual"
    conclude = ConcludeRequest(worker="\ufeffw1", description="\ufeffdone")
    assert conclude.description == "done"
    complete = CompleteRequest.model_validate(
        {"from": ["`f001`.", " f001 "], "description": "\ufeffdone", "worker": "\ufeffw1"}
    )
    assert complete.from_ == ["f001"]
    assert complete.description == "done"


def test_models_accept_common_field_aliases() -> None:
    from cairn.server.models import (
        CompleteRequest,
        ConcludeRequest,
        CreateHintRequest,
        CreateIntentRequest,
        CreateProjectRequest,
        ReopenRequest,
        UpdateProjectStatusRequest,
        UpdateProjectTitleRequest,
    )

    hint = CreateHintRequest.model_validate({"text": "check admin", "author": "alice"})
    assert hint.content == "check admin"
    assert hint.creator == "alice"
    assert CreateHintRequest.model_validate(
        {"message": "check body", "creator": "alice"}
    ).content == "check body"
    assert CreateHintRequest.model_validate(
        {"content": "check owner", "owner": "bob"}
    ).creator == "bob"
    project = CreateProjectRequest.model_validate(
        {
            "title": "Assessment",
            "target": "https://app.test/",
            "objective": "Find issues",
            "bootstrapEnabled": False,
        }
    )
    assert project.origin == "https://app.test/"
    assert project.goal == "Find issues"
    assert project.bootstrap_enabled is False
    alias_project = CreateProjectRequest.model_validate(
        {
            "projectName": "Alias Assessment",
            "scope": "https://alias.test/",
            "task": "Assess API",
            "bootstrap": False,
        }
    )
    assert alias_project.title == "Alias Assessment"
    assert alias_project.origin == "https://alias.test/"
    assert alias_project.goal == "Assess API"
    assert alias_project.bootstrap_enabled is False
    assert UpdateProjectStatusRequest.model_validate(
        {"state": "paused"}
    ).status == "stopped"
    assert UpdateProjectStatusRequest.model_validate(
        {"value": "running"}
    ).status == "active"
    assert UpdateProjectTitleRequest.model_validate(
        {"projectName": "Renamed"}
    ).title == "Renamed"
    intent = CreateIntentRequest.model_validate(
        {"sources": ["f001"], "text": "probe", "author": "alice"}
    )
    assert intent.from_ == ["f001"]
    assert intent.description == "probe"
    assert ConcludeRequest.model_validate(
        {"worker": "w1", "summary": "done"}
    ).description == "done"
    assert ConcludeRequest.model_validate(
        {"worker": "w1", "note": "noted"}
    ).description == "noted"
    complete = CompleteRequest.model_validate(
        {"sources": ["f001"], "details": "done", "worker": "w1"}
    )
    assert complete.from_ == ["f001"]
    assert complete.description == "done"
    assert CompleteRequest.model_validate(
        {"facts": ["f002"], "details": "facts done", "worker": "w1"}
    ).from_ == ["f002"]
    assert CreateIntentRequest.model_validate(
        {"evidence": ["f003"], "text": "probe", "author": "alice"}
    ).from_ == ["f003"]
    assert ReopenRequest.model_validate(
        {"reason": "retry", "author": "alice"}
    ).description == "retry"
    assert ReopenRequest.model_validate(
        {"note": "retry note", "author": "alice"}
    ).description == "retry note"


def test_models_accept_worker_and_status_field_aliases() -> None:
    from cairn.server.models import (
        CompleteRequest,
        ConcludeRequest,
        HeartbeatRequest,
        ReasonClaimRequest,
        UpdateProjectStatusRequest,
        UpdateProjectTitleRequest,
    )

    assert HeartbeatRequest.model_validate({"workerName": "w1"}).worker == "w1"
    assert HeartbeatRequest.model_validate({"agent": "runner-1"}).worker == "runner-1"
    claim = ReasonClaimRequest.model_validate({"workerName": "w1", "reason": "retry"})
    assert claim.worker == "w1"
    assert claim.trigger == "retry"
    assert ConcludeRequest.model_validate(
        {"workerName": "w1", "summary": "done"}
    ).worker == "w1"
    assert CompleteRequest.model_validate(
        {"from": ["f001"], "details": "done", "workerName": "w1"}
    ).worker == "w1"
    assert UpdateProjectStatusRequest.model_validate({"state": "stopped"}).status == "stopped"
    assert UpdateProjectTitleRequest.model_validate({"text": "New"}).title == "New"
