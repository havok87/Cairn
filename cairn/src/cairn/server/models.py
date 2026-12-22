from __future__ import annotations

import re
from typing import Any
from typing import Literal

from pydantic import AliasChoices, BaseModel, Field, field_validator

from cairn.dispatcher.observer.extractor import clean_edge_wrapped_token


def _clean_required_text(value: str) -> str:
    text = value.lstrip("\ufeff").strip()
    if not text:
        raise ValueError("must not be empty")
    return text


def _clean_fact_id_list(values: list[str]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in values:
        text = clean_edge_wrapped_token(item).strip()
        if not text:
            raise ValueError("fact ids must not be empty")
        if text in seen:
            continue
        seen.add(text)
        cleaned.append(text)
    return cleaned


class Settings(BaseModel):
    intent_timeout: int = Field(ge=5)
    reason_timeout: int = Field(ge=5)


class Fact(BaseModel):
    id: str
    description: str


class Intent(BaseModel):
    id: str
    from_: list[str] = Field(alias="from")
    to: str | None = None
    description: str
    creator: str
    worker: str | None = None
    last_heartbeat_at: str | None = None
    created_at: str
    concluded_at: str | None = None

    model_config = {"populate_by_name": True}


class Hint(BaseModel):
    id: str
    content: str
    creator: str
    created_at: str


class ProjectReason(BaseModel):
    worker: str
    trigger: str
    started_at: str
    last_heartbeat_at: str


class ProjectMeta(BaseModel):
    id: str
    title: str
    status: Literal["active", "stopped", "completed"]
    bootstrap_enabled: bool
    created_at: str
    reason: ProjectReason | None = None


class ProjectSummary(ProjectMeta):
    fact_count: int
    intent_count: int
    working_intent_count: int
    unclaimed_intent_count: int
    hint_count: int


class ProjectDetail(BaseModel):
    project: ProjectMeta
    facts: list[Fact]
    intents: list[Intent]
    hints: list[Hint]


class CreateHintInline(BaseModel):
    content: str = Field(
        validation_alias=AliasChoices("content", "text", "hint", "message", "body", "description")
    )
    creator: str = Field(validation_alias=AliasChoices("creator", "author", "user", "owner", "sender", "created_by", "createdBy"))

    @field_validator("content", "creator")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        return _clean_required_text(value)


class CreateProjectRequest(BaseModel):
    title: str = Field(
        validation_alias=AliasChoices(
            "title", "name", "value", "project", "projectName", "project_name"
        )
    )
    origin: str = Field(
        validation_alias=AliasChoices(
            "origin", "target", "url", "scope", "originUrl", "origin_url"
        )
    )
    goal: str = Field(
        validation_alias=AliasChoices(
            "goal", "objective", "description", "task", "purpose"
        )
    )
    bootstrap_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "bootstrap_enabled", "bootstrapEnabled", "bootstrap"
        ),
    )
    hints: list[CreateHintInline] | None = None

    @field_validator("title", "origin", "goal")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        return _clean_required_text(value)

    @field_validator("hints")
    @classmethod
    def deduplicate_hints(cls, value: list[CreateHintInline] | None) -> list[CreateHintInline] | None:
        if value is None:
            return None
        unique: list[CreateHintInline] = []
        seen: set[tuple[str, str]] = set()
        for hint in value:
            key = (hint.content.casefold(), hint.creator.casefold())
            if key in seen:
                continue
            seen.add(key)
            unique.append(hint)
        return unique


class CreateHintRequest(BaseModel):
    content: str = Field(
        validation_alias=AliasChoices("content", "text", "hint", "message", "body", "description")
    )
    creator: str = Field(validation_alias=AliasChoices("creator", "author", "user", "owner", "sender", "created_by", "createdBy"))

    @field_validator("content", "creator")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        return _clean_required_text(value)


class CreateIntentRequest(BaseModel):
    from_: list[str] = Field(
        alias="from",
        validation_alias=AliasChoices(
            "from", "from_", "sources", "facts", "evidence", "inputs", "dependencies"
        ),
        min_length=1,
    )
    description: str = Field(
        validation_alias=AliasChoices("description", "text", "summary", "details", "message", "note")
    )
    creator: str = Field(validation_alias=AliasChoices("creator", "author", "user", "owner", "sender", "created_by", "createdBy"))
    worker: str | None = Field(
        default=None,
        validation_alias=AliasChoices("worker", "workerName", "assignedWorker", "name", "agent", "runner", "instance"),
    )

    model_config = {"populate_by_name": True}

    @field_validator("description", "creator", "worker")
    @classmethod
    def validate_non_empty_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_required_text(value)

    @field_validator("from_")
    @classmethod
    def validate_fact_ids(cls, value: list[str]) -> list[str]:
        return _clean_fact_id_list(value)


class HeartbeatRequest(BaseModel):
    worker: str = Field(
        validation_alias=AliasChoices("worker", "workerName", "name", "agent", "runner", "instance")
    )

    @field_validator("worker")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        return _clean_required_text(value)


class ReasonClaimRequest(BaseModel):
    worker: str = Field(
        validation_alias=AliasChoices("worker", "workerName", "name", "agent", "runner", "instance")
    )
    trigger: str = Field(
        validation_alias=AliasChoices("trigger", "reason", "type")
    )

    @field_validator("worker", "trigger")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        return _clean_required_text(value)


class ConcludeRequest(BaseModel):
    worker: str = Field(
        validation_alias=AliasChoices("worker", "workerName", "name", "agent", "runner", "instance")
    )
    description: str = Field(
        validation_alias=AliasChoices("description", "summary", "text", "details", "message", "note")
    )

    @field_validator("worker", "description")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        return _clean_required_text(value)


class CompleteRequest(BaseModel):
    from_: list[str] = Field(
        alias="from",
        validation_alias=AliasChoices(
            "from", "from_", "sources", "facts", "evidence", "inputs", "dependencies"
        ),
        min_length=1,
    )
    description: str = Field(
        validation_alias=AliasChoices("description", "summary", "text", "details", "message", "note")
    )
    worker: str = Field(
        validation_alias=AliasChoices("worker", "workerName", "name", "agent", "runner", "instance")
    )

    model_config = {"populate_by_name": True}

    @field_validator("description", "worker")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        return _clean_required_text(value)

    @field_validator("from_")
    @classmethod
    def validate_fact_ids(cls, value: list[str]) -> list[str]:
        return _clean_fact_id_list(value)


class ConcludeResponse(BaseModel):
    fact: Fact
    intent: Intent


class UpdateProjectStatusRequest(BaseModel):
    status: Literal["active", "stopped"] = Field(
        validation_alias=AliasChoices("status", "state", "value")
    )

    @field_validator("status", mode="before")
    @classmethod
    def normalize_status(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        normalized = re.sub(
            r"[\s-]+", "_", clean_edge_wrapped_token(value).lower()
        ).strip("_")
        aliases = {
            "active": "active",
            "running": "active",
            "started": "active",
            "enabled": "active",
            "open": "active",
            "resume": "active",
            "resumed": "active",
            "stopped": "stopped",
            "stop": "stopped",
            "inactive": "stopped",
            "paused": "stopped",
            "closed": "stopped",
            "disabled": "stopped",
            "archived": "stopped",
            "complete": "stopped",
            "completed": "stopped",
        }
        return aliases.get(normalized, normalized)


class UpdateProjectTitleRequest(BaseModel):
    title: str = Field(
        validation_alias=AliasChoices(
            "title", "name", "value", "text", "project", "projectName", "project_name"
        )
    )

    @field_validator("title")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        return _clean_required_text(value)


class ReopenRequest(BaseModel):
    description: str = Field(
        validation_alias=AliasChoices("description", "reason", "summary", "text", "details", "message", "note")
    )
    creator: str = Field(validation_alias=AliasChoices("creator", "author", "user", "owner", "sender", "created_by", "createdBy"))

    @field_validator("description", "creator")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        return _clean_required_text(value)


class ReopenResponse(BaseModel):
    project: ProjectMeta
    fact: Fact
    intent: Intent
