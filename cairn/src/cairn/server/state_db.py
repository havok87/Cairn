from __future__ import annotations

import sqlite3

STATE_SCHEMA = """\
CREATE TABLE IF NOT EXISTS entities (
    id TEXT NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL,
    name TEXT NOT NULL,
    attributes TEXT NOT NULL DEFAULT '{}',
    confidence REAL NOT NULL DEFAULT 1.0,
    source_fact_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (id, project_id),
    UNIQUE (project_id, entity_type, name)
);

CREATE TABLE IF NOT EXISTS entity_relations (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    from_entity_id TEXT NOT NULL,
    to_entity_id TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (project_id, from_entity_id, to_entity_id, relation_type)
);

CREATE TABLE IF NOT EXISTS coverage_cells (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    target_entity_id TEXT NOT NULL,
    technique TEXT NOT NULL,
    identity_id TEXT NOT NULL DEFAULT 'anonymous',
    http_method TEXT NOT NULL DEFAULT '',
    parameter TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'untested',
    priority REAL NOT NULL DEFAULT 0.5,
    worker_name TEXT,
    result_summary TEXT,
    source_fact_id TEXT,
    confidence REAL NOT NULL DEFAULT 0.0,
    attempts INTEGER NOT NULL DEFAULT 0,
    verification TEXT NOT NULL DEFAULT 'unverified',
    evidence_ids TEXT NOT NULL DEFAULT '[]',
    scope_conditions TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (project_id, target_entity_id, technique, identity_id, http_method, parameter)
);

CREATE TABLE IF NOT EXISTS project_policies (
    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    policy TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_history (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    policy TEXT NOT NULL,
    author TEXT NOT NULL DEFAULT 'human',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (project_id, version)
);

CREATE TABLE IF NOT EXISTS project_usage (
    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    tool_calls INTEGER NOT NULL DEFAULT 0,
    worker_runs INTEGER NOT NULL DEFAULT 0,
    wall_ms INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_artifacts (
    id TEXT NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    observation_id TEXT,
    fact_id TEXT,
    worker_name TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'http',
    target_entity_id TEXT,
    target_name TEXT,
    technique TEXT,
    identity_id TEXT,
    http_method TEXT NOT NULL DEFAULT '',
    parameter TEXT NOT NULL DEFAULT '',
    verdict TEXT,
    request TEXT NOT NULL DEFAULT '{}',
    response TEXT NOT NULL DEFAULT '{}',
    summary TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    PRIMARY KEY (id, project_id)
);

CREATE TABLE IF NOT EXISTS project_inventory (
    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    imported_at TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS observations (
    id TEXT NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    worker_name TEXT NOT NULL,
    intent_id TEXT,
    raw_text TEXT NOT NULL,
    structured TEXT,
    innovations TEXT,
    processed_at TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (id, project_id)
);
"""


def ensure_state_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(STATE_SCHEMA)
    coverage_columns = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(coverage_cells)").fetchall()
    }
    coverage_migrations = {
        "confidence": "REAL NOT NULL DEFAULT 0.0",
        "attempts": "INTEGER NOT NULL DEFAULT 0",
        "verification": "TEXT NOT NULL DEFAULT 'unverified'",
        "evidence_ids": "TEXT NOT NULL DEFAULT '[]'",
        "scope_conditions": "TEXT NOT NULL DEFAULT '{}'",
    }
    for column_name, column_sql in coverage_migrations.items():
        if column_name not in coverage_columns:
            conn.execute(
                f"ALTER TABLE coverage_cells ADD COLUMN {column_name} {column_sql}"
            )
    policy_columns = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(project_policies)").fetchall()
    }
    if "version" not in policy_columns:
        conn.execute(
            "ALTER TABLE project_policies ADD COLUMN version INTEGER NOT NULL DEFAULT 1"
        )
    columns = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(coverage_cells)").fetchall()
    }
    if not {"identity_id", "http_method", "parameter"}.issubset(columns):
        identity_expr = "identity_id" if "identity_id" in columns else "'anonymous'"
        method_expr = "http_method" if "http_method" in columns else "''"
        param_expr = "parameter" if "parameter" in columns else "''"
        conn.executescript(
            f"""
            BEGIN;
            CREATE TABLE coverage_cells_new (
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                target_entity_id TEXT NOT NULL,
                technique TEXT NOT NULL,
                identity_id TEXT NOT NULL DEFAULT 'anonymous',
                http_method TEXT NOT NULL DEFAULT '',
                parameter TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'untested',
                priority REAL NOT NULL DEFAULT 0.5,
                worker_name TEXT,
                result_summary TEXT,
                source_fact_id TEXT,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (project_id, target_entity_id, technique, identity_id, http_method, parameter)
            );
            INSERT INTO coverage_cells_new (
                project_id, target_entity_id, technique, identity_id, http_method, parameter,
                status, priority, worker_name, result_summary, source_fact_id, updated_at
            )
            SELECT
                project_id, target_entity_id, technique, {identity_expr}, {method_expr}, {param_expr},
                status, priority, worker_name, result_summary, source_fact_id, updated_at
            FROM coverage_cells;
            DROP TABLE coverage_cells;
            ALTER TABLE coverage_cells_new RENAME TO coverage_cells;
            COMMIT;
            """
        )
