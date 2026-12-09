-- ADR-029 durable security audit events (append-only for runtime role).
CREATE TABLE IF NOT EXISTS audit_events (
    audit_id UUID PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    event_timestamp TIMESTAMPTZ NOT NULL,
    stage TEXT NOT NULL,
    request_id TEXT NOT NULL,
    principal_subject TEXT NOT NULL,
    principal_kind TEXT NOT NULL,
    action TEXT NOT NULL,
    api_group TEXT NOT NULL,
    resource TEXT NOT NULL,
    namespace TEXT NULL,
    resource_name TEXT NULL,
    outcome TEXT NOT NULL,
    reason TEXT NULL,
    source_component TEXT NULL,
    event_json JSONB NOT NULL,
    content_sha256 TEXT NOT NULL,
    prev_hash TEXT NULL,
    inserted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS audit_events_request_id_idx ON audit_events (request_id);
CREATE INDEX IF NOT EXISTS audit_events_inserted_at_idx ON audit_events (inserted_at);
