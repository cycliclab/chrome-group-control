-- 0001_init.sql
-- PostgreSQL 16 initial schema for cycliclab/chrome-group-control Control Plane (v1)

BEGIN;

-- 1. nodes: registered worker and controller-local browser nodes
CREATE TABLE IF NOT EXISTS nodes (
    id                  TEXT PRIMARY KEY,
    hostname            TEXT NOT NULL,
    tailscale_tag       TEXT,
    role                TEXT NOT NULL CHECK (role IN ('worker', 'controller-local')),
    status              TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('online', 'offline', 'draining')),
    fence_token         BIGINT NOT NULL DEFAULT 1 CHECK (fence_token >= 1),
    chrome_profile_dir  TEXT,
    chrome_download_dir TEXT,
    width               INT,
    height              INT,
    group_name          TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. node_leases: active exclusive lease per node with fencing token
CREATE TABLE IF NOT EXISTS node_leases (
    node_id            TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    holder_id          TEXT NOT NULL,
    fence_token        BIGINT NOT NULL CHECK (fence_token >= 1),
    renew_time         TIMESTAMPTZ NOT NULL,
    lease_duration_sec INT NOT NULL DEFAULT 45 CHECK (lease_duration_sec > 0)
);

-- 3. fleet_tasks: queued and executed browser automation tasks
CREATE TABLE IF NOT EXISTS fleet_tasks (
    id                   TEXT PRIMARY KEY,
    node_id              TEXT NOT NULL REFERENCES nodes(id),
    batch_id             TEXT,
    fence_token          BIGINT NOT NULL CHECK (fence_token >= 1),
    state                TEXT NOT NULL CHECK (state IN (
                             'queued',
                             'dispatched',
                             'running',
                             'verifying',
                             'completed',
                             'failed',
                             'expired'
                         )),
    action_json          JSONB NOT NULL,
    completion_spec_json JSONB,
    result_json          JSONB,
    error_message        TEXT,
    created_by           TEXT NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Partial index for fast claim polling via SELECT ... FOR UPDATE SKIP LOCKED
CREATE INDEX IF NOT EXISTS idx_fleet_tasks_claimable
    ON fleet_tasks (node_id, created_at)
    WHERE state = 'queued';

CREATE INDEX IF NOT EXISTS idx_fleet_tasks_batch_id
    ON fleet_tasks (batch_id)
    WHERE batch_id IS NOT NULL;

-- 4. node_frames: latest captured WebP viewport frame per node
CREATE TABLE IF NOT EXISTS node_frames (
    node_id      TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    version      BIGINT NOT NULL,
    content_type TEXT NOT NULL DEFAULT 'image/webp',
    payload      BYTEA NOT NULL,
    sha256       TEXT NOT NULL,
    captured_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. task_artifacts: uploaded artifacts linked to tasks
CREATE TABLE IF NOT EXISTS task_artifacts (
    id          TEXT PRIMARY KEY,
    task_id     TEXT NOT NULL REFERENCES fleet_tasks(id) ON DELETE CASCADE,
    node_id     TEXT NOT NULL,
    filename    TEXT NOT NULL,
    storage_key TEXT NOT NULL,
    size_bytes  BIGINT NOT NULL CHECK (size_bytes >= 0),
    sha256      TEXT NOT NULL,
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_task_artifacts_task_id
    ON task_artifacts (task_id);

-- 6. fleet_settings: singleton global fleet configuration row (id = 1)
CREATE TABLE IF NOT EXISTS fleet_settings (
    id                       INT PRIMARY KEY CHECK (id = 1),
    controller_local_enabled BOOLEAN NOT NULL DEFAULT true,
    ansible_bin_path         TEXT NOT NULL DEFAULT '',
    default_task_timeout_sec INT NOT NULL DEFAULT 600 CHECK (default_task_timeout_sec > 0),
    allowed_root_prefixes    JSONB NOT NULL,
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO fleet_settings (
    id,
    controller_local_enabled,
    ansible_bin_path,
    default_task_timeout_sec,
    allowed_root_prefixes
)
VALUES (
    1,
    true,
    '',
    600,
    '["/var/lib/cgc", "/home"]'::jsonb
)
ON CONFLICT (id) DO NOTHING;

-- 7. audit_logs: append-only immutable security and operator audit ledger
CREATE TABLE IF NOT EXISTS audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    actor_role  TEXT NOT NULL,
    actor_id    TEXT NOT NULL,
    action      TEXT NOT NULL,
    target_id   TEXT,
    decision    TEXT NOT NULL,
    detail_json JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE OR REPLACE FUNCTION enforce_audit_logs_append_only()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only; % operations are prohibited', TG_OP;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;

CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION enforce_audit_logs_append_only();

COMMIT;
