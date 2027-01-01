-- 0002_canary_rollouts.sql
-- Idempotent PostgreSQL 16 schema for persisted signed binary canary rollouts (F-02)

BEGIN;

CREATE TABLE IF NOT EXISTS canary_rollouts (
    id              TEXT PRIMARY KEY,
    component       TEXT NOT NULL,
    version         TEXT NOT NULL,
    artifact_url    TEXT NOT NULL,
    sha256          TEXT NOT NULL CHECK (char_length(sha256) = 64),
    signature       BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    rings_json      JSONB NOT NULL,
    current_ring    INT NOT NULL DEFAULT 0 CHECK (current_ring IN (0, 1, 2)),
    state           TEXT NOT NULL DEFAULT 'pending' CHECK (state IN (
                        'pending',
                        'baking',
                        'completed',
                        'rolled_back'
                    )),
    bake_window_sec INT NOT NULL DEFAULT 120 CHECK (bake_window_sec > 0),
    ring_started_at TIMESTAMPTZ,
    rolled_back_at  TIMESTAMPTZ,
    record_version  BIGINT NOT NULL DEFAULT 1 CHECK (record_version >= 1),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_canary_rollouts_active
    ON canary_rollouts (state, current_ring)
    WHERE state IN ('pending', 'baking');

COMMIT;
