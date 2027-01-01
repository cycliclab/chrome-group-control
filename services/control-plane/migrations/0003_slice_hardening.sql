-- 0003_slice_hardening.sql
-- Idempotent PostgreSQL 16 schema hardening for Vertical Slice S0-S6:
--   1. Enforce canonical ALLOWED/DENIED decision casing on new audit_logs rows (NOT VALID for zero-downtime rollout).
--   2. Persist Ed25519 public_key (32 bytes) on canary_rollouts for restart-safe signature re-verification.
--   3. Add pagination/filter indexes on fleet_tasks for GET /api/v1/tasks.

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'chk_audit_logs_decision_v2'
          AND conrelid = 'audit_logs'::regclass
    ) THEN
        ALTER TABLE audit_logs
            ADD CONSTRAINT chk_audit_logs_decision_v2
            CHECK (decision IN ('ALLOWED', 'DENIED')) NOT VALID;
    END IF;
END
$$;

ALTER TABLE canary_rollouts
    ADD COLUMN IF NOT EXISTS public_key BYTEA;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'chk_canary_rollouts_public_key_len'
          AND conrelid = 'canary_rollouts'::regclass
    ) THEN
        ALTER TABLE canary_rollouts
            ADD CONSTRAINT chk_canary_rollouts_public_key_len
            CHECK (public_key IS NULL OR octet_length(public_key) = 32);
    END IF;
END
$$;

CREATE INDEX IF NOT EXISTS idx_fleet_tasks_list
    ON fleet_tasks (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_fleet_tasks_node_state_created
    ON fleet_tasks (node_id, state, created_at DESC);

-- Slice S3: unify default_task_timeout_sec default to 120s (preserve operator overrides != 600).
ALTER TABLE fleet_settings
    ALTER COLUMN default_task_timeout_sec SET DEFAULT 120;

UPDATE fleet_settings
SET default_task_timeout_sec = 120
WHERE id = 1 AND default_task_timeout_sec = 600;

COMMIT;
