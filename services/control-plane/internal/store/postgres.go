package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
)

// PostgresStore implements Store against PostgreSQL 16 using standard database/sql
// with SELECT ... FOR UPDATE SKIP LOCKED and pg_advisory_xact_lock.
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore wraps an open *sql.DB connected to PostgreSQL.
func NewPostgresStore(db *sql.DB) *PostgresStore {
	return &PostgresStore{db: db}
}

func (p *PostgresStore) UpsertNode(ctx context.Context, node model.Node) (model.Node, error) {
	if node.FenceToken < 1 {
		node.FenceToken = 1
	}
	if node.Role == "" {
		node.Role = model.NodeRoleWorker
	}
	if node.Status == "" {
		node.Status = model.NodeStatusOnline
	}
	const q = `
INSERT INTO nodes (id, hostname, tailscale_tag, role, status, fence_token, chrome_profile_dir, chrome_download_dir, width, height, group_name, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
ON CONFLICT (id) DO UPDATE SET
    hostname = EXCLUDED.hostname,
    tailscale_tag = EXCLUDED.tailscale_tag,
    status = EXCLUDED.status,
    fence_token = GREATEST(nodes.fence_token, EXCLUDED.fence_token),
    width = EXCLUDED.width,
    height = EXCLUDED.height,
    group_name = COALESCE(NULLIF(EXCLUDED.group_name, ''), nodes.group_name),
    updated_at = NOW()
RETURNING id, hostname, COALESCE(tailscale_tag,''), role, status, fence_token,
          COALESCE(chrome_profile_dir,''), COALESCE(chrome_download_dir,''),
          COALESCE(width,0), COALESCE(height,0), COALESCE(group_name,''), updated_at`

	var out model.Node
	err := p.db.QueryRowContext(ctx, q,
		node.ID, node.Hostname, node.TailscaleTag, node.Role, node.Status,
		node.FenceToken, node.ChromeProfileDir, node.ChromeDownloadDir,
		node.Width, node.Height, node.GroupName,
	).Scan(
		&out.ID, &out.Hostname, &out.TailscaleTag, &out.Role, &out.Status,
		&out.FenceToken, &out.ChromeProfileDir, &out.ChromeDownloadDir,
		&out.Width, &out.Height, &out.GroupName, &out.UpdatedAt,
	)
	return out, err
}

func (p *PostgresStore) GetNode(ctx context.Context, nodeID string) (model.Node, error) {
	const q = `
SELECT id, hostname, COALESCE(tailscale_tag,''), role, status, fence_token,
       COALESCE(chrome_profile_dir,''), COALESCE(chrome_download_dir,''),
       COALESCE(width,0), COALESCE(height,0), COALESCE(group_name,''), updated_at
FROM nodes WHERE id = $1`
	var out model.Node
	err := p.db.QueryRowContext(ctx, q, nodeID).Scan(
		&out.ID, &out.Hostname, &out.TailscaleTag, &out.Role, &out.Status,
		&out.FenceToken, &out.ChromeProfileDir, &out.ChromeDownloadDir,
		&out.Width, &out.Height, &out.GroupName, &out.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Node{}, ErrNodeNotFound
	}
	return out, err
}

func (p *PostgresStore) ListNodes(ctx context.Context) ([]model.Node, error) {
	const q = `
SELECT id, hostname, COALESCE(tailscale_tag,''), role, status, fence_token,
       COALESCE(chrome_profile_dir,''), COALESCE(chrome_download_dir,''),
       COALESCE(width,0), COALESCE(height,0), COALESCE(group_name,''), updated_at
FROM nodes ORDER BY id ASC`
	rows, err := p.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var nodes []model.Node
	for rows.Next() {
		var n model.Node
		if err := rows.Scan(
			&n.ID, &n.Hostname, &n.TailscaleTag, &n.Role, &n.Status,
			&n.FenceToken, &n.ChromeProfileDir, &n.ChromeDownloadDir,
			&n.Width, &n.Height, &n.GroupName, &n.UpdatedAt,
		); err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

func (p *PostgresStore) UpdateNodeConfig(ctx context.Context, nodeID string, cfg model.NodeConfigUpdate) (model.Node, error) {
	settings, err := p.GetSettings(ctx)
	if err != nil {
		return model.Node{}, err
	}
	node, err := p.GetNode(ctx, nodeID)
	if err != nil {
		return model.Node{}, err
	}

	if cfg.ChromeProfileDir != nil {
		cleaned, err := model.ValidateJailedPath(*cfg.ChromeProfileDir, settings.AllowedRootPrefixes)
		if err != nil {
			return model.Node{}, fmt.Errorf("%w: %v", ErrInvalidPath, err)
		}
		node.ChromeProfileDir = cleaned
	}
	if cfg.ChromeDownloadDir != nil {
		cleaned, err := model.ValidateJailedPath(*cfg.ChromeDownloadDir, settings.AllowedRootPrefixes)
		if err != nil {
			return model.Node{}, fmt.Errorf("%w: %v", ErrInvalidPath, err)
		}
		node.ChromeDownloadDir = cleaned
	}
	if cfg.GroupName != nil {
		node.GroupName = *cfg.GroupName
	}

	const q = `
UPDATE nodes
SET chrome_profile_dir = $2, chrome_download_dir = $3, group_name = $4, updated_at = NOW()
WHERE id = $1
RETURNING updated_at`
	if err := p.db.QueryRowContext(ctx, q, nodeID, node.ChromeProfileDir, node.ChromeDownloadDir, node.GroupName).Scan(&node.UpdatedAt); err != nil {
		return model.Node{}, err
	}
	return node, nil
}

func (p *PostgresStore) RenewLease(ctx context.Context, nodeID, holderID string, leaseDurationSec int) (model.NodeLease, error) {
	if leaseDurationSec <= 0 {
		leaseDurationSec = defaultLeaseDurationSec
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return model.NodeLease{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, nodeID); err != nil {
		return model.NodeLease{}, err
	}

	var fence int64
	if err := tx.QueryRowContext(ctx, `SELECT fence_token FROM nodes WHERE id = $1 FOR SHARE FOR UPDATE`, nodeID).Scan(&fence); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.NodeLease{}, ErrNodeNotFound
		}
		return model.NodeLease{}, err
	}

	var prevHolder string
	var prevRenew time.Time
	var prevDur int
	err = tx.QueryRowContext(ctx, `SELECT holder_id, renew_time, lease_duration_sec FROM node_leases WHERE node_id = $1`, nodeID).
		Scan(&prevHolder, &prevRenew, &prevDur)
	now := time.Now().UTC()
	if errors.Is(err, sql.ErrNoRows) || prevHolder != holderID || !now.Before(prevRenew.Add(time.Duration(prevDur)*time.Second)) {
		fence++
	} else if err != nil {
		return model.NodeLease{}, err
	}

	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET fence_token = $2, status = 'online', updated_at = $3 WHERE id = $1`, nodeID, fence, now); err != nil {
		return model.NodeLease{}, err
	}

	const upsertLease = `
INSERT INTO node_leases (node_id, holder_id, fence_token, renew_time, lease_duration_sec)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (node_id) DO UPDATE SET
    holder_id = EXCLUDED.holder_id,
    fence_token = EXCLUDED.fence_token,
    renew_time = EXCLUDED.renew_time,
    lease_duration_sec = EXCLUDED.lease_duration_sec`
	if _, err := tx.ExecContext(ctx, upsertLease, nodeID, holderID, fence, now, leaseDurationSec); err != nil {
		return model.NodeLease{}, err
	}

	if err := tx.Commit(); err != nil {
		return model.NodeLease{}, err
	}
	return model.NodeLease{
		NodeID:           nodeID,
		HolderID:         holderID,
		FenceToken:       fence,
		RenewTime:        now,
		LeaseDurationSec: leaseDurationSec,
	}, nil
}

func (p *PostgresStore) SweepExpiredLeases(ctx context.Context, now time.Time) ([]string, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	const findExpired = `
SELECT n.id
FROM nodes n
JOIN node_leases l ON l.node_id = n.id
WHERE n.status <> 'offline'
  AND l.renew_time + (l.lease_duration_sec * INTERVAL '1 second') <= $1
FOR UPDATE OF n SKIP LOCKED`
	rows, err := tx.QueryContext(ctx, findExpired, now)
	if err != nil {
		return nil, err
	}
	var offline []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		offline = append(offline, id)
	}
	rows.Close()

	for _, nodeID := range offline {
		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes SET status = 'offline', fence_token = fence_token + 1, updated_at = $2 WHERE id = $1`,
			nodeID, now,
		); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE fleet_tasks SET state = 'failed', error_message = $2, updated_at = $3
			 WHERE node_id = $1 AND state NOT IN ('completed', 'failed', 'expired')`,
			nodeID, leaseExpiredReason, now,
		); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO audit_logs (actor_role, actor_id, action, target_id, decision, created_at)
			 VALUES ('system', 'lease-sweeper', 'node.lease.expired', $1, 'ALLOWED', $2)`,
			nodeID, now,
		); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return offline, nil
}

func (p *PostgresStore) CreateTask(ctx context.Context, task model.FleetTask) (model.FleetTask, error) {
	node, err := p.GetNode(ctx, task.NodeID)
	if err != nil {
		return model.FleetTask{}, err
	}
	if task.ID == "" {
		task.ID = generateID("task")
	}
	task.FenceToken = node.FenceToken
	task.State = model.TaskQueued
	if task.CreatedBy == "" {
		task.CreatedBy = "operator"
	}

	var specBytes []byte
	if task.CompletionSpec != nil {
		specBytes, err = json.Marshal(task.CompletionSpec)
		if err != nil {
			return model.FleetTask{}, err
		}
	}

	const q = `
INSERT INTO fleet_tasks (id, node_id, batch_id, fence_token, state, action_json, completion_spec_json, created_by)
VALUES ($1, $2, NULLIF($3,''), $4, 'queued', $5, $6, $7)
RETURNING created_at, updated_at`
	if err := p.db.QueryRowContext(ctx, q,
		task.ID, task.NodeID, task.BatchID, task.FenceToken, task.Action, specBytes, task.CreatedBy,
	).Scan(&task.CreatedAt, &task.UpdatedAt); err != nil {
		return model.FleetTask{}, err
	}
	return task, nil
}

func (p *PostgresStore) GetTask(ctx context.Context, taskID string) (model.FleetTask, error) {
	const q = `
SELECT id, node_id, COALESCE(batch_id,''), fence_token, state, action_json,
       completion_spec_json, result_json, COALESCE(error_message,''), created_by, created_at, updated_at
FROM fleet_tasks WHERE id = $1`
	var t model.FleetTask
	var stateStr string
	var specRaw, resRaw []byte
	err := p.db.QueryRowContext(ctx, q, taskID).Scan(
		&t.ID, &t.NodeID, &t.BatchID, &t.FenceToken, &stateStr, &t.Action,
		&specRaw, &resRaw, &t.ErrorMessage, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.FleetTask{}, ErrTaskNotFound
	}
	if err != nil {
		return model.FleetTask{}, err
	}
	t.State = model.TaskState(stateStr)
	if len(specRaw) > 0 {
		var cs model.CompletionSpec
		if err := json.Unmarshal(specRaw, &cs); err == nil {
			t.CompletionSpec = &cs
		}
	}
	if len(resRaw) > 0 {
		t.Result = json.RawMessage(resRaw)
	}
	return t, nil
}

func (p *PostgresStore) ListTasks(ctx context.Context, filter TaskListFilter) ([]model.FleetTask, string, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = DefaultTaskListLimit
	}
	if limit > MaxTaskListLimit {
		limit = MaxTaskListLimit
	}

	const q = `
SELECT id, node_id, COALESCE(batch_id,''), fence_token, state, action_json,
       completion_spec_json, result_json, COALESCE(error_message,''),
       created_by, created_at, updated_at
FROM fleet_tasks
WHERE ($1 = '' OR node_id = $1)
  AND ($2 = '' OR state = $2)
  AND (NOT $3 OR (created_at, id) < ($4, $5))
ORDER BY created_at DESC, id DESC
LIMIT $6`

	beforeTime := filter.BeforeTime
	if !filter.HasCursor {
		beforeTime = time.Unix(0, 0).UTC()
	}
	rows, err := p.db.QueryContext(ctx, q,
		filter.NodeID, string(filter.State), filter.HasCursor, beforeTime, filter.BeforeID, limit+1,
	)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()

	out := make([]model.FleetTask, 0, limit)
	for rows.Next() {
		var t model.FleetTask
		var stateStr string
		var specRaw, resRaw []byte
		if err := rows.Scan(
			&t.ID, &t.NodeID, &t.BatchID, &t.FenceToken, &stateStr, &t.Action,
			&specRaw, &resRaw, &t.ErrorMessage, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt,
		); err != nil {
			return nil, "", err
		}
		t.State = model.TaskState(stateStr)
		if len(specRaw) > 0 {
			var cs model.CompletionSpec
			if err := json.Unmarshal(specRaw, &cs); err == nil {
				t.CompletionSpec = &cs
			}
		}
		if len(resRaw) > 0 {
			t.Result = json.RawMessage(resRaw)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}

	var nextCursor string
	if len(out) > limit {
		out = out[:limit]
		last := out[limit-1]
		nextCursor = EncodeTaskCursor(last.CreatedAt, last.ID)
	}
	return out, nextCursor, nil
}

// ClaimQueuedTasks atomically claims queued tasks for nodeID using SELECT ... FOR UPDATE SKIP LOCKED.
func (p *PostgresStore) ClaimQueuedTasks(ctx context.Context, nodeID string, limit int) ([]model.FleetTask, error) {
	if limit <= 0 {
		return []model.FleetTask{}, nil
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var fence int64
	if err := tx.QueryRowContext(ctx, `SELECT fence_token FROM nodes WHERE id = $1`, nodeID).Scan(&fence); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNodeNotFound
		}
		return nil, err
	}

	const claimQ = `
WITH next_tasks AS (
    SELECT id
    FROM fleet_tasks
    WHERE node_id = $1 AND state = 'queued'
    ORDER BY created_at ASC, id ASC
    LIMIT $2
    FOR UPDATE SKIP LOCKED
)
UPDATE fleet_tasks f
SET state = 'dispatched', fence_token = $3, updated_at = NOW()
FROM next_tasks nt
WHERE f.id = nt.id
RETURNING f.id, f.node_id, COALESCE(f.batch_id,''), f.fence_token, f.state,
          f.action_json, f.completion_spec_json, f.created_by, f.created_at, f.updated_at`
	rows, err := tx.QueryContext(ctx, claimQ, nodeID, limit, fence)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var claimed []model.FleetTask
	for rows.Next() {
		var t model.FleetTask
		var stateStr string
		var specRaw []byte
		if err := rows.Scan(
			&t.ID, &t.NodeID, &t.BatchID, &t.FenceToken, &stateStr,
			&t.Action, &specRaw, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt,
		); err != nil {
			return nil, err
		}
		t.State = model.TaskState(stateStr)
		if len(specRaw) > 0 {
			var cs model.CompletionSpec
			if err := json.Unmarshal(specRaw, &cs); err == nil {
				t.CompletionSpec = &cs
			}
		}
		claimed = append(claimed, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return claimed, nil
}

func (p *PostgresStore) TransitionTask(
	ctx context.Context,
	taskID, nodeID string,
	fenceToken int64,
	nextState model.TaskState,
	result json.RawMessage,
	errMsg string,
) (model.FleetTask, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return model.FleetTask{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var ownerNode, curStateStr string
	var taskFence int64
	if err := tx.QueryRowContext(ctx, `SELECT node_id, state, fence_token FROM fleet_tasks WHERE id = $1 FOR UPDATE`, taskID).
		Scan(&ownerNode, &curStateStr, &taskFence); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.FleetTask{}, ErrTaskNotFound
		}
		return model.FleetTask{}, err
	}
	if ownerNode != nodeID {
		return model.FleetTask{}, ErrPermissionDenied
	}

	var nodeFence int64
	if err := tx.QueryRowContext(ctx, `SELECT fence_token FROM nodes WHERE id = $1`, nodeID).Scan(&nodeFence); err != nil {
		return model.FleetTask{}, err
	}
	if fenceToken != nodeFence || fenceToken != taskFence {
		_, _ = tx.ExecContext(ctx,
			`INSERT INTO audit_logs (actor_role, actor_id, action, target_id, decision, detail_json)
			 VALUES ('worker', $1, 'task.transition', $2, 'DENIED', $3)`,
			nodeID, taskID, mustJSON(map[string]any{
				"reason":           "stale or mismatched fence token",
				"provided":         fenceToken,
				"node_fence_token": nodeFence,
				"task_fence_token": taskFence,
			}),
		)
		_ = tx.Commit()
		return model.FleetTask{}, ErrStaleFenceToken
	}

	if !model.CanTransition(model.TaskState(curStateStr), nextState) {
		return model.FleetTask{}, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, curStateStr, nextState)
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE fleet_tasks SET state = $2, result_json = COALESCE($3, result_json), error_message = NULLIF($4,''), updated_at = NOW() WHERE id = $1 AND fence_token = $5`,
		taskID, string(nextState), []byte(result), errMsg, fenceToken,
	)
	if err != nil {
		return model.FleetTask{}, err
	}
	if rowsAffected, err := res.RowsAffected(); err == nil && rowsAffected == 0 {
		return model.FleetTask{}, ErrStaleFenceToken
	}
	if err := tx.Commit(); err != nil {
		return model.FleetTask{}, err
	}
	return p.GetTask(ctx, taskID)
}

func (p *PostgresStore) SaveFrame(ctx context.Context, nodeID string, contentType string, payload []byte) (model.NodeFrame, error) {
	if contentType == "" {
		contentType = "image/webp"
	}
	sum := sha256.Sum256(payload)
	hashHex := hex.EncodeToString(sum[:])

	const q = `
INSERT INTO node_frames (node_id, version, content_type, payload, sha256, captured_at)
VALUES ($1, 1, $2, $3, $4, NOW())
ON CONFLICT (node_id) DO UPDATE SET
    version = node_frames.version + 1,
    content_type = EXCLUDED.content_type,
    payload = EXCLUDED.payload,
    sha256 = EXCLUDED.sha256,
    captured_at = NOW()
RETURNING version, captured_at`
	var frame = model.NodeFrame{
		NodeID:      nodeID,
		ContentType: contentType,
		Payload:     cloneBytes(payload),
		SHA256:      hashHex,
	}
	if err := p.db.QueryRowContext(ctx, q, nodeID, contentType, payload, hashHex).Scan(&frame.Version, &frame.CapturedAt); err != nil {
		return model.NodeFrame{}, err
	}
	return frame, nil
}

func (p *PostgresStore) GetFrame(ctx context.Context, nodeID string) (model.NodeFrame, error) {
	const q = `SELECT node_id, version, content_type, payload, sha256, captured_at FROM node_frames WHERE node_id = $1`
	var f model.NodeFrame
	err := p.db.QueryRowContext(ctx, q, nodeID).Scan(&f.NodeID, &f.Version, &f.ContentType, &f.Payload, &f.SHA256, &f.CapturedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return model.NodeFrame{}, ErrFrameNotFound
	}
	return f, err
}

func (p *PostgresStore) VerifyTaskFence(ctx context.Context, taskID, nodeID string, fenceToken int64) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var ownerNode string
	var taskFence int64
	if err := tx.QueryRowContext(ctx, `SELECT node_id, fence_token FROM fleet_tasks WHERE id = $1 FOR SHARE`, taskID).
		Scan(&ownerNode, &taskFence); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaskNotFound
		}
		return err
	}
	if ownerNode != nodeID {
		return ErrPermissionDenied
	}

	var nodeFence int64
	if err := tx.QueryRowContext(ctx, `SELECT fence_token FROM nodes WHERE id = $1 FOR SHARE`, nodeID).
		Scan(&nodeFence); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNodeNotFound
		}
		return err
	}
	if fenceToken != nodeFence || fenceToken != taskFence {
		return ErrStaleFenceToken
	}
	return tx.Commit()
}

func (p *PostgresStore) SaveArtifactFenced(ctx context.Context, artifact model.TaskArtifact, fenceToken int64) (model.TaskArtifact, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return model.TaskArtifact{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var ownerNode string
	var taskFence int64
	if err := tx.QueryRowContext(ctx, `SELECT node_id, fence_token FROM fleet_tasks WHERE id = $1 FOR SHARE`, artifact.TaskID).
		Scan(&ownerNode, &taskFence); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.TaskArtifact{}, ErrTaskNotFound
		}
		return model.TaskArtifact{}, err
	}
	if ownerNode != artifact.NodeID {
		return model.TaskArtifact{}, ErrPermissionDenied
	}

	var nodeFence int64
	if err := tx.QueryRowContext(ctx, `SELECT fence_token FROM nodes WHERE id = $1 FOR SHARE`, artifact.NodeID).
		Scan(&nodeFence); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.TaskArtifact{}, ErrNodeNotFound
		}
		return model.TaskArtifact{}, err
	}
	if fenceToken != nodeFence || fenceToken != taskFence {
		return model.TaskArtifact{}, ErrStaleFenceToken
	}

	if artifact.ID == "" {
		artifact.ID = generateID("art")
	}
	const q = `
INSERT INTO task_artifacts (id, task_id, node_id, filename, storage_key, size_bytes, sha256)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING uploaded_at`
	if err := tx.QueryRowContext(ctx, q,
		artifact.ID, artifact.TaskID, artifact.NodeID, artifact.Filename, artifact.StorageKey, artifact.SizeBytes, artifact.SHA256,
	).Scan(&artifact.UploadedAt); err != nil {
		return model.TaskArtifact{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.TaskArtifact{}, err
	}
	return artifact, nil
}

func (p *PostgresStore) SaveArtifact(ctx context.Context, artifact model.TaskArtifact) (model.TaskArtifact, error) {
	if artifact.ID == "" {
		artifact.ID = generateID("art")
	}
	const q = `
INSERT INTO task_artifacts (id, task_id, node_id, filename, storage_key, size_bytes, sha256)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING uploaded_at`
	if err := p.db.QueryRowContext(ctx, q,
		artifact.ID, artifact.TaskID, artifact.NodeID, artifact.Filename, artifact.StorageKey, artifact.SizeBytes, artifact.SHA256,
	).Scan(&artifact.UploadedAt); err != nil {
		return model.TaskArtifact{}, err
	}
	return artifact, nil
}

func (p *PostgresStore) ListTaskArtifacts(ctx context.Context, taskID string) ([]model.TaskArtifact, error) {
	const q = `SELECT id, task_id, node_id, filename, storage_key, size_bytes, sha256, uploaded_at FROM task_artifacts WHERE task_id = $1 ORDER BY uploaded_at ASC`
	rows, err := p.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.TaskArtifact
	for rows.Next() {
		var a model.TaskArtifact
		if err := rows.Scan(&a.ID, &a.TaskID, &a.NodeID, &a.Filename, &a.StorageKey, &a.SizeBytes, &a.SHA256, &a.UploadedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) GetSettings(ctx context.Context) (model.FleetSettings, error) {
	const q = `SELECT controller_local_enabled, ansible_bin_path, default_task_timeout_sec, allowed_root_prefixes, updated_at FROM fleet_settings WHERE id = 1`
	var s model.FleetSettings
	var prefixesRaw []byte
	if err := p.db.QueryRowContext(ctx, q).Scan(&s.ControllerLocalEnabled, &s.AnsibleBinPath, &s.DefaultTaskTimeoutSec, &prefixesRaw, &s.UpdatedAt); err != nil {
		return model.FleetSettings{}, err
	}
	_ = json.Unmarshal(prefixesRaw, &s.AllowedRootPrefixes)
	return s, nil
}

func (p *PostgresStore) UpdateSettings(ctx context.Context, settings model.FleetSettings) (model.FleetSettings, error) {
	if err := model.ValidateFleetSettings(settings); err != nil {
		return model.FleetSettings{}, fmt.Errorf("%w: %v", ErrInvalidSettings, err)
	}
	prefixesRaw, err := json.Marshal(settings.AllowedRootPrefixes)
	if err != nil {
		return model.FleetSettings{}, err
	}
	const q = `
UPDATE fleet_settings
SET controller_local_enabled = $1, ansible_bin_path = $2, default_task_timeout_sec = $3, allowed_root_prefixes = $4, updated_at = NOW()
WHERE id = 1
RETURNING updated_at`
	if err := p.db.QueryRowContext(ctx, q,
		settings.ControllerLocalEnabled, settings.AnsibleBinPath, settings.DefaultTaskTimeoutSec, prefixesRaw,
	).Scan(&settings.UpdatedAt); err != nil {
		return model.FleetSettings{}, err
	}
	return settings, nil
}

func (p *PostgresStore) AppendAudit(ctx context.Context, entry model.AuditLog) error {
	const q = `
INSERT INTO audit_logs (actor_role, actor_id, action, target_id, decision, detail_json)
VALUES ($1, $2, $3, NULLIF($4,''), $5, $6)`
	_, err := p.db.ExecContext(ctx, q, entry.ActorRole, entry.ActorID, entry.Action, entry.TargetID, entry.Decision, []byte(entry.Detail))
	return err
}

func (p *PostgresStore) ListAuditLogs(ctx context.Context, limit int) ([]model.AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	const q = `
SELECT id, actor_role, actor_id, action, COALESCE(target_id,''), decision, detail_json, created_at
FROM audit_logs ORDER BY id DESC LIMIT $1`
	rows, err := p.db.QueryContext(ctx, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.AuditLog
	for rows.Next() {
		var a model.AuditLog
		var detail []byte
		if err := rows.Scan(&a.ID, &a.ActorRole, &a.ActorID, &a.Action, &a.TargetID, &a.Decision, &detail, &a.CreatedAt); err != nil {
			return nil, err
		}
		if len(detail) > 0 {
			a.Detail = json.RawMessage(detail)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) CreateCanaryRollout(ctx context.Context, rollout model.CanaryRollout) (model.CanaryRollout, error) {
	const q = `
INSERT INTO canary_rollouts (
	id, component, version, artifact_url, sha256, signature, rings_json,
	current_ring, state, bake_window_sec, ring_started_at, rolled_back_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
ON CONFLICT (id) DO NOTHING
RETURNING record_version, created_at, updated_at`
	err := p.db.QueryRowContext(ctx, q,
		rollout.ID, rollout.Component, rollout.Version, rollout.ArtifactURL,
		rollout.SHA256Hex, rollout.Signature, []byte(rollout.RingsJSON),
		rollout.CurrentRing, rollout.State, rollout.BakeWindowSec,
		rollout.RingStartedAt, rollout.RolledBackAt,
	).Scan(&rollout.RecordVersion, &rollout.CreatedAt, &rollout.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return model.CanaryRollout{}, ErrRolloutExists
	}
	if err != nil {
		return model.CanaryRollout{}, err
	}
	return rollout, nil
}

func (p *PostgresStore) GetCanaryRollout(ctx context.Context, rolloutID string) (model.CanaryRollout, error) {
	const q = `
SELECT id, component, version, artifact_url, sha256, signature, rings_json,
       current_ring, state, bake_window_sec, ring_started_at, rolled_back_at,
       record_version, created_at, updated_at
FROM canary_rollouts
WHERE id = $1`
	var r model.CanaryRollout
	var ringsRaw []byte
	var ringStarted, rolledBack sql.NullTime
	err := p.db.QueryRowContext(ctx, q, rolloutID).Scan(
		&r.ID, &r.Component, &r.Version, &r.ArtifactURL, &r.SHA256Hex, &r.Signature, &ringsRaw,
		&r.CurrentRing, &r.State, &r.BakeWindowSec, &ringStarted, &rolledBack,
		&r.RecordVersion, &r.CreatedAt, &r.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.CanaryRollout{}, ErrRolloutNotFound
	}
	if err != nil {
		return model.CanaryRollout{}, err
	}
	r.RingsJSON = json.RawMessage(ringsRaw)
	if ringStarted.Valid {
		t := ringStarted.Time.UTC()
		r.RingStartedAt = &t
	}
	if rolledBack.Valid {
		t := rolledBack.Time.UTC()
		r.RolledBackAt = &t
	}
	return r, nil
}

func (p *PostgresStore) UpdateCanaryRollout(ctx context.Context, rollout model.CanaryRollout, expectedVersion int64) (model.CanaryRollout, error) {
	const q = `
UPDATE canary_rollouts
SET current_ring = $2,
    state = $3,
    ring_started_at = $4,
    rolled_back_at = $5,
    record_version = record_version + 1,
    updated_at = NOW()
WHERE id = $1 AND record_version = $6
RETURNING record_version, created_at, updated_at`
	err := p.db.QueryRowContext(ctx, q,
		rollout.ID, rollout.CurrentRing, rollout.State,
		rollout.RingStartedAt, rollout.RolledBackAt, expectedVersion,
	).Scan(&rollout.RecordVersion, &rollout.CreatedAt, &rollout.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		var exists int
		if checkErr := p.db.QueryRowContext(ctx, `SELECT 1 FROM canary_rollouts WHERE id = $1`, rollout.ID).Scan(&exists); errors.Is(checkErr, sql.ErrNoRows) {
			return model.CanaryRollout{}, ErrRolloutNotFound
		}
		return model.CanaryRollout{}, ErrRolloutConflict
	}
	if err != nil {
		return model.CanaryRollout{}, err
	}
	return rollout, nil
}

func (p *PostgresStore) CountCanaryRollouts(ctx context.Context) (int, error) {
	var count int
	if err := p.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM canary_rollouts`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}
