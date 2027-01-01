package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
)

var (
	ErrNodeNotFound      = errors.New("node not found")
	ErrTaskNotFound      = errors.New("task not found")
	ErrFrameNotFound     = errors.New("frame not found")
	ErrStaleFenceToken   = errors.New("stale fence token")
	ErrInvalidTransition = errors.New("invalid task state transition")
	ErrInvalidPath       = errors.New("invalid jailed path")
	ErrInvalidSettings   = errors.New("invalid fleet settings")
	ErrPermissionDenied  = errors.New("permission denied")
	ErrRolloutNotFound   = errors.New("canary rollout not found")
	ErrRolloutExists     = errors.New("canary rollout already exists")
	ErrRolloutConflict   = errors.New("canary rollout concurrent update conflict")
)

// Store defines the control-plane persistence contract.
type Store interface {
	UpsertNode(ctx context.Context, node model.Node) (model.Node, error)
	GetNode(ctx context.Context, nodeID string) (model.Node, error)
	ListNodes(ctx context.Context) ([]model.Node, error)
	UpdateNodeConfig(ctx context.Context, nodeID string, cfg model.NodeConfigUpdate) (model.Node, error)
	RenewLease(ctx context.Context, nodeID, holderID string, leaseDurationSec int) (model.NodeLease, error)
	SweepExpiredLeases(ctx context.Context, now time.Time) ([]string, error)
	CreateTask(ctx context.Context, task model.FleetTask) (model.FleetTask, error)
	GetTask(ctx context.Context, taskID string) (model.FleetTask, error)
	ClaimQueuedTasks(ctx context.Context, nodeID string, limit int) ([]model.FleetTask, error)
	TransitionTask(ctx context.Context, taskID, nodeID string, fenceToken int64, nextState model.TaskState, result json.RawMessage, errMsg string) (model.FleetTask, error)
	SaveFrame(ctx context.Context, nodeID string, contentType string, payload []byte) (model.NodeFrame, error)
	GetFrame(ctx context.Context, nodeID string) (model.NodeFrame, error)
	SaveArtifact(ctx context.Context, artifact model.TaskArtifact) (model.TaskArtifact, error)
	ListTaskArtifacts(ctx context.Context, taskID string) ([]model.TaskArtifact, error)
	GetSettings(ctx context.Context) (model.FleetSettings, error)
	UpdateSettings(ctx context.Context, settings model.FleetSettings) (model.FleetSettings, error)
	AppendAudit(ctx context.Context, entry model.AuditLog) error
	ListAuditLogs(ctx context.Context, limit int) ([]model.AuditLog, error)
	CreateCanaryRollout(ctx context.Context, rollout model.CanaryRollout) (model.CanaryRollout, error)
	GetCanaryRollout(ctx context.Context, rolloutID string) (model.CanaryRollout, error)
	UpdateCanaryRollout(ctx context.Context, rollout model.CanaryRollout, expectedVersion int64) (model.CanaryRollout, error)
	CountCanaryRollouts(ctx context.Context) (int, error)
}
