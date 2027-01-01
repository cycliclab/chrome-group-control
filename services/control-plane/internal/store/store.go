package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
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

const (
	DefaultTaskListLimit = 50
	MaxTaskListLimit     = 200
)

// TaskListFilter scopes paginated task queries ordered by (created_at DESC, id DESC).
type TaskListFilter struct {
	NodeID     string
	State      model.TaskState
	Limit      int
	HasCursor  bool
	BeforeTime time.Time
	BeforeID   string
}

// EncodeTaskCursor encodes a (created_at, id) tuple as an opaque URL-safe cursor.
func EncodeTaskCursor(createdAt time.Time, id string) string {
	raw := createdAt.UTC().Format(time.RFC3339Nano) + "|" + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// DecodeTaskCursor decodes an opaque cursor produced by EncodeTaskCursor.
func DecodeTaskCursor(cursor string) (time.Time, string, error) {
	if strings.TrimSpace(cursor) == "" {
		return time.Time{}, "", errors.New("empty cursor")
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return time.Time{}, "", errors.New("invalid cursor encoding")
	}
	tsPart, idPart, ok := strings.Cut(string(raw), "|")
	if !ok || strings.TrimSpace(idPart) == "" {
		return time.Time{}, "", errors.New("invalid cursor format")
	}
	parsedTime, err := time.Parse(time.RFC3339Nano, tsPart)
	if err != nil {
		return time.Time{}, "", errors.New("invalid cursor timestamp")
	}
	return parsedTime.UTC(), idPart, nil
}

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
	ListTasks(ctx context.Context, filter TaskListFilter) ([]model.FleetTask, string, error)
	ClaimQueuedTasks(ctx context.Context, nodeID string, limit int) ([]model.FleetTask, error)
	TransitionTask(ctx context.Context, taskID, nodeID string, fenceToken int64, nextState model.TaskState, result json.RawMessage, errMsg string) (model.FleetTask, error)
	SaveFrame(ctx context.Context, nodeID string, contentType string, payload []byte) (model.NodeFrame, error)
	GetFrame(ctx context.Context, nodeID string) (model.NodeFrame, error)
	VerifyTaskFence(ctx context.Context, taskID, nodeID string, fenceToken int64) error
	SaveArtifact(ctx context.Context, artifact model.TaskArtifact) (model.TaskArtifact, error)
	SaveArtifactFenced(ctx context.Context, artifact model.TaskArtifact, fenceToken int64) (model.TaskArtifact, error)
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
