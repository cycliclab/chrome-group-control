package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
)

const (
	defaultLeaseDurationSec = 45
	defaultTaskTimeoutSec   = 600
	leaseExpiredReason      = "node lease expired"
)

// MemoryStore is a thread-safe in-memory Store implementation honoring all
// control-plane invariants for unit/chaos tests and single-process dev runs.
type MemoryStore struct {
	mu          sync.RWMutex
	nodes       map[string]model.Node
	leases      map[string]model.NodeLease
	tasks       map[string]model.FleetTask
	frames      map[string]model.NodeFrame
	artifacts   map[string][]model.TaskArtifact
	rollouts    map[string]model.CanaryRollout
	settings    model.FleetSettings
	auditLogs   []model.AuditLog
	nextAuditID int64
}

// NewMemoryStore constructs an initialized MemoryStore with default settings.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		nodes:     make(map[string]model.Node),
		leases:    make(map[string]model.NodeLease),
		tasks:     make(map[string]model.FleetTask),
		frames:    make(map[string]model.NodeFrame),
		artifacts: make(map[string][]model.TaskArtifact),
		rollouts:  make(map[string]model.CanaryRollout),
		settings: model.FleetSettings{
			ControllerLocalEnabled: true,
			DefaultTaskTimeoutSec:  defaultTaskTimeoutSec,
			AllowedRootPrefixes:    []string{"/var/lib/cgc", "/home"},
			UpdatedAt:              time.Now().UTC(),
		},
	}
}

func (m *MemoryStore) UpsertNode(_ context.Context, node model.Node) (model.Node, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	existing, exists := m.nodes[node.ID]
	if exists {
		if node.FenceToken < existing.FenceToken {
			node.FenceToken = existing.FenceToken
		}
		node.Role = existing.Role
		node.ChromeProfileDir = existing.ChromeProfileDir
		node.ChromeDownloadDir = existing.ChromeDownloadDir
		if node.GroupName == "" {
			node.GroupName = existing.GroupName
		}
	}
	if node.FenceToken < 1 {
		node.FenceToken = 1
	}
	if node.Role == "" {
		node.Role = model.NodeRoleWorker
	}
	if node.Status == "" {
		node.Status = model.NodeStatusOnline
	}
	if node.UpdatedAt.IsZero() {
		node.UpdatedAt = now
	}

	m.nodes[node.ID] = node
	return node, nil
}

func (m *MemoryStore) GetNode(_ context.Context, nodeID string) (model.Node, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	node, ok := m.nodes[nodeID]
	if !ok {
		return model.Node{}, ErrNodeNotFound
	}
	return node, nil
}

func (m *MemoryStore) ListNodes(_ context.Context) ([]model.Node, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]model.Node, 0, len(m.nodes))
	for _, n := range m.nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *MemoryStore) UpdateNodeConfig(_ context.Context, nodeID string, cfg model.NodeConfigUpdate) (model.Node, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	node, ok := m.nodes[nodeID]
	if !ok {
		return model.Node{}, ErrNodeNotFound
	}

	prefixes := m.settings.AllowedRootPrefixes
	if cfg.ChromeProfileDir != nil {
		cleaned, err := model.ValidateJailedPath(*cfg.ChromeProfileDir, prefixes)
		if err != nil {
			m.appendAuditLocked(model.AuditLog{
				ActorRole: "control-plane",
				ActorID:   "store",
				Action:    "node.config.update",
				TargetID:  nodeID,
				Decision:  "DENIED",
				Detail:    mustJSON(map[string]string{"field": "chrome_profile_dir", "error": err.Error()}),
				CreatedAt: time.Now().UTC(),
			})
			return model.Node{}, fmt.Errorf("%w: %v", ErrInvalidPath, err)
		}
		node.ChromeProfileDir = cleaned
	}

	if cfg.ChromeDownloadDir != nil {
		cleaned, err := model.ValidateJailedPath(*cfg.ChromeDownloadDir, prefixes)
		if err != nil {
			m.appendAuditLocked(model.AuditLog{
				ActorRole: "control-plane",
				ActorID:   "store",
				Action:    "node.config.update",
				TargetID:  nodeID,
				Decision:  "DENIED",
				Detail:    mustJSON(map[string]string{"field": "chrome_download_dir", "error": err.Error()}),
				CreatedAt: time.Now().UTC(),
			})
			return model.Node{}, fmt.Errorf("%w: %v", ErrInvalidPath, err)
		}
		node.ChromeDownloadDir = cleaned
	}

	if cfg.GroupName != nil {
		node.GroupName = *cfg.GroupName
	}

	node.UpdatedAt = time.Now().UTC()
	m.nodes[nodeID] = node
	m.appendAuditLocked(model.AuditLog{
		ActorRole: "control-plane",
		ActorID:   "store",
		Action:    "node.config.update",
		TargetID:  nodeID,
		Decision:  "ALLOWED",
		Detail:    mustJSON(cfg),
		CreatedAt: node.UpdatedAt,
	})
	return node, nil
}

func (m *MemoryStore) RenewLease(_ context.Context, nodeID, holderID string, leaseDurationSec int) (model.NodeLease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	node, ok := m.nodes[nodeID]
	if !ok {
		return model.NodeLease{}, ErrNodeNotFound
	}
	if leaseDurationSec <= 0 {
		leaseDurationSec = defaultLeaseDurationSec
	}

	now := time.Now().UTC()
	existing, hasLease := m.leases[nodeID]
	expired := hasLease && !now.Before(existing.RenewTime.Add(time.Duration(existing.LeaseDurationSec)*time.Second))

	if !hasLease || existing.HolderID != holderID || expired {
		node.FenceToken++
	}
	node.Status = model.NodeStatusOnline
	node.UpdatedAt = now
	m.nodes[nodeID] = node

	lease := model.NodeLease{
		NodeID:           nodeID,
		HolderID:         holderID,
		FenceToken:       node.FenceToken,
		RenewTime:        now,
		LeaseDurationSec: leaseDurationSec,
	}
	m.leases[nodeID] = lease
	return lease, nil
}

func (m *MemoryStore) SweepExpiredLeases(_ context.Context, now time.Time) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if now.IsZero() {
		now = time.Now().UTC()
	}

	var offline []string
	for nodeID, lease := range m.leases {
		expiresAt := lease.RenewTime.Add(time.Duration(lease.LeaseDurationSec) * time.Second)
		if now.Before(expiresAt) {
			continue
		}

		node, ok := m.nodes[nodeID]
		if !ok || node.Status == model.NodeStatusOffline {
			continue
		}

		node.Status = model.NodeStatusOffline
		node.FenceToken++
		node.UpdatedAt = now
		m.nodes[nodeID] = node
		offline = append(offline, nodeID)

		var failedTaskIDs []string
		for taskID, task := range m.tasks {
			if task.NodeID != nodeID || task.State.IsTerminal() {
				continue
			}
			task.State = model.TaskFailed
			task.ErrorMessage = leaseExpiredReason
			task.UpdatedAt = now
			m.tasks[taskID] = task
			failedTaskIDs = append(failedTaskIDs, taskID)

			m.appendAuditLocked(model.AuditLog{
				ActorRole: "system",
				ActorID:   "lease-sweeper",
				Action:    "task.expire_on_lease_loss",
				TargetID:  taskID,
				Decision:  "ALLOWED",
				Detail:    mustJSON(map[string]any{"node_id": nodeID, "reason": leaseExpiredReason}),
				CreatedAt: now,
			})
		}

		sort.Strings(failedTaskIDs)
		m.appendAuditLocked(model.AuditLog{
			ActorRole: "system",
			ActorID:   "lease-sweeper",
			Action:    "node.lease.expired",
			TargetID:  nodeID,
			Decision:  "ALLOWED",
			Detail: mustJSON(map[string]any{
				"holder_id":       lease.HolderID,
				"new_fence_token": node.FenceToken,
				"failed_tasks":    failedTaskIDs,
			}),
			CreatedAt: now,
		})
	}

	sort.Strings(offline)
	return offline, nil
}

func (m *MemoryStore) CreateTask(_ context.Context, task model.FleetTask) (model.FleetTask, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	node, ok := m.nodes[task.NodeID]
	if !ok {
		return model.FleetTask{}, ErrNodeNotFound
	}

	now := time.Now().UTC()
	if task.ID == "" {
		task.ID = generateID("task")
	}
	task.FenceToken = node.FenceToken
	task.State = model.TaskQueued
	if task.CreatedAt.IsZero() {
		task.CreatedAt = now
	}
	task.UpdatedAt = now

	stored := cloneTask(task)
	m.tasks[stored.ID] = stored
	return cloneTask(stored), nil
}

func (m *MemoryStore) GetTask(_ context.Context, taskID string) (model.FleetTask, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	task, ok := m.tasks[taskID]
	if !ok {
		return model.FleetTask{}, ErrTaskNotFound
	}
	return cloneTask(task), nil
}

func (m *MemoryStore) ListTasks(_ context.Context, filter TaskListFilter) ([]model.FleetTask, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	limit := filter.Limit
	if limit <= 0 {
		limit = DefaultTaskListLimit
	}
	if limit > MaxTaskListLimit {
		limit = MaxTaskListLimit
	}

	candidates := make([]model.FleetTask, 0, len(m.tasks))
	for _, task := range m.tasks {
		if filter.NodeID != "" && task.NodeID != filter.NodeID {
			continue
		}
		if filter.State != "" && task.State != filter.State {
			continue
		}
		if filter.HasCursor {
			if task.CreatedAt.After(filter.BeforeTime) {
				continue
			}
			if task.CreatedAt.Equal(filter.BeforeTime) && task.ID >= filter.BeforeID {
				continue
			}
		}
		candidates = append(candidates, task)
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].CreatedAt.Equal(candidates[j].CreatedAt) {
			return candidates[i].ID > candidates[j].ID
		}
		return candidates[i].CreatedAt.After(candidates[j].CreatedAt)
	})

	var nextCursor string
	if len(candidates) > limit {
		candidates = candidates[:limit]
		last := candidates[limit-1]
		nextCursor = EncodeTaskCursor(last.CreatedAt, last.ID)
	}

	out := make([]model.FleetTask, 0, len(candidates))
	for _, t := range candidates {
		out = append(out, cloneTask(t))
	}
	return out, nextCursor, nil
}

func (m *MemoryStore) ClaimQueuedTasks(_ context.Context, nodeID string, limit int) ([]model.FleetTask, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	node, ok := m.nodes[nodeID]
	if !ok {
		return nil, ErrNodeNotFound
	}
	if limit <= 0 {
		return []model.FleetTask{}, nil
	}

	var candidates []model.FleetTask
	for _, task := range m.tasks {
		if task.NodeID == nodeID && task.State == model.TaskQueued {
			candidates = append(candidates, task)
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].CreatedAt.Equal(candidates[j].CreatedAt) {
			return candidates[i].ID < candidates[j].ID
		}
		return candidates[i].CreatedAt.Before(candidates[j].CreatedAt)
	})

	if len(candidates) > limit {
		candidates = candidates[:limit]
	}

	now := time.Now().UTC()
	claimed := make([]model.FleetTask, 0, len(candidates))
	for _, task := range candidates {
		task.State = model.TaskDispatched
		task.FenceToken = node.FenceToken
		task.UpdatedAt = now
		m.tasks[task.ID] = task
		claimed = append(claimed, cloneTask(task))
	}

	return claimed, nil
}

func (m *MemoryStore) TransitionTask(
	_ context.Context,
	taskID, nodeID string,
	fenceToken int64,
	nextState model.TaskState,
	result json.RawMessage,
	errMsg string,
) (model.FleetTask, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	task, ok := m.tasks[taskID]
	if !ok {
		return model.FleetTask{}, ErrTaskNotFound
	}

	now := time.Now().UTC()
	if task.NodeID != nodeID {
		m.appendAuditLocked(model.AuditLog{
			ActorRole: "worker",
			ActorID:   nodeID,
			Action:    "task.transition",
			TargetID:  taskID,
			Decision:  "DENIED",
			Detail:    mustJSON(map[string]any{"reason": "node ownership mismatch", "owner_node": task.NodeID}),
			CreatedAt: now,
		})
		return model.FleetTask{}, ErrPermissionDenied
	}

	node, ok := m.nodes[nodeID]
	if !ok {
		return model.FleetTask{}, ErrNodeNotFound
	}

	if fenceToken != node.FenceToken || fenceToken != task.FenceToken {
		m.appendAuditLocked(model.AuditLog{
			ActorRole: "worker",
			ActorID:   nodeID,
			Action:    "task.transition",
			TargetID:  taskID,
			Decision:  "DENIED",
			Detail: mustJSON(map[string]any{
				"reason":               "stale or mismatched fence token",
				"provided_fence_token": fenceToken,
				"node_fence_token":     node.FenceToken,
				"task_fence_token":     task.FenceToken,
			}),
			CreatedAt: now,
		})
		return model.FleetTask{}, ErrStaleFenceToken
	}

	if !model.CanTransition(task.State, nextState) {
		m.appendAuditLocked(model.AuditLog{
			ActorRole: "worker",
			ActorID:   nodeID,
			Action:    "task.transition",
			TargetID:  taskID,
			Decision:  "DENIED",
			Detail: mustJSON(map[string]any{
				"reason":       "invalid state transition",
				"from_state":   task.State,
				"target_state": nextState,
			}),
			CreatedAt: now,
		})
		return model.FleetTask{}, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, task.State, nextState)
	}

	task.State = nextState
	if result != nil {
		task.Result = cloneRaw(result)
	}
	if errMsg != "" {
		task.ErrorMessage = errMsg
	}
	task.UpdatedAt = now
	m.tasks[taskID] = task
	return cloneTask(task), nil
}

func (m *MemoryStore) SaveFrame(_ context.Context, nodeID string, contentType string, payload []byte) (model.NodeFrame, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.nodes[nodeID]; !ok {
		return model.NodeFrame{}, ErrNodeNotFound
	}

	sum := sha256.Sum256(payload)
	version := int64(1)
	if prev, ok := m.frames[nodeID]; ok {
		version = prev.Version + 1
	}

	if contentType == "" {
		contentType = "image/webp"
	}
	frame := model.NodeFrame{
		NodeID:      nodeID,
		Version:     version,
		ContentType: contentType,
		Payload:     cloneBytes(payload),
		SHA256:      hex.EncodeToString(sum[:]),
		CapturedAt:  time.Now().UTC(),
	}
	m.frames[nodeID] = frame
	return cloneFrame(frame), nil
}

func (m *MemoryStore) GetFrame(_ context.Context, nodeID string) (model.NodeFrame, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	frame, ok := m.frames[nodeID]
	if !ok {
		return model.NodeFrame{}, ErrFrameNotFound
	}
	return cloneFrame(frame), nil
}

func (m *MemoryStore) VerifyTaskFence(_ context.Context, taskID, nodeID string, fenceToken int64) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	task, ok := m.tasks[taskID]
	if !ok {
		return ErrTaskNotFound
	}
	if task.NodeID != nodeID {
		return ErrPermissionDenied
	}
	node, ok := m.nodes[nodeID]
	if !ok {
		return ErrNodeNotFound
	}
	if fenceToken != node.FenceToken || fenceToken != task.FenceToken {
		return ErrStaleFenceToken
	}
	return nil
}

func (m *MemoryStore) SaveArtifactFenced(_ context.Context, artifact model.TaskArtifact, fenceToken int64) (model.TaskArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	task, ok := m.tasks[artifact.TaskID]
	if !ok {
		return model.TaskArtifact{}, ErrTaskNotFound
	}
	if artifact.NodeID != task.NodeID {
		return model.TaskArtifact{}, ErrPermissionDenied
	}
	node, ok := m.nodes[artifact.NodeID]
	if !ok {
		return model.TaskArtifact{}, ErrNodeNotFound
	}
	if fenceToken != node.FenceToken || fenceToken != task.FenceToken {
		return model.TaskArtifact{}, ErrStaleFenceToken
	}
	if artifact.ID == "" {
		artifact.ID = generateID("art")
	}
	if artifact.UploadedAt.IsZero() {
		artifact.UploadedAt = time.Now().UTC()
	}
	m.artifacts[artifact.TaskID] = append(m.artifacts[artifact.TaskID], artifact)
	return artifact, nil
}

func (m *MemoryStore) SaveArtifact(_ context.Context, artifact model.TaskArtifact) (model.TaskArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	task, ok := m.tasks[artifact.TaskID]
	if !ok {
		return model.TaskArtifact{}, ErrTaskNotFound
	}
	if artifact.NodeID != "" && artifact.NodeID != task.NodeID {
		return model.TaskArtifact{}, ErrPermissionDenied
	}
	if artifact.NodeID == "" {
		artifact.NodeID = task.NodeID
	}
	if artifact.ID == "" {
		artifact.ID = generateID("art")
	}
	if artifact.UploadedAt.IsZero() {
		artifact.UploadedAt = time.Now().UTC()
	}

	m.artifacts[artifact.TaskID] = append(m.artifacts[artifact.TaskID], artifact)
	return artifact, nil
}

func (m *MemoryStore) ListTaskArtifacts(_ context.Context, taskID string) ([]model.TaskArtifact, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	list := m.artifacts[taskID]
	out := make([]model.TaskArtifact, len(list))
	copy(out, list)
	return out, nil
}

func (m *MemoryStore) GetSettings(_ context.Context) (model.FleetSettings, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	s := m.settings
	s.AllowedRootPrefixes = append([]string(nil), m.settings.AllowedRootPrefixes...)
	return s, nil
}

func (m *MemoryStore) UpdateSettings(_ context.Context, settings model.FleetSettings) (model.FleetSettings, error) {
	if err := model.ValidateFleetSettings(settings); err != nil {
		return model.FleetSettings{}, fmt.Errorf("%w: %v", ErrInvalidSettings, err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	settings.UpdatedAt = time.Now().UTC()
	settings.AllowedRootPrefixes = append([]string(nil), settings.AllowedRootPrefixes...)
	m.settings = settings
	return m.settings, nil
}

func (m *MemoryStore) AppendAudit(_ context.Context, entry model.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.appendAuditLocked(entry)
	return nil
}

func (m *MemoryStore) ListAuditLogs(_ context.Context, limit int) ([]model.AuditLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	n := len(m.auditLogs)
	if limit <= 0 || limit > n {
		limit = n
	}
	start := n - limit
	out := make([]model.AuditLog, limit)
	for i := 0; i < limit; i++ {
		e := m.auditLogs[start+i]
		e.Detail = cloneRaw(e.Detail)
		out[i] = e
	}
	return out, nil
}

func (m *MemoryStore) appendAuditLocked(entry model.AuditLog) {
	m.nextAuditID++
	entry.ID = m.nextAuditID
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	entry.Detail = cloneRaw(entry.Detail)
	m.auditLogs = append(m.auditLogs, entry)
}

func generateID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s_%s", prefix, hex.EncodeToString(b[:]))
}

func mustJSON(v any) json.RawMessage {
	raw, _ := json.Marshal(v)
	return raw
}

func cloneRaw(raw json.RawMessage) json.RawMessage {
	if raw == nil {
		return nil
	}
	cp := make(json.RawMessage, len(raw))
	copy(cp, raw)
	return cp
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}

func cloneFrame(f model.NodeFrame) model.NodeFrame {
	f.Payload = cloneBytes(f.Payload)
	return f
}

func cloneTask(t model.FleetTask) model.FleetTask {
	t.Action = cloneRaw(t.Action)
	t.Result = cloneRaw(t.Result)
	if t.CompletionSpec != nil {
		cp := *t.CompletionSpec
		cp.ExcludeSuffix = append([]string(nil), cp.ExcludeSuffix...)
		t.CompletionSpec = &cp
	}
	return t
}

func (m *MemoryStore) CreateCanaryRollout(_ context.Context, rollout model.CanaryRollout) (model.CanaryRollout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.rollouts[rollout.ID]; exists {
		return model.CanaryRollout{}, ErrRolloutExists
	}
	now := time.Now().UTC()
	rollout.RecordVersion = 1
	rollout.CreatedAt = now
	rollout.UpdatedAt = now
	stored := cloneRollout(rollout)
	m.rollouts[rollout.ID] = stored
	return cloneRollout(stored), nil
}

func (m *MemoryStore) GetCanaryRollout(_ context.Context, rolloutID string) (model.CanaryRollout, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	rollout, ok := m.rollouts[rolloutID]
	if !ok {
		return model.CanaryRollout{}, ErrRolloutNotFound
	}
	return cloneRollout(rollout), nil
}

func (m *MemoryStore) UpdateCanaryRollout(_ context.Context, rollout model.CanaryRollout, expectedVersion int64) (model.CanaryRollout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cur, ok := m.rollouts[rollout.ID]
	if !ok {
		return model.CanaryRollout{}, ErrRolloutNotFound
	}
	if cur.RecordVersion != expectedVersion {
		return model.CanaryRollout{}, ErrRolloutConflict
	}
	rollout.RecordVersion = cur.RecordVersion + 1
	rollout.CreatedAt = cur.CreatedAt
	rollout.UpdatedAt = time.Now().UTC()
	stored := cloneRollout(rollout)
	m.rollouts[rollout.ID] = stored
	return cloneRollout(stored), nil
}

func (m *MemoryStore) CountCanaryRollouts(_ context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return len(m.rollouts), nil
}

func cloneRollout(r model.CanaryRollout) model.CanaryRollout {
	r.Signature = cloneBytes(r.Signature)
	r.RingsJSON = cloneRaw(r.RingsJSON)
	if r.RingStartedAt != nil {
		t := r.RingStartedAt.UTC()
		r.RingStartedAt = &t
	}
	if r.RolledBackAt != nil {
		t := r.RolledBackAt.UTC()
		r.RolledBackAt = &t
	}
	return r
}
