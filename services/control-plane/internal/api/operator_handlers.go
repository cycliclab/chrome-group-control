package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/store"
)

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request, _ actor) {
	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (s *Server) handleUpdateNodeConfig(w http.ResponseWriter, r *http.Request, a actor) {
	nodeID := r.PathValue("id")
	var req model.NodeConfigUpdate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BAD_REQUEST", "message": "invalid JSON body"})
		return
	}
	updated, err := s.store.UpdateNodeConfig(r.Context(), nodeID, req)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNodeNotFound):
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "NODE_NOT_FOUND", "message": err.Error()})
		case errors.Is(err, store.ErrInvalidPath):
			s.recordAudit(r.Context(), a, "update_node_config", nodeID, "DENIED", map[string]any{"reason": err.Error()})
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_PATH", "message": err.Error()})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		}
		return
	}
	s.recordAudit(r.Context(), a, "update_node_config", nodeID, "ALLOWED", map[string]any{
		"chrome_profile_dir":  updated.ChromeProfileDir,
		"chrome_download_dir": updated.ChromeDownloadDir,
		"group_name":          updated.GroupName,
	})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleGetNodeFrame(w http.ResponseWriter, r *http.Request, _ actor) {
	nodeID := r.PathValue("id")
	frame, err := s.store.GetFrame(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrFrameNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "FRAME_NOT_FOUND", "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}

	etag := fmt.Sprintf("\"%s\"", frame.SHA256)
	w.Header().Set("ETag", etag)
	w.Header().Set("X-CGC-Frame-Version", strconv.FormatInt(frame.Version, 10))
	w.Header().Set("X-CGC-Captured-At", frame.CapturedAt.UTC().Format(time.RFC3339))
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	ct := frame.ContentType
	if ct == "" {
		ct = "image/webp"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(frame.Payload)
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request, _ actor) {
	settings, err := s.store.GetSettings(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request, a actor) {
	var req model.FleetSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BAD_REQUEST", "message": "invalid JSON body"})
		return
	}
	if err := model.ValidateFleetSettings(req); err != nil {
		s.recordAudit(r.Context(), a, "update_settings", "fleet", "DENIED", map[string]any{"reason": err.Error()})
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_SETTINGS", "message": err.Error()})
		return
	}
	updated, err := s.store.UpdateSettings(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	s.recordAudit(r.Context(), a, "update_settings", "fleet", "ALLOWED", map[string]any{
		"controller_local_enabled": updated.ControllerLocalEnabled,
		"ansible_bin_path":         updated.AnsibleBinPath,
	})
	writeJSON(w, http.StatusOK, updated)
}

type createTasksRequest struct {
	NodeIDs        []string              `json:"node_ids"`
	Action         json.RawMessage       `json:"action"`
	CompletionSpec *model.CompletionSpec `json:"completion_spec,omitempty"`
	Approved       bool                  `json:"approved"`
	BatchID        string                `json:"batch_id,omitempty"`
}

type dispatchOutcome struct {
	NodeID         string           `json:"node_id"`
	TaskID         string           `json:"task_id,omitempty"`
	State          model.TaskState  `json:"state,omitempty"`
	DispatchStatus string           `json:"dispatch_status"`
	Error          string           `json:"error,omitempty"`
	Task           *model.FleetTask `json:"task,omitempty"`
}

func (s *Server) handleCreateTasks(w http.ResponseWriter, r *http.Request, a actor) {
	var req createTasksRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BAD_REQUEST", "message": "invalid JSON body"})
		return
	}
	status, payload := s.dispatchTasks(r.Context(), a, req)
	writeJSON(w, status, payload)
}

func (s *Server) dispatchTasks(ctx context.Context, a actor, req createTasksRequest) (int, map[string]any) {
	if len(req.NodeIDs) == 0 {
		return http.StatusBadRequest, map[string]any{
			"error":   "BAD_REQUEST",
			"message": "node_ids must contain at least one target node",
		}
	}
	if len(req.Action) == 0 {
		return http.StatusBadRequest, map[string]any{
			"error":   "BAD_REQUEST",
			"message": "action payload is required",
		}
	}
	if len(req.NodeIDs) > 1 && !req.Approved {
		s.recordAudit(ctx, a, "dispatch_tasks", strings.Join(req.NodeIDs, ","), "DENIED", map[string]any{
			"reason":     "multi-node broadcast requires explicit operator approval",
			"node_count": len(req.NodeIDs),
		})
		return http.StatusForbidden, map[string]any{
			"error":      "APPROVAL_REQUIRED",
			"message":    "multi-node broadcast requires approved=true",
			"node_count": len(req.NodeIDs),
		}
	}

	settings, err := s.store.GetSettings(ctx)
	if err != nil {
		return http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()}
	}

	batchID := strings.TrimSpace(req.BatchID)
	if batchID == "" && len(req.NodeIDs) > 1 {
		batchID = randomHexID("batch")
	}

	outcomes := make([]dispatchOutcome, 0, len(req.NodeIDs))
	tasks := make([]model.FleetTask, 0, len(req.NodeIDs))

	for _, nodeID := range req.NodeIDs {
		node, err := s.store.GetNode(ctx, nodeID)
		if err != nil {
			outcomes = append(outcomes, dispatchOutcome{
				NodeID:         nodeID,
				DispatchStatus: "error",
				Error:          err.Error(),
			})
			continue
		}
		if node.Role == model.NodeRoleControllerLocal && !settings.ControllerLocalEnabled {
			outcomes = append(outcomes, dispatchOutcome{
				NodeID:         nodeID,
				DispatchStatus: "rejected",
				Error:          "controller-local execution is disabled in fleet settings",
			})
			continue
		}

		created, err := s.store.CreateTask(ctx, model.FleetTask{
			NodeID:         node.ID,
			BatchID:        batchID,
			FenceToken:     node.FenceToken,
			State:          model.TaskQueued,
			Action:         req.Action,
			CompletionSpec: req.CompletionSpec,
			CreatedBy:      a.ID,
		})
		if err != nil {
			outcomes = append(outcomes, dispatchOutcome{
				NodeID:         nodeID,
				DispatchStatus: "error",
				Error:          err.Error(),
			})
			continue
		}

		taskCopy := created
		tasks = append(tasks, created)
		outcomes = append(outcomes, dispatchOutcome{
			NodeID:         node.ID,
			TaskID:         created.ID,
			State:          created.State,
			DispatchStatus: "queued",
			Task:           &taskCopy,
		})
	}

	s.recordAudit(ctx, a, "dispatch_tasks", batchID, "ALLOWED", map[string]any{
		"node_count": len(req.NodeIDs),
		"approved":   req.Approved,
	})

	return http.StatusAccepted, map[string]any{
		"batch_id":         batchID,
		"tasks":            tasks,
		"dispatch_results": outcomes,
	}
}

func validTaskState(state model.TaskState) bool {
	switch state {
	case model.TaskQueued, model.TaskDispatched, model.TaskRunning, model.TaskVerifying,
		model.TaskCompleted, model.TaskFailed, model.TaskExpired:
		return true
	default:
		return false
	}
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request, _ actor) {
	q := r.URL.Query()
	filter := store.TaskListFilter{
		NodeID: strings.TrimSpace(q.Get("node_id")),
		Limit:  store.DefaultTaskListLimit,
	}

	if rawState := strings.TrimSpace(q.Get("state")); rawState != "" {
		st := model.TaskState(rawState)
		if !validTaskState(st) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   "INVALID_QUERY",
				"message": fmt.Sprintf("unsupported task state %q", rawState),
			})
			return
		}
		filter.State = st
	}

	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 || parsed > store.MaxTaskListLimit {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   "INVALID_QUERY",
				"message": fmt.Sprintf("limit must be an integer between 1 and %d", store.MaxTaskListLimit),
			})
			return
		}
		filter.Limit = parsed
	}

	if rawBefore := strings.TrimSpace(q.Get("before")); rawBefore != "" {
		beforeTime, beforeID, err := store.DecodeTaskCursor(rawBefore)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   "INVALID_QUERY",
				"message": "invalid before cursor",
			})
			return
		}
		filter.HasCursor = true
		filter.BeforeTime = beforeTime
		filter.BeforeID = beforeID
	}

	tasks, nextCursor, err := s.store.ListTasks(r.Context(), filter)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tasks":       tasks,
		"next_cursor": nextCursor,
	})
}

func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request, _ actor) {
	taskID := r.PathValue("id")
	task, err := s.store.GetTask(r.Context(), taskID)
	if err != nil {
		if errors.Is(err, store.ErrTaskNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "TASK_NOT_FOUND", "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	artifacts, err := s.store.ListTaskArtifacts(r.Context(), taskID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task":      task,
		"artifacts": artifacts,
	})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request, _ actor) {
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 1000 {
			limit = parsed
		}
	}
	logs, err := s.store.ListAuditLogs(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}
