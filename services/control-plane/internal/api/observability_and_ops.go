package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/canary"
	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/model"
)

// handleMetrics exposes lightweight Prometheus text exposition metrics for fleet observability.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "METRICS_STORE_ERROR", "message": "failed to list nodes"})
		return
	}
	online := 0
	for _, n := range nodes {
		if n.Status == model.NodeStatusOnline {
			online++
		}
	}
	logs, err := s.store.ListAuditLogs(r.Context(), 1000)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "METRICS_STORE_ERROR", "message": "failed to list audit logs"})
		return
	}

	s.canaryMu.RLock()
	rolloutCount := len(s.rollouts)
	s.canaryMu.RUnlock()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w,
		"# HELP cgc_nodes_total Total registered browser nodes.\n"+
			"# TYPE cgc_nodes_total gauge\n"+
			"cgc_nodes_total %d\n"+
			"# HELP cgc_nodes_online Currently online browser nodes with valid leases.\n"+
			"# TYPE cgc_nodes_online gauge\n"+
			"cgc_nodes_online %d\n"+
			"# HELP cgc_audit_logs_recent Count of recent append-only audit log entries.\n"+
			"# TYPE cgc_audit_logs_recent gauge\n"+
			"cgc_audit_logs_recent %d\n"+
			"# HELP cgc_canary_rollouts_total Total registered signed binary canary rollouts.\n"+
			"# TYPE cgc_canary_rollouts_total gauge\n"+
			"cgc_canary_rollouts_total %d\n",
		len(nodes), online, len(logs), rolloutCount,
	)
}

// handleDownloadTaskArtifact allows authenticated Operators to download a task artifact
// verified by filename sanitization and task metadata lookup.
func (s *Server) handleDownloadTaskArtifact(w http.ResponseWriter, r *http.Request, a actor) {
	taskID, err := sanitizeFilename(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_TASK_ID", "message": err.Error()})
		return
	}
	safeName, err := sanitizeFilename(r.PathValue("filename"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_FILENAME", "message": err.Error()})
		return
	}

	artifacts, err := s.store.ListTaskArtifacts(r.Context(), taskID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	var matched *model.TaskArtifact
	for i := range artifacts {
		if artifacts[i].Filename == safeName {
			matched = &artifacts[i]
			break
		}
	}
	if matched == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "ARTIFACT_NOT_FOUND", "message": "artifact not found for task"})
		return
	}

	if s.cfg.ArtifactDir == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "ARTIFACT_STORAGE_DISABLED", "message": "artifact directory is not configured"})
		return
	}
	cleanBase := filepath.Clean(s.cfg.ArtifactDir)
	fullPath := filepath.Clean(filepath.Join(cleanBase, taskID, safeName))
	rel, err := filepath.Rel(cleanBase, fullPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_ARTIFACT_PATH", "message": "artifact path escapes storage root"})
		return
	}
	data, err := os.ReadFile(fullPath)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "ARTIFACT_FILE_MISSING", "message": "artifact payload unavailable"})
		return
	}

	s.recordAudit(r.Context(), a, "download_artifact", taskID+"/"+safeName, "ALLOWED", map[string]any{
		"sha256":     matched.SHA256,
		"size_bytes": len(data),
	})

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", safeName))
	w.Header().Set("X-CGC-Artifact-SHA256", matched.SHA256)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

type createCanaryRolloutRequest struct {
	ID              string   `json:"id,omitempty"`
	Component       string   `json:"component"`
	Version         string   `json:"version"`
	ArtifactURL     string   `json:"artifact_url"`
	SHA256Hex       string   `json:"sha256"`
	SignatureBase64 string   `json:"signature_base64"`
	PublicKeyBase64 string   `json:"public_key_base64"`
	Ring0           []string `json:"ring0"`
	Ring1           []string `json:"ring1,omitempty"`
	Ring2           []string `json:"ring2,omitempty"`
	BakeWindowSec   int      `json:"bake_window_sec,omitempty"`
}

func (s *Server) handleCreateCanaryRollout(w http.ResponseWriter, r *http.Request, a actor) {
	var req createCanaryRolloutRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BAD_REQUEST", "message": "invalid JSON body"})
		return
	}

	sig, err := base64.StdEncoding.DecodeString(req.SignatureBase64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_SIGNATURE_ENCODING", "message": err.Error()})
		return
	}
	pubBytes, err := base64.StdEncoding.DecodeString(req.PublicKeyBase64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_PUBLIC_KEY", "message": "ed25519 public_key_base64 is invalid"})
		return
	}

	rolloutID := req.ID
	if rolloutID == "" {
		rolloutID = randomHexID("rollout")
	}
	bakeDur := time.Duration(req.BakeWindowSec) * time.Second
	if bakeDur <= 0 {
		bakeDur = 2 * time.Minute
	}

	ctrl, err := canary.NewController(
		rolloutID,
		canary.ReleaseManifest{
			Component:   req.Component,
			Version:     req.Version,
			ArtifactURL: req.ArtifactURL,
			SHA256Hex:   req.SHA256Hex,
			Signature:   sig,
		},
		ed25519.PublicKey(pubBytes),
		map[canary.Ring][]string{
			canary.Ring0: req.Ring0,
			canary.Ring1: req.Ring1,
			canary.Ring2: req.Ring2,
		},
		bakeDur,
	)
	if err != nil {
		s.recordAudit(r.Context(), a, "create_canary_rollout", rolloutID, "DENIED", map[string]any{"reason": err.Error()})
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_ROLLOUT", "message": err.Error()})
		return
	}

	ring0Nodes, err := ctrl.StartRing0()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}

	s.canaryMu.Lock()
	s.rollouts[rolloutID] = ctrl
	s.canaryMu.Unlock()

	s.recordAudit(r.Context(), a, "create_canary_rollout", rolloutID, "ALLOWED", map[string]any{
		"component": req.Component,
		"version":   req.Version,
		"ring0":     ring0Nodes,
	})

	state, ring := ctrl.State()
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":           rolloutID,
		"state":        state,
		"current_ring": ring,
		"ring0_nodes":  ring0Nodes,
	})
}

func (s *Server) handleGetCanaryRollout(w http.ResponseWriter, r *http.Request, _ actor) {
	rolloutID := r.PathValue("id")
	s.canaryMu.RLock()
	ctrl, ok := s.rollouts[rolloutID]
	s.canaryMu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "ROLLOUT_NOT_FOUND", "message": "canary rollout not found"})
		return
	}
	state, ring := ctrl.State()
	writeJSON(w, http.StatusOK, map[string]any{
		"id":           rolloutID,
		"state":        state,
		"current_ring": ring,
	})
}

type evaluateCanaryRequest struct {
	Health map[string]struct {
		Healthy       bool   `json:"healthy"`
		ActiveSlot    string `json:"active_slot,omitempty"`
		FailureReason string `json:"failure_reason,omitempty"`
	} `json:"health"`
}

func (s *Server) handleEvaluateCanaryRollout(w http.ResponseWriter, r *http.Request, a actor) {
	rolloutID := r.PathValue("id")
	s.canaryMu.RLock()
	ctrl, ok := s.rollouts[rolloutID]
	s.canaryMu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "ROLLOUT_NOT_FOUND", "message": "canary rollout not found"})
		return
	}

	var req evaluateCanaryRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BAD_REQUEST", "message": "invalid JSON body"})
		return
	}

	healthMap := make(map[string]canary.NodeLeaseHealth, len(req.Health))
	for nodeID, h := range req.Health {
		healthMap[nodeID] = canary.NodeLeaseHealth{
			NodeID:        nodeID,
			Healthy:       h.Healthy,
			ActiveSlot:    h.ActiveSlot,
			FailureReason: h.FailureReason,
		}
	}

	decision, err := ctrl.EvaluateBakeWindow(healthMap)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "ROLLOUT_CLOSED", "message": err.Error()})
		return
	}

	s.recordAudit(r.Context(), a, "evaluate_canary_rollout", rolloutID, "ALLOWED", map[string]any{
		"state":          decision.State,
		"current_ring":   decision.CurrentRing,
		"rollback_nodes": decision.RollbackNodes,
		"failed_nodes":   decision.FailedNodes,
	})

	writeJSON(w, http.StatusOK, decision)
}
