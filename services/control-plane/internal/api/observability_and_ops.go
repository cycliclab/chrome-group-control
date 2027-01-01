package api

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/canary"
	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/store"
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
	rolloutCount, err := s.store.CountCanaryRollouts(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "METRICS_STORE_ERROR", "message": "failed to count canary rollouts"})
		return
	}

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
	matched, data, status, errPayload := s.lookupAndReadArtifact(
		r.Context(), a, r.PathValue("id"), r.PathValue("filename"), true,
	)
	if status >= 400 {
		writeJSON(w, status, errPayload)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", matched.Filename))
	w.Header().Set("X-CGC-Artifact-SHA256", matched.SHA256)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) lookupAndReadArtifact(
	ctx context.Context,
	a actor,
	rawTaskID, rawFilename string,
	includeBytes bool,
) (*model.TaskArtifact, []byte, int, map[string]any) {
	taskID, err := sanitizeFilename(rawTaskID)
	if err != nil {
		return nil, nil, http.StatusBadRequest, map[string]any{"error": "INVALID_TASK_ID", "message": err.Error()}
	}
	safeName, err := sanitizeFilename(rawFilename)
	if err != nil {
		return nil, nil, http.StatusBadRequest, map[string]any{"error": "INVALID_FILENAME", "message": err.Error()}
	}

	artifacts, err := s.store.ListTaskArtifacts(ctx, taskID)
	if err != nil {
		return nil, nil, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()}
	}
	var matched *model.TaskArtifact
	for i := range artifacts {
		if artifacts[i].Filename == safeName {
			art := artifacts[i]
			matched = &art
			break
		}
	}
	if matched == nil {
		return nil, nil, http.StatusNotFound, map[string]any{"error": "ARTIFACT_NOT_FOUND", "message": "artifact not found for task"}
	}

	if !includeBytes {
		s.recordAudit(ctx, a, "get_artifact_metadata", taskID+"/"+safeName, "ALLOWED", map[string]any{
			"sha256":     matched.SHA256,
			"size_bytes": matched.SizeBytes,
		})
		return matched, nil, http.StatusOK, nil
	}

	if s.cfg.ArtifactDir == "" {
		return nil, nil, http.StatusNotFound, map[string]any{"error": "ARTIFACT_STORAGE_DISABLED", "message": "artifact directory is not configured"}
	}
	cleanBase := filepath.Clean(s.cfg.ArtifactDir)
	fullPath := filepath.Clean(filepath.Join(cleanBase, taskID, safeName))
	rel, err := filepath.Rel(cleanBase, fullPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return nil, nil, http.StatusBadRequest, map[string]any{"error": "INVALID_ARTIFACT_PATH", "message": "artifact path escapes storage root"}
	}
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, nil, http.StatusNotFound, map[string]any{"error": "ARTIFACT_FILE_MISSING", "message": "artifact payload unavailable"}
	}

	s.recordAudit(ctx, a, "download_artifact", taskID+"/"+safeName, "ALLOWED", map[string]any{
		"sha256":     matched.SHA256,
		"size_bytes": len(data),
	})
	return matched, data, http.StatusOK, nil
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
	status, payload := s.createCanaryRollout(r.Context(), a, req)
	writeJSON(w, status, payload)
}

func (s *Server) createCanaryRollout(ctx context.Context, a actor, req createCanaryRolloutRequest) (int, map[string]any) {
	sig, err := base64.StdEncoding.DecodeString(req.SignatureBase64)
	if err != nil {
		return http.StatusBadRequest, map[string]any{"error": "INVALID_SIGNATURE_ENCODING", "message": err.Error()}
	}
	pubBytes, err := base64.StdEncoding.DecodeString(req.PublicKeyBase64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return http.StatusBadRequest, map[string]any{"error": "INVALID_PUBLIC_KEY", "message": "ed25519 public_key_base64 is invalid"}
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
		s.recordAudit(ctx, a, "create_canary_rollout", rolloutID, "DENIED", map[string]any{"reason": err.Error()})
		return http.StatusBadRequest, map[string]any{"error": "INVALID_ROLLOUT", "message": err.Error()}
	}

	ring0Nodes, err := ctrl.StartRing0()
	if err != nil {
		return http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()}
	}

	rec, err := snapshotToModel(ctrl.Snapshot())
	if err != nil {
		return http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()}
	}
	if _, err := s.store.CreateCanaryRollout(ctx, rec); err != nil {
		if errors.Is(err, store.ErrRolloutExists) {
			return http.StatusConflict, map[string]any{"error": "ROLLOUT_ALREADY_EXISTS", "message": err.Error()}
		}
		return http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()}
	}

	s.recordAudit(ctx, a, "create_canary_rollout", rolloutID, "ALLOWED", map[string]any{
		"component": req.Component,
		"version":   req.Version,
		"ring0":     ring0Nodes,
	})

	state, ring := ctrl.State()
	return http.StatusCreated, map[string]any{
		"id":           rolloutID,
		"state":        state,
		"current_ring": ring,
		"ring0_nodes":  ring0Nodes,
	}
}

func (s *Server) handleGetCanaryRollout(w http.ResponseWriter, r *http.Request, _ actor) {
	status, payload := s.getCanaryRollout(r.Context(), r.PathValue("id"))
	writeJSON(w, status, payload)
}

func (s *Server) getCanaryRollout(ctx context.Context, rolloutID string) (int, map[string]any) {
	rec, err := s.store.GetCanaryRollout(ctx, rolloutID)
	if err != nil {
		if errors.Is(err, store.ErrRolloutNotFound) {
			return http.StatusNotFound, map[string]any{"error": "ROLLOUT_NOT_FOUND", "message": "canary rollout not found"}
		}
		return http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()}
	}
	return http.StatusOK, map[string]any{
		"id":           rec.ID,
		"state":        canary.RolloutState(rec.State),
		"current_ring": canary.Ring(rec.CurrentRing),
	}
}

type evaluateCanaryRequest struct {
	Health map[string]struct {
		Healthy       bool   `json:"healthy"`
		ActiveSlot    string `json:"active_slot,omitempty"`
		FailureReason string `json:"failure_reason,omitempty"`
	} `json:"health"`
}

func (s *Server) handleEvaluateCanaryRollout(w http.ResponseWriter, r *http.Request, a actor) {
	var req evaluateCanaryRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BAD_REQUEST", "message": "invalid JSON body"})
		return
	}
	status, payload := s.evaluateCanaryRollout(r.Context(), a, r.PathValue("id"), req)
	writeJSON(w, status, payload)
}

func (s *Server) evaluateCanaryRollout(ctx context.Context, a actor, rolloutID string, req evaluateCanaryRequest) (int, any) {
	rec, err := s.store.GetCanaryRollout(ctx, rolloutID)
	if err != nil {
		if errors.Is(err, store.ErrRolloutNotFound) {
			return http.StatusNotFound, map[string]any{"error": "ROLLOUT_NOT_FOUND", "message": "canary rollout not found"}
		}
		return http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()}
	}

	snap, err := modelToSnapshot(rec)
	if err != nil {
		return http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()}
	}
	ctrl, err := canary.RestoreController(snap)
	if err != nil {
		return http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()}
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
		return http.StatusConflict, map[string]any{"error": "ROLLOUT_CLOSED", "message": err.Error()}
	}

	updatedRec, err := snapshotToModel(ctrl.Snapshot())
	if err != nil {
		return http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()}
	}
	if _, err := s.store.UpdateCanaryRollout(ctx, updatedRec, rec.RecordVersion); err != nil {
		if errors.Is(err, store.ErrRolloutConflict) {
			return http.StatusConflict, map[string]any{"error": "ROLLOUT_CONFLICT", "message": err.Error()}
		}
		if errors.Is(err, store.ErrRolloutNotFound) {
			return http.StatusNotFound, map[string]any{"error": "ROLLOUT_NOT_FOUND", "message": "canary rollout not found"}
		}
		return http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()}
	}

	s.recordAudit(ctx, a, "evaluate_canary_rollout", rolloutID, "ALLOWED", map[string]any{
		"state":          decision.State,
		"current_ring":   decision.CurrentRing,
		"rollback_nodes": decision.RollbackNodes,
		"failed_nodes":   decision.FailedNodes,
	})

	return http.StatusOK, decision
}

func snapshotToModel(snap canary.Snapshot) (model.CanaryRollout, error) {
	ringsMap := make(map[string][]string, len(snap.Rings))
	for r, nodes := range snap.Rings {
		ringsMap[strconv.Itoa(int(r))] = nodes
	}
	ringsRaw, err := json.Marshal(ringsMap)
	if err != nil {
		return model.CanaryRollout{}, err
	}
	bakeSec := int(snap.BakeWindow / time.Second)
	if bakeSec <= 0 {
		bakeSec = 120
	}
	return model.CanaryRollout{
		ID:            snap.ID,
		Component:     snap.Manifest.Component,
		Version:       snap.Manifest.Version,
		ArtifactURL:   snap.Manifest.ArtifactURL,
		SHA256Hex:     snap.Manifest.SHA256Hex,
		Signature:     snap.Manifest.Signature,
		RingsJSON:     ringsRaw,
		CurrentRing:   int(snap.CurrentRing),
		State:         string(snap.State),
		BakeWindowSec: bakeSec,
		RingStartedAt: snap.RingStartedAt,
		RolledBackAt:  snap.RolledBackAt,
	}, nil
}

func modelToSnapshot(rec model.CanaryRollout) (canary.Snapshot, error) {
	var ringsMap map[string][]string
	if err := json.Unmarshal(rec.RingsJSON, &ringsMap); err != nil {
		return canary.Snapshot{}, fmt.Errorf("decode rings_json: %w", err)
	}
	rings := make(map[canary.Ring][]string, 3)
	for k, nodes := range ringsMap {
		n, err := strconv.Atoi(k)
		if err != nil {
			return canary.Snapshot{}, fmt.Errorf("invalid ring key %q: %w", k, err)
		}
		rings[canary.Ring(n)] = nodes
	}
	return canary.Snapshot{
		ID: rec.ID,
		Manifest: canary.ReleaseManifest{
			Component:   rec.Component,
			Version:     rec.Version,
			ArtifactURL: rec.ArtifactURL,
			SHA256Hex:   rec.SHA256Hex,
			Signature:   rec.Signature,
		},
		Rings:         rings,
		CurrentRing:   canary.Ring(rec.CurrentRing),
		State:         canary.RolloutState(rec.State),
		BakeWindow:    time.Duration(rec.BakeWindowSec) * time.Second,
		RingStartedAt: rec.RingStartedAt,
		RolledBackAt:  rec.RolledBackAt,
	}, nil
}
