package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/store"
)

const (
	defaultLeaseMaxClaim = 8
	capLeaseMaxClaim     = 32
)

type workerLeaseRequest struct {
	Hostname         string `json:"hostname"`
	TailscaleTag     string `json:"tailscale_tag"`
	Role             string `json:"role"`
	Width            int    `json:"width"`
	Height           int    `json:"height"`
	GroupName        string `json:"group_name"`
	HolderID         string `json:"holder_id"`
	LeaseDurationSec int    `json:"lease_duration_sec"`
	MaxClaim         *int   `json:"max_claim,omitempty"`
}

type workerLeaseResponse struct {
	Lease      model.NodeLease   `json:"lease"`
	Tasks      []model.FleetTask `json:"tasks"`
	NodeConfig model.NodeConfig  `json:"node_config"`
}

func (s *Server) handleWorkerLease(w http.ResponseWriter, r *http.Request, a actor) {
	nodeID := r.PathValue("id")
	if a.ID != nodeID {
		s.recordAudit(r.Context(), a, "worker_renew_lease", nodeID, "DENIED", map[string]any{
			"reason": "cross-node worker access forbidden",
		})
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":   "PERMISSION_DENIED",
			"message": "worker cannot renew lease for another node",
		})
		return
	}

	var req workerLeaseRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BAD_REQUEST", "message": "invalid JSON body"})
		return
	}
	reqRole := strings.TrimSpace(req.Role)
	if reqRole != "" && reqRole != model.NodeRoleWorker {
		s.recordAudit(r.Context(), a, "worker_renew_lease", nodeID, "DENIED", map[string]any{
			"reason":         "worker cannot self-assign privileged node role",
			"requested_role": reqRole,
		})
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":   "PERMISSION_DENIED",
			"message": "worker role cannot be escalated via lease request",
		})
		return
	}

	maxClaim := defaultLeaseMaxClaim
	if req.MaxClaim != nil {
		if *req.MaxClaim < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   "BAD_REQUEST",
				"message": "max_claim must be >= 0",
			})
			return
		}
		maxClaim = *req.MaxClaim
		if maxClaim > capLeaseMaxClaim {
			maxClaim = capLeaseMaxClaim
		}
	}

	hostname := req.Hostname
	if hostname == "" {
		hostname = nodeID
	}
	holderID := req.HolderID
	if holderID == "" {
		holderID = nodeID
	}

	node, err := s.store.UpsertNode(r.Context(), model.Node{
		ID:           nodeID,
		Hostname:     hostname,
		TailscaleTag: req.TailscaleTag,
		Role:         model.NodeRoleWorker,
		Status:       model.NodeStatusOnline,
		Width:        req.Width,
		Height:       req.Height,
		GroupName:    req.GroupName,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}

	lease, err := s.store.RenewLease(r.Context(), nodeID, holderID, req.LeaseDurationSec)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}

	claimed := []model.FleetTask{}
	if maxClaim > 0 {
		claimed, err = s.store.ClaimQueuedTasks(r.Context(), nodeID, maxClaim)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
			return
		}
		if claimed == nil {
			claimed = []model.FleetTask{}
		}
	}

	settings, err := s.store.GetSettings(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	prefixes := make([]string, len(settings.AllowedRootPrefixes))
	copy(prefixes, settings.AllowedRootPrefixes)

	writeJSON(w, http.StatusOK, workerLeaseResponse{
		Lease: lease,
		Tasks: claimed,
		NodeConfig: model.NodeConfig{
			ChromeProfileDir:    node.ChromeProfileDir,
			ChromeDownloadDir:   node.ChromeDownloadDir,
			AllowedRootPrefixes: prefixes,
		},
	})
}

func (s *Server) handleWorkerPutFrame(w http.ResponseWriter, r *http.Request, a actor) {
	nodeID := r.PathValue("id")
	if a.ID != nodeID {
		s.recordAudit(r.Context(), a, "worker_put_frame", nodeID, "DENIED", map[string]any{
			"reason": "cross-node frame upload forbidden",
		})
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":   "PERMISSION_DENIED",
			"message": "worker cannot upload frame for another node",
		})
		return
	}

	payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFrameBytes))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "FRAME_TOO_LARGE", "message": err.Error()})
		return
	}
	if len(payload) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BAD_REQUEST", "message": "empty frame payload"})
		return
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		ct = "image/webp"
	}

	frame, err := s.store.SaveFrame(r.Context(), nodeID, ct, payload)
	if err != nil {
		if errors.Is(err, store.ErrNodeNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "NODE_NOT_FOUND", "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":     frame.NodeID,
		"version":     frame.Version,
		"sha256":      frame.SHA256,
		"captured_at": frame.CapturedAt,
	})
}

type workerTaskProgressRequest struct {
	FenceToken int64           `json:"fence_token"`
	State      model.TaskState `json:"state"`
}

func (s *Server) handleWorkerTaskProgress(w http.ResponseWriter, r *http.Request, a actor) {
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
	if task.NodeID != a.ID {
		s.recordAudit(r.Context(), a, "worker_task_progress", taskID, "DENIED", map[string]any{
			"reason": "worker attempted to update task owned by another node",
		})
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":   "PERMISSION_DENIED",
			"message": "worker cannot update task belonging to another node",
		})
		return
	}

	var req workerTaskProgressRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BAD_REQUEST", "message": "invalid JSON body"})
		return
	}
	if req.State != model.TaskRunning && req.State != model.TaskVerifying {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":   "BAD_REQUEST",
			"message": "progress state must be running or verifying",
		})
		return
	}

	updated, err := s.store.TransitionTask(r.Context(), taskID, a.ID, req.FenceToken, req.State, nil, "")
	if err != nil {
		writeTransitionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

type workerTaskResultRequest struct {
	FenceToken   int64           `json:"fence_token"`
	State        model.TaskState `json:"state"`
	Result       json.RawMessage `json:"result,omitempty"`
	ErrorMessage string          `json:"error_message,omitempty"`
}

func (s *Server) handleWorkerTaskResult(w http.ResponseWriter, r *http.Request, a actor) {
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
	if task.NodeID != a.ID {
		s.recordAudit(r.Context(), a, "worker_task_result", taskID, "DENIED", map[string]any{
			"reason": "worker attempted to report result for another node's task",
		})
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":   "PERMISSION_DENIED",
			"message": "worker cannot report result for another node's task",
		})
		return
	}

	var req workerTaskResultRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BAD_REQUEST", "message": "invalid JSON body"})
		return
	}
	if !req.State.IsTerminal() {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":   "BAD_REQUEST",
			"message": "result state must be completed, failed, or expired",
		})
		return
	}

	updated, err := s.store.TransitionTask(r.Context(), taskID, a.ID, req.FenceToken, req.State, req.Result, req.ErrorMessage)
	if err != nil {
		writeTransitionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

type artifactGrantRequest struct {
	Filename   string `json:"filename"`
	FenceToken int64  `json:"fence_token"`
}

func (s *Server) handleWorkerArtifactGrant(w http.ResponseWriter, r *http.Request, a actor) {
	taskID, err := sanitizeFilename(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_TASK_ID", "message": err.Error()})
		return
	}
	task, err := s.store.GetTask(r.Context(), taskID)
	if err != nil {
		if errors.Is(err, store.ErrTaskNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "TASK_NOT_FOUND", "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	if task.NodeID != a.ID {
		s.recordAudit(r.Context(), a, "worker_artifact_grant", taskID, "DENIED", map[string]any{
			"reason": "cross-node artifact grant forbidden",
		})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "PERMISSION_DENIED", "message": "cross-node artifact grant forbidden"})
		return
	}

	var req artifactGrantRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BAD_REQUEST", "message": "invalid JSON body"})
		return
	}
	if err := s.store.VerifyTaskFence(r.Context(), taskID, a.ID, req.FenceToken); err != nil {
		switch {
		case errors.Is(err, store.ErrTaskNotFound):
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "TASK_NOT_FOUND", "message": err.Error()})
		case errors.Is(err, store.ErrNodeNotFound):
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "NODE_NOT_FOUND", "message": err.Error()})
		case errors.Is(err, store.ErrPermissionDenied):
			s.recordAudit(r.Context(), a, "worker_artifact_grant", taskID, "DENIED", map[string]any{"reason": "cross-node artifact grant forbidden"})
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "PERMISSION_DENIED", "message": "cross-node artifact grant forbidden"})
		case errors.Is(err, store.ErrStaleFenceToken):
			s.recordAudit(r.Context(), a, "worker_artifact_grant", taskID, "DENIED", map[string]any{
				"reason":   "stale or mismatched fence token",
				"provided": req.FenceToken,
			})
			writeJSON(w, http.StatusConflict, map[string]any{"error": "STALE_FENCE_TOKEN", "message": store.ErrStaleFenceToken.Error()})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		}
		return
	}
	safeName, err := sanitizeFilename(req.Filename)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_FILENAME", "message": err.Error()})
		return
	}

	expiresAt := time.Now().UTC().Add(artifactGrantTTL)
	expUnix := expiresAt.Unix()
	sig := s.signArtifactGrant(taskID, a.ID, safeName, req.FenceToken, expUnix)

	base := strings.TrimRight(s.cfg.PublicBaseURL, "/")
	if base == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		base = fmt.Sprintf("%s://%s", scheme, r.Host)
	}
	uploadURL := fmt.Sprintf("%s/api/v1/worker/tasks/%s/artifacts/%s?exp=%d&fence=%d&sig=%s",
		base, url.PathEscape(taskID), url.PathEscape(safeName), expUnix, req.FenceToken, sig)

	writeJSON(w, http.StatusOK, map[string]any{
		"upload_url": uploadURL,
		"method":     "PUT",
		"filename":   safeName,
		"expires_at": expiresAt.Format(time.RFC3339),
	})
}

func (s *Server) handleWorkerArtifactUpload(w http.ResponseWriter, r *http.Request, a actor) {
	taskID, err := sanitizeFilename(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_TASK_ID", "message": err.Error()})
		return
	}
	rawFilename := r.PathValue("filename")
	safeName, err := sanitizeFilename(rawFilename)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_FILENAME", "message": err.Error()})
		return
	}

	task, err := s.store.GetTask(r.Context(), taskID)
	if err != nil {
		if errors.Is(err, store.ErrTaskNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "TASK_NOT_FOUND", "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	if task.NodeID != a.ID {
		s.recordAudit(r.Context(), a, "worker_artifact_upload", taskID, "DENIED", map[string]any{
			"reason": "cross-node artifact upload forbidden",
		})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "PERMISSION_DENIED", "message": "cross-node artifact upload forbidden"})
		return
	}

	expStr := r.URL.Query().Get("exp")
	fenceStr := r.URL.Query().Get("fence")
	sig := r.URL.Query().Get("sig")
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	fenceToken, fenceErr := strconv.ParseInt(fenceStr, 10, 64)
	if err != nil || fenceErr != nil || sig == "" || time.Now().UTC().Unix() > expUnix {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "INVALID_OR_EXPIRED_GRANT", "message": "artifact upload grant is invalid or expired"})
		return
	}
	expectedSig := s.signArtifactGrant(taskID, a.ID, safeName, fenceToken, expUnix)
	if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "INVALID_GRANT_SIGNATURE", "message": "artifact upload grant signature mismatch"})
		return
	}
	if err := s.store.VerifyTaskFence(r.Context(), taskID, a.ID, fenceToken); err != nil {
		switch {
		case errors.Is(err, store.ErrTaskNotFound):
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "TASK_NOT_FOUND", "message": err.Error()})
		case errors.Is(err, store.ErrNodeNotFound):
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "NODE_NOT_FOUND", "message": err.Error()})
		case errors.Is(err, store.ErrPermissionDenied):
			s.recordAudit(r.Context(), a, "worker_artifact_upload", taskID, "DENIED", map[string]any{"reason": "cross-node artifact upload forbidden"})
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "PERMISSION_DENIED", "message": "cross-node artifact upload forbidden"})
		case errors.Is(err, store.ErrStaleFenceToken):
			s.recordAudit(r.Context(), a, "worker_artifact_upload", taskID, "DENIED", map[string]any{
				"reason":   "stale or mismatched fence token",
				"provided": fenceToken,
			})
			writeJSON(w, http.StatusConflict, map[string]any{"error": "STALE_FENCE_TOKEN", "message": store.ErrStaleFenceToken.Error()})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		}
		return
	}

	limited := io.LimitReader(r.Body, maxArtifactBytes+1)
	hasher := sha256.New()
	storageKey := filepath.ToSlash(filepath.Join(taskID, safeName))

	var sizeBytes int64
	if s.cfg.ArtifactDir != "" {
		dir := filepath.Join(s.cfg.ArtifactDir, taskID)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "STORAGE_ERROR", "message": err.Error()})
			return
		}
		tmpFile, err := os.CreateTemp(dir, ".upload-*")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "STORAGE_ERROR", "message": err.Error()})
			return
		}
		tmpPath := tmpFile.Name()
		keepTmp := false
		defer func() {
			if !keepTmp {
				_ = os.Remove(tmpPath)
			}
		}()

		n, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
		if copyErr != nil {
			_ = tmpFile.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "STORAGE_ERROR", "message": copyErr.Error()})
			return
		}
		if n > maxArtifactBytes {
			_ = tmpFile.Close()
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
				"error":   "ARTIFACT_TOO_LARGE",
				"message": fmt.Sprintf("artifact exceeds maximum size of %d bytes", maxArtifactBytes),
			})
			return
		}
		if err := tmpFile.Chmod(0o640); err != nil {
			_ = tmpFile.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "STORAGE_ERROR", "message": err.Error()})
			return
		}
		if err := tmpFile.Sync(); err != nil {
			_ = tmpFile.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "STORAGE_ERROR", "message": err.Error()})
			return
		}
		if err := tmpFile.Close(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "STORAGE_ERROR", "message": err.Error()})
			return
		}
		if err := os.Rename(tmpPath, filepath.Join(dir, safeName)); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "STORAGE_ERROR", "message": err.Error()})
			return
		}
		keepTmp = true
		sizeBytes = n
	} else {
		n, copyErr := io.Copy(io.MultiWriter(io.Discard, hasher), limited)
		if copyErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": copyErr.Error()})
			return
		}
		if n > maxArtifactBytes {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
				"error":   "ARTIFACT_TOO_LARGE",
				"message": fmt.Sprintf("artifact exceeds maximum size of %d bytes", maxArtifactBytes),
			})
			return
		}
		sizeBytes = n
	}

	shaHex := hex.EncodeToString(hasher.Sum(nil))

	saved, err := s.store.SaveArtifactFenced(r.Context(), model.TaskArtifact{
		TaskID:     taskID,
		NodeID:     a.ID,
		Filename:   safeName,
		StorageKey: storageKey,
		SizeBytes:  sizeBytes,
		SHA256:     shaHex,
	}, fenceToken)
	if err != nil {
		if s.cfg.ArtifactDir != "" {
			_ = os.Remove(filepath.Join(s.cfg.ArtifactDir, taskID, safeName))
		}
		switch {
		case errors.Is(err, store.ErrStaleFenceToken):
			s.recordAudit(r.Context(), a, "worker_artifact_upload", taskID, "DENIED", map[string]any{
				"reason":   "stale or mismatched fence token during save",
				"provided": fenceToken,
			})
			writeJSON(w, http.StatusConflict, map[string]any{"error": "STALE_FENCE_TOKEN", "message": store.ErrStaleFenceToken.Error()})
		case errors.Is(err, store.ErrPermissionDenied):
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "PERMISSION_DENIED", "message": err.Error()})
		case errors.Is(err, store.ErrTaskNotFound):
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "TASK_NOT_FOUND", "message": err.Error()})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		}
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) signArtifactGrant(taskID, nodeID, filename string, fenceToken, expUnix int64) string {
	mac := hmac.New(sha256.New, s.cfg.ArtifactSecret)
	_, _ = fmt.Fprintf(mac, "%s|%s|%s|%d|%d", taskID, nodeID, filename, fenceToken, expUnix)
	return hex.EncodeToString(mac.Sum(nil))
}

func sanitizeFilename(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return "", errors.New("filename must not be empty or dot segment")
	}
	if strings.ContainsAny(trimmed, "/\\\x00") || strings.Contains(trimmed, "..") {
		return "", errors.New("filename contains forbidden path characters")
	}
	return trimmed, nil
}
