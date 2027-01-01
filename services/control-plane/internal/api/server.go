package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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
	"sync"
	"time"

	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/canary"
	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/gateway"
	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/model"
	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/store"
)

const (
	HeaderProtocolVersion = "X-CGC-Protocol-Version"
	HeaderDevRole         = "X-CGC-Role"
	HeaderDevActorID      = "X-CGC-Actor-ID"

	RoleOperator = "operator"
	RoleWorker   = "worker"

	maxFrameBytes    = 4 << 20  // 4 MiB static WebP frame cap
	maxArtifactBytes = 64 << 20 // 64 MiB artifact upload cap
	artifactGrantTTL = 10 * time.Minute
)

// Config configures the HTTP / MCP control-plane server.
type Config struct {
	OperatorToken       string
	ArtifactSecret      []byte
	ArtifactDir         string
	PublicBaseURL       string
	AllowDevAuthHeaders bool
}

// Server exposes Operator REST, Worker REST, Artifact Upload, and Streamable HTTP MCP endpoints.
type Server struct {
	store    store.Store
	hub      *gateway.Hub
	cfg      Config
	mux      *http.ServeMux
	canaryMu sync.RWMutex
	rollouts map[string]*canary.Controller
}

type actor struct {
	Role string
	ID   string
}

// NewServer creates a configured Server with all routes registered.
func NewServer(s store.Store, hub *gateway.Hub, cfg Config) *Server {
	if len(cfg.ArtifactSecret) == 0 {
		secret := make([]byte, 32)
		_, _ = rand.Read(secret)
		cfg.ArtifactSecret = secret
	}
	srv := &Server{
		store:    s,
		hub:      hub,
		cfg:      cfg,
		mux:      http.NewServeMux(),
		rollouts: make(map[string]*canary.Controller),
	}
	srv.registerRoutes()
	return srv
}

// Handler returns the root http.Handler wrapped with protocol-version validation.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(HeaderProtocolVersion, model.ProtocolVersion)

		if r.URL.Path != "/healthz" && r.URL.Path != "/metrics" {
			if clientVer := strings.TrimSpace(r.Header.Get(HeaderProtocolVersion)); clientVer != "" && clientVer != model.ProtocolVersion {
				writeJSON(w, http.StatusUpgradeRequired, map[string]any{
					"error":             "PROTOCOL_VERSION_MISMATCH",
					"message":           fmt.Sprintf("unsupported protocol version %q", clientVer),
					"supported_version": model.ProtocolVersion,
				})
				return
			}
		}

		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)

	// Operator REST routes
	s.mux.HandleFunc("GET /api/v1/nodes", s.requireOperator(s.handleListNodes))
	s.mux.HandleFunc("PUT /api/v1/nodes/{id}/config", s.requireOperator(s.handleUpdateNodeConfig))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/frame", s.requireOperator(s.handleGetNodeFrame))
	s.mux.HandleFunc("GET /api/v1/settings", s.requireOperator(s.handleGetSettings))
	s.mux.HandleFunc("PUT /api/v1/settings", s.requireOperator(s.handleUpdateSettings))
	s.mux.HandleFunc("POST /api/v1/tasks", s.requireOperator(s.handleCreateTasks))
	s.mux.HandleFunc("GET /api/v1/tasks/{id}", s.requireOperator(s.handleGetTask))
	s.mux.HandleFunc("GET /api/v1/tasks/{id}/artifacts/{filename}", s.requireOperator(s.handleDownloadTaskArtifact))
	s.mux.HandleFunc("POST /api/v1/canary/rollouts", s.requireOperator(s.handleCreateCanaryRollout))
	s.mux.HandleFunc("GET /api/v1/canary/rollouts/{id}", s.requireOperator(s.handleGetCanaryRollout))
	s.mux.HandleFunc("POST /api/v1/canary/rollouts/{id}/evaluate", s.requireOperator(s.handleEvaluateCanaryRollout))
	s.mux.HandleFunc("GET /api/v1/audit", s.requireOperator(s.handleListAudit))

	// Standalone Streamable HTTP MCP route (Operator-only)
	s.mux.HandleFunc("POST /mcp", s.requireOperator(s.handleMCP))

	// Worker routes (strictly scoped to caller's own node_id)
	s.mux.HandleFunc("POST /api/v1/worker/nodes/{id}/lease", s.requireWorker(s.handleWorkerLease))
	s.mux.HandleFunc("PUT /api/v1/worker/nodes/{id}/frame", s.requireWorker(s.handleWorkerPutFrame))
	s.mux.HandleFunc("POST /api/v1/worker/tasks/{id}/progress", s.requireWorker(s.handleWorkerTaskProgress))
	s.mux.HandleFunc("POST /api/v1/worker/tasks/{id}/result", s.requireWorker(s.handleWorkerTaskResult))
	s.mux.HandleFunc("POST /api/v1/worker/tasks/{id}/artifact-grant", s.requireWorker(s.handleWorkerArtifactGrant))
	s.mux.HandleFunc("PUT /api/v1/worker/tasks/{id}/artifacts/{filename}", s.requireWorker(s.handleWorkerArtifactUpload))
}

func (s *Server) resolveActor(r *http.Request) (actor, bool) {
	// 1. mTLS client certificate identity takes strict precedence.
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		cert := r.TLS.PeerCertificates[0]
		id := strings.TrimSpace(cert.Subject.CommonName)
		if id == "" {
			return actor{}, false
		}
		for _, ou := range cert.Subject.OrganizationalUnit {
			switch strings.ToLower(strings.TrimSpace(ou)) {
			case RoleWorker:
				return actor{Role: RoleWorker, ID: id}, true
			case RoleOperator:
				return actor{Role: RoleOperator, ID: id}, true
			}
		}
		return actor{}, false
	}

	// 2. Static Operator Bearer token (used by local DSH plugin / CLI over Tailscale).
	if s.cfg.OperatorToken != "" {
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(authz, "Bearer ") {
			tok := strings.TrimPrefix(authz, "Bearer ")
			if subtle.ConstantTimeCompare([]byte(tok), []byte(s.cfg.OperatorToken)) == 1 {
				actorID := strings.TrimSpace(r.Header.Get(HeaderDevActorID))
				if actorID == "" {
					actorID = "operator-bearer"
				}
				return actor{Role: RoleOperator, ID: actorID}, true
			}
		}
	}

	// 3. Explicit dev/test header identity (disabled by default in production).
	if s.cfg.AllowDevAuthHeaders {
		role := strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderDevRole)))
		actorID := strings.TrimSpace(r.Header.Get(HeaderDevActorID))
		if (role == RoleOperator || role == RoleWorker) && actorID != "" {
			return actor{Role: role, ID: actorID}, true
		}
	}

	return actor{}, false
}

func (s *Server) requireOperator(next func(http.ResponseWriter, *http.Request, actor)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := s.resolveActor(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":   "UNAUTHORIZED",
				"message": "missing or invalid credentials",
			})
			return
		}
		if a.Role != RoleOperator {
			s.recordAudit(r.Context(), a, r.Method+" "+r.URL.Path, r.PathValue("id"), "DENIED", map[string]any{
				"reason": "worker role cannot invoke operator control-plane endpoint",
			})
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":   "PERMISSION_DENIED",
				"message": "worker role is strictly forbidden from invoking operator endpoints",
			})
			return
		}
		next(w, r, a)
	}
}

func (s *Server) requireWorker(next func(http.ResponseWriter, *http.Request, actor)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := s.resolveActor(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":   "UNAUTHORIZED",
				"message": "missing or invalid credentials",
			})
			return
		}
		if a.Role != RoleWorker {
			s.recordAudit(r.Context(), a, r.Method+" "+r.URL.Path, r.PathValue("id"), "DENIED", map[string]any{
				"reason": "endpoint restricted to worker identity",
			})
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":   "PERMISSION_DENIED",
				"message": "endpoint restricted to worker identity",
			})
			return
		}
		next(w, r, a)
	}
}

func (s *Server) recordAudit(ctx context.Context, a actor, action, targetID, decision string, detail map[string]any) {
	var raw json.RawMessage
	if detail != nil {
		if b, err := json.Marshal(detail); err == nil {
			raw = b
		}
	}
	_ = s.store.AppendAudit(ctx, model.AuditLog{
		ActorRole: a.Role,
		ActorID:   a.ID,
		Action:    action,
		TargetID:  targetID,
		Decision:  decision,
		Detail:    raw,
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"protocol_version": model.ProtocolVersion,
	})
}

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

		cmd := gateway.DispatchedCommand{
			TaskID:         created.ID,
			NodeID:         node.ID,
			FenceToken:     created.FenceToken,
			Action:         created.Action,
			CompletionSpec: created.CompletionSpec,
		}
		enqErr := s.hub.Enqueue(node.ID, cmd)
		switch {
		case enqErr == nil:
			if transitioned, tErr := s.store.TransitionTask(ctx, created.ID, node.ID, created.FenceToken, model.TaskDispatched, nil, ""); tErr == nil {
				created = transitioned
			}
			taskCopy := created
			tasks = append(tasks, created)
			outcomes = append(outcomes, dispatchOutcome{
				NodeID:         node.ID,
				TaskID:         created.ID,
				State:          created.State,
				DispatchStatus: "dispatched",
				Task:           &taskCopy,
			})
		case errors.Is(enqErr, gateway.ErrBackpressure):
			taskCopy := created
			tasks = append(tasks, created)
			outcomes = append(outcomes, dispatchOutcome{
				NodeID:         node.ID,
				TaskID:         created.ID,
				State:          created.State,
				DispatchStatus: "backpressure",
				Error:          enqErr.Error(),
				Task:           &taskCopy,
			})
		default:
			taskCopy := created
			tasks = append(tasks, created)
			outcomes = append(outcomes, dispatchOutcome{
				NodeID:         node.ID,
				TaskID:         created.ID,
				State:          created.State,
				DispatchStatus: "queued_offline",
				Task:           &taskCopy,
			})
		}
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

type workerLeaseRequest struct {
	Hostname         string `json:"hostname"`
	TailscaleTag     string `json:"tailscale_tag"`
	Role             string `json:"role"`
	Width            int    `json:"width"`
	Height           int    `json:"height"`
	GroupName        string `json:"group_name"`
	HolderID         string `json:"holder_id"`
	LeaseDurationSec int    `json:"lease_duration_sec"`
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
	role := req.Role
	if role != model.NodeRoleControllerLocal {
		role = model.NodeRoleWorker
	}
	hostname := req.Hostname
	if hostname == "" {
		hostname = nodeID
	}
	holderID := req.HolderID
	if holderID == "" {
		holderID = nodeID
	}

	if _, err := s.store.UpsertNode(r.Context(), model.Node{
		ID:           nodeID,
		Hostname:     hostname,
		TailscaleTag: req.TailscaleTag,
		Role:         role,
		Status:       model.NodeStatusOnline,
		Width:        req.Width,
		Height:       req.Height,
		GroupName:    req.GroupName,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}

	lease, err := s.store.RenewLease(r.Context(), nodeID, holderID, req.LeaseDurationSec)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}

	claimed, err := s.store.ClaimQueuedTasks(r.Context(), nodeID, 8)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"lease": lease,
		"tasks": claimed,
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
	if req.FenceToken < task.FenceToken {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "STALE_FENCE_TOKEN", "message": store.ErrStaleFenceToken.Error()})
		return
	}
	safeName, err := sanitizeFilename(req.Filename)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_FILENAME", "message": err.Error()})
		return
	}

	expiresAt := time.Now().UTC().Add(artifactGrantTTL)
	expUnix := expiresAt.Unix()
	sig := s.signArtifactGrant(taskID, a.ID, safeName, expUnix)

	base := strings.TrimRight(s.cfg.PublicBaseURL, "/")
	if base == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		base = fmt.Sprintf("%s://%s", scheme, r.Host)
	}
	uploadURL := fmt.Sprintf("%s/api/v1/worker/tasks/%s/artifacts/%s?exp=%d&sig=%s",
		base, url.PathEscape(taskID), url.PathEscape(safeName), expUnix, sig)

	writeJSON(w, http.StatusOK, map[string]any{
		"upload_url": uploadURL,
		"method":     "PUT",
		"filename":   safeName,
		"expires_at": expiresAt.Format(time.RFC3339),
	})
}

func (s *Server) handleWorkerArtifactUpload(w http.ResponseWriter, r *http.Request, a actor) {
	taskID := r.PathValue("id")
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
	sig := r.URL.Query().Get("sig")
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || sig == "" || time.Now().UTC().Unix() > expUnix {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "INVALID_OR_EXPIRED_GRANT", "message": "artifact upload grant is invalid or expired"})
		return
	}
	expectedSig := s.signArtifactGrant(taskID, a.ID, safeName, expUnix)
	if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "INVALID_GRANT_SIGNATURE", "message": "artifact upload grant signature mismatch"})
		return
	}

	payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxArtifactBytes))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "ARTIFACT_TOO_LARGE", "message": err.Error()})
		return
	}

	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])
	storageKey := filepath.ToSlash(filepath.Join(taskID, safeName))

	if s.cfg.ArtifactDir != "" {
		dir := filepath.Join(s.cfg.ArtifactDir, taskID)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "STORAGE_ERROR", "message": err.Error()})
			return
		}
		if err := os.WriteFile(filepath.Join(dir, safeName), payload, 0o640); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "STORAGE_ERROR", "message": err.Error()})
			return
		}
	}

	saved, err := s.store.SaveArtifact(r.Context(), model.TaskArtifact{
		TaskID:     taskID,
		NodeID:     a.ID,
		Filename:   safeName,
		StorageKey: storageKey,
		SizeBytes:  int64(len(payload)),
		SHA256:     shaHex,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) signArtifactGrant(taskID, nodeID, filename string, expUnix int64) string {
	mac := hmac.New(sha256.New, s.cfg.ArtifactSecret)
	_, _ = fmt.Fprintf(mac, "%s|%s|%s|%d", taskID, nodeID, filename, expUnix)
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

// --- Standalone Streamable HTTP MCP (/mcp) ---

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request, a actor) {
	var req mcpRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"jsonrpc": "2.0",
			"id":      nil,
			"error":   map[string]any{"code": -32700, "message": "parse error"},
		})
		return
	}

	switch req.Method {
	case "initialize":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"protocolVersion": "2025-03-26",
				"serverInfo": map[string]any{
					"name":    "cgc-control-plane",
					"version": "2.0.0",
				},
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
			},
		})
	case "tools/list":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"tools": []map[string]any{
					{"name": "fleet_list_nodes", "description": "List all registered browser nodes and their lease/status metadata."},
					{"name": "fleet_dispatch_task", "description": "Dispatch a task to one or more nodes (multi-node requires approved=true)."},
					{"name": "fleet_get_task", "description": "Retrieve task state, result, and uploaded artifacts by task_id."},
					{"name": "fleet_update_node_config", "description": "Update per-node jailed Chrome profile/download directories."},
					{"name": "fleet_get_settings", "description": "Read global fleet settings including controller-local mode."},
				},
			},
		})
	case "tools/call":
		var params mcpToolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeMCPError(w, req.ID, -32602, "invalid tools/call params")
			return
		}
		res, isErr := s.executeMCPTool(r.Context(), a, params)
		textBytes, _ := json.Marshal(res)
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(textBytes)},
				},
				"isError": isErr,
			},
		})
	default:
		writeMCPError(w, req.ID, -32601, fmt.Sprintf("method not found: %s", req.Method))
	}
}

func (s *Server) executeMCPTool(ctx context.Context, a actor, params mcpToolCallParams) (any, bool) {
	switch params.Name {
	case "fleet_list_nodes":
		nodes, err := s.store.ListNodes(ctx)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{"nodes": nodes}, false

	case "fleet_get_settings":
		settings, err := s.store.GetSettings(ctx)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return settings, false

	case "fleet_get_task":
		var args struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil || args.TaskID == "" {
			return map[string]any{"error": "task_id is required"}, true
		}
		task, err := s.store.GetTask(ctx, args.TaskID)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		artifacts, _ := s.store.ListTaskArtifacts(ctx, args.TaskID)
		return map[string]any{"task": task, "artifacts": artifacts}, false

	case "fleet_dispatch_task":
		var req createTasksRequest
		if err := json.Unmarshal(params.Arguments, &req); err != nil {
			return map[string]any{"error": "invalid arguments for fleet_dispatch_task"}, true
		}
		status, payload := s.dispatchTasks(ctx, a, req)
		return payload, status >= 400

	case "fleet_update_node_config":
		var args struct {
			NodeID            string  `json:"node_id"`
			ChromeProfileDir  *string `json:"chrome_profile_dir,omitempty"`
			ChromeDownloadDir *string `json:"chrome_download_dir,omitempty"`
			GroupName         *string `json:"group_name,omitempty"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil || args.NodeID == "" {
			return map[string]any{"error": "node_id is required"}, true
		}
		updated, err := s.store.UpdateNodeConfig(ctx, args.NodeID, model.NodeConfigUpdate{
			ChromeProfileDir:  args.ChromeProfileDir,
			ChromeDownloadDir: args.ChromeDownloadDir,
			GroupName:         args.GroupName,
		})
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return updated, false

	default:
		return map[string]any{"error": fmt.Sprintf("unknown tool: %s", params.Name)}, true
	}
}

func writeTransitionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrTaskNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "TASK_NOT_FOUND", "message": err.Error()})
	case errors.Is(err, store.ErrStaleFenceToken):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "STALE_FENCE_TOKEN", "message": err.Error()})
	case errors.Is(err, store.ErrInvalidTransition):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "INVALID_TRANSITION", "message": err.Error()})
	case errors.Is(err, store.ErrPermissionDenied):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "PERMISSION_DENIED", "message": err.Error()})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR", "message": err.Error()})
	}
}

func writeMCPError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	writeJSON(w, http.StatusOK, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": msg},
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func randomHexID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b))
}
