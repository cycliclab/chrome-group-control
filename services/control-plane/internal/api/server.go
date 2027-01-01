package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/store"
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
	store store.Store
	cfg   Config
	mux   *http.ServeMux
}

type actor struct {
	Role string
	ID   string
}

// NewServer creates a configured Server with all routes registered.
func NewServer(s store.Store, cfg Config) *Server {
	if len(cfg.ArtifactSecret) == 0 {
		secret := make([]byte, 32)
		_, _ = rand.Read(secret)
		cfg.ArtifactSecret = secret
	}
	srv := &Server{
		store: s,
		cfg:   cfg,
		mux:   http.NewServeMux(),
	}
	srv.registerRoutes()
	return srv
}

// Handler returns the root http.Handler wrapped with mandatory protocol-version validation.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(HeaderProtocolVersion, model.ProtocolVersion)

		if r.URL.Path != "/healthz" && r.URL.Path != "/metrics" {
			clientVer := strings.TrimSpace(r.Header.Get(HeaderProtocolVersion))
			if clientVer == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{
					"error":             "PROTOCOL_VERSION_MISSING",
					"message":           fmt.Sprintf("missing required header %s", HeaderProtocolVersion),
					"supported_version": model.ProtocolVersion,
				})
				return
			}
			if clientVer != model.ProtocolVersion {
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
	s.mux.HandleFunc("GET /api/v1/tasks", s.requireOperator(s.handleListTasks))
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
