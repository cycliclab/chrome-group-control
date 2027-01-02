package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/chrome"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/client"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/deadman"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/fencing"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/selkies"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/verify"
)

const (
	defaultTaskQueueCap = 1
	minTaskQueueCap     = 1
	maxTaskQueueCap     = 4

	maxReportAttempts     = 5
	reportRetryBase       = 1 * time.Second
	reportRetryMaxWall    = 30 * time.Second
	minTaskTimeoutSec     = 5
	defaultTaskTimeoutSec = 120
	maxTaskTimeoutSec     = 3600
)

type taskAction struct {
	Type      string   `json:"type"`
	URL       string   `json:"url,omitempty"`
	FromX     float64  `json:"from_x,omitempty"`
	FromY     float64  `json:"from_y,omitempty"`
	X         float64  `json:"x,omitempty"`
	Y         float64  `json:"y,omitempty"`
	XNorm     float64  `json:"x_norm,omitempty"`
	YNorm     float64  `json:"y_norm,omitempty"`
	Button    string   `json:"button,omitempty"`
	DeltaX    int      `json:"delta_x,omitempty"`
	DeltaY    int      `json:"delta_y,omitempty"`
	Key       string   `json:"key,omitempty"`
	Modifiers []string `json:"modifiers,omitempty"`
	Text      string   `json:"text,omitempty"`
}

type controlPlaneAPI interface {
	RenewLeaseWithOptions(ctx context.Context, maxClaim int) (*client.LeaseResponse, error)
	ReportResult(ctx context.Context, taskID string, fenceToken int64, state string, result any, errorMessage string) error
}

type inputReleaser interface {
	ReleaseAll(ctx context.Context, reason string) error
}

type taskExecutorFunc func(ctx context.Context, task client.Task)
type sleepFunc func(ctx context.Context, d time.Duration) error

// runtimeConfig holds mutable node configuration guarded by trust narrowing
// against the immutable local CGC_ALLOWED_ROOT_PREFIXES ceiling.
type runtimeConfig struct {
	mu              sync.RWMutex
	localCeiling    []string
	allowedPrefixes []string
	profileDir      string
	downloadDir     string
}

func newRuntimeConfig(profileDir, downloadDir string, localCeiling []string) *runtimeConfig {
	ceiling := slices.Clone(localCeiling)
	return &runtimeConfig{
		localCeiling:    ceiling,
		allowedPrefixes: slices.Clone(ceiling),
		profileDir:      profileDir,
		downloadDir:     downloadDir,
	}
}

func (c *runtimeConfig) Snapshot() (profileDir, downloadDir string, allowedPrefixes []string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.profileDir, c.downloadDir, slices.Clone(c.allowedPrefixes)
}

func (c *runtimeConfig) ApplyRemoteConfig(logger *slog.Logger, nc *client.NodeConfig) {
	if nc == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	effectivePrefixes := c.allowedPrefixes
	if len(nc.AllowedRootPrefixes) > 0 {
		resolvedRemote, err := chrome.ValidatePrefixList(nc.AllowedRootPrefixes)
		if err != nil {
			logger.Warn("rejecting unsafe remote allowed_root_prefixes", "prefixes", nc.AllowedRootPrefixes, "error", err)
		} else {
			withinCeiling := true
			for _, rp := range resolvedRemote {
				allowed := false
				for _, lp := range c.localCeiling {
					if chrome.IsSubPath(rp, lp) {
						allowed = true
						break
					}
				}
				if !allowed {
					withinCeiling = false
					logger.Warn("rejecting remote allowed_root_prefixes: expands beyond local ceiling",
						"remote_prefix", rp,
						"local_ceiling", c.localCeiling,
					)
					break
				}
			}
			if withinCeiling {
				c.allowedPrefixes = slices.Clone(nc.AllowedRootPrefixes)
				effectivePrefixes = c.allowedPrefixes
			}
		}
	}

	if strings.TrimSpace(nc.ChromeProfileDir) != "" {
		if clean, err := chrome.ValidateJailedPath(nc.ChromeProfileDir, effectivePrefixes); err != nil {
			logger.Warn("rejecting remote chrome_profile_dir", "path", nc.ChromeProfileDir, "error", err)
		} else {
			c.profileDir = clean
		}
	}
	if strings.TrimSpace(nc.ChromeDownloadDir) != "" {
		if clean, err := chrome.ValidateJailedPath(nc.ChromeDownloadDir, effectivePrefixes); err != nil {
			logger.Warn("rejecting remote chrome_download_dir", "path", nc.ChromeDownloadDir, "error", err)
		} else {
			c.downloadDir = clean
		}
	}
}

type runnerConfig struct {
	Logger        *slog.Logger
	CP            controlPlaneAPI
	Watchdog      inputReleaser
	Guard         *fencing.Guard
	Config        *runtimeConfig
	ExecTask      taskExecutorFunc
	SleepFn       sleepFunc
	LeaseInterval time.Duration
	QueueCap      int
}

type runner struct {
	cfg           runnerConfig
	taskCh        chan client.Task
	activeWorkers atomic.Int32
	wg            sync.WaitGroup
}

func newRunner(cfg runnerConfig) *runner {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.SleepFn == nil {
		cfg.SleepFn = defaultSleep
	}
	if cfg.LeaseInterval <= 0 {
		cfg.LeaseInterval = 5 * time.Second
	}
	cfg.QueueCap = clampInt(cfg.QueueCap, minTaskQueueCap, maxTaskQueueCap)
	return &runner{
		cfg:    cfg,
		taskCh: make(chan client.Task, cfg.QueueCap),
	}
}

func (r *runner) availableClaimSlots() int {
	inFlight := len(r.taskCh) + int(r.activeWorkers.Load())
	avail := cap(r.taskCh) - inFlight
	if avail < 0 {
		return 0
	}
	return avail
}

func (r *runner) Run(ctx context.Context) {
	leaseCtx, cancelLease := context.WithCancel(ctx)
	defer cancelLease()

	r.wg.Add(2)
	go r.taskWorker(ctx)
	go r.leaseLoop(leaseCtx)

	<-ctx.Done()
	cancelLease()
	r.wg.Wait()
}

func (r *runner) taskWorker(ctx context.Context) {
	defer r.wg.Done()
	for task := range r.taskCh {
		if ctx.Err() != nil {
			continue
		}
		r.activeWorkers.Add(1)
		r.cfg.ExecTask(ctx, task)
		r.activeWorkers.Add(-1)
	}
}

func (r *runner) leaseLoop(ctx context.Context) {
	defer r.wg.Done()
	defer close(r.taskCh)

	r.pollOnce(ctx)
	ticker := time.NewTicker(r.cfg.LeaseInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.pollOnce(ctx)
		}
	}
}

func (r *runner) pollOnce(ctx context.Context) {
	maxClaim := r.availableClaimSlots()
	leaseResp, err := r.cfg.CP.RenewLeaseWithOptions(ctx, maxClaim)
	if err != nil {
		r.cfg.Logger.Warn("lease renewal failed; releasing held inputs", "error", err)
		if r.cfg.Watchdog != nil {
			_ = r.cfg.Watchdog.ReleaseAll(context.Background(), "lease_renewal_failed")
		}
		return
	}
	if err := r.cfg.Guard.ValidateAndAdvance(leaseResp.Lease.FenceToken); err != nil {
		r.cfg.Logger.Warn("stale lease fence token ignored", "token", leaseResp.Lease.FenceToken, "error", err)
		if r.cfg.Watchdog != nil {
			_ = r.cfg.Watchdog.ReleaseAll(context.Background(), "stale_fence_token")
		}
		return
	}
	if r.cfg.Config != nil {
		r.cfg.Config.ApplyRemoteConfig(r.cfg.Logger, leaseResp.NodeConfig)
	}

	for _, task := range leaseResp.Tasks {
		select {
		case r.taskCh <- task:
		default:
			r.cfg.Logger.Error("task queue full; rejecting overflow task without blocking lease loop",
				"task_id", task.ID,
				"fence_token", task.FenceToken,
				"queue_len", len(r.taskCh),
				"queue_cap", cap(r.taskCh),
			)
			overflowTask := task
			r.wg.Add(1)
			go func() {
				defer r.wg.Done()
				_ = reportResultWithRetry(
					context.Background(),
					r.cfg.Logger,
					r.cfg.CP,
					r.cfg.SleepFn,
					overflowTask.ID,
					overflowTask.FenceToken,
					"failed",
					nil,
					"local task queue full",
				)
			}()
		}
	}
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	nodeID := envOr("CGC_NODE_ID", "node-local")
	hostname, _ := os.Hostname()
	if h := strings.TrimSpace(os.Getenv("CGC_HOSTNAME")); h != "" {
		hostname = h
	}
	role := envOr("CGC_ROLE", "worker")
	cpURL := envOr("CGC_CONTROL_PLANE_URL", "http://127.0.0.1:8443")
	selkiesURL := envOr("CGC_SELKIES_URL", "http://127.0.0.1:8082")
	selkiesToken := strings.TrimSpace(os.Getenv("CGC_SELKIES_TOKEN"))
	profileDir := envOr("CGC_CHROME_PROFILE_DIR", "/var/lib/cgc/profiles/"+nodeID)
	downloadDir := envOr("CGC_CHROME_DOWNLOAD_DIR", "/var/lib/cgc/downloads/"+nodeID)
	allowedPrefixes := splitCSV(envOr("CGC_ALLOWED_ROOT_PREFIXES", "/var/lib/cgc,/home"))
	width := envIntOr("CGC_VIEWPORT_WIDTH", 1920)
	height := envIntOr("CGC_VIEWPORT_HEIGHT", 1080)
	leaseIntervalSec := envIntOr("CGC_LEASE_INTERVAL_SEC", 5)
	leaseDurationSec := envIntOr("CGC_LEASE_DURATION_SEC", 45)
	taskTimeoutSec := clampInt(envIntOr("CGC_DEFAULT_TASK_TIMEOUT_SEC", defaultTaskTimeoutSec), minTaskTimeoutSec, maxTaskTimeoutSec)
	taskQueueCap := clampInt(envIntOr("CGC_TASK_QUEUE_CAP", defaultTaskQueueCap), minTaskQueueCap, maxTaskQueueCap)
	allowDevAuth := strings.EqualFold(strings.TrimSpace(os.Getenv("CGC_DEV_AUTH_HEADERS")), "true")

	selkiesClient, err := selkies.NewClient(selkiesURL, selkiesToken, nil)
	if err != nil {
		logger.Error("invalid selkies loopback URL", "url", selkiesURL, "error", err)
		os.Exit(1)
	}

	var httpClient *http.Client
	certFile := strings.TrimSpace(os.Getenv("CGC_TLS_CERT_FILE"))
	keyFile := strings.TrimSpace(os.Getenv("CGC_TLS_KEY_FILE"))
	caFile := strings.TrimSpace(os.Getenv("CGC_TLS_CA_FILE"))
	if certFile != "" && keyFile != "" && caFile != "" {
		httpClient, err = client.NewMTLSHTTPClient(certFile, keyFile, caFile)
		if err != nil {
			logger.Error("failed to initialize mTLS client", "error", err)
			os.Exit(1)
		}
	}

	holderID := fmt.Sprintf("%s-pid-%d", nodeID, os.Getpid())
	cpClient, err := client.NewClient(client.Config{
		BaseURL:          cpURL,
		NodeID:           nodeID,
		Hostname:         hostname,
		TailscaleTag:     envOr("CGC_TAILSCALE_TAG", "tag:chrome-node"),
		Role:             role,
		HolderID:         holderID,
		Width:            width,
		Height:           height,
		GroupName:        envOr("CGC_GROUP_NAME", "default"),
		LeaseDurationSec: leaseDurationSec,
		HTTPClient:       httpClient,
		DevAuthHeaders:   allowDevAuth,
	})
	if err != nil {
		logger.Error("failed to initialize control-plane client", "error", err)
		os.Exit(1)
	}

	guard := fencing.NewGuard(0)
	watchdog := deadman.NewWatchdog(selkiesClient.ReleaseInputs, deadman.DefaultTimeout)
	chromeMgr := chrome.NewLifecycleManager(nil)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Info("cgc-node-agent started (outbound-only, zero inbound ports)",
		"node_id", nodeID,
		"role", role,
		"holder_id", holderID,
		"control_plane", cpURL,
		"selkies", selkiesURL,
		"task_queue_cap", taskQueueCap,
	)

	rtCfg := newRuntimeConfig(profileDir, downloadDir, allowedPrefixes)
	r := newRunner(runnerConfig{
		Logger:        logger,
		CP:            cpClient,
		Watchdog:      watchdog,
		Guard:         guard,
		Config:        rtCfg,
		LeaseInterval: time.Duration(leaseIntervalSec) * time.Second,
		QueueCap:      taskQueueCap,
		ExecTask: func(taskCtx context.Context, task client.Task) {
			curProfile, curDownload, curPrefixes := rtCfg.Snapshot()
			execCtx, cancel := context.WithTimeout(taskCtx, time.Duration(taskTimeoutSec)*time.Second)
			defer cancel()
			executeTask(execCtx, logger, task, guard, watchdog, chromeMgr, selkiesClient, cpClient, chrome.TaskConfig{
				ProfileDir:      curProfile,
				DownloadDir:     curDownload,
				AllowedPrefixes: curPrefixes,
				Width:           width,
				Height:          height,
				Display:         envOr("CGC_DISPLAY", os.Getenv("DISPLAY")),
				XAuthority:      envOr("CGC_XAUTHORITY", os.Getenv("XAUTHORITY")),
			})
		},
	})

	r.Run(ctx)

	logger.Info("shutdown signal received; releasing inputs and stopping task-scoped Chrome")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	_ = watchdog.ReleaseAll(shutdownCtx, "sigterm")
	_ = chromeMgr.StopAll(shutdownCtx)
	cancel()
	logger.Info("cgc-node-agent stopped cleanly")
}

func executeTask(
	ctx context.Context,
	logger *slog.Logger,
	task client.Task,
	guard *fencing.Guard,
	watchdog *deadman.Watchdog,
	chromeMgr *chrome.LifecycleManager,
	selkiesClient *selkies.Client,
	cpClient *client.Client,
	baseCfg chrome.TaskConfig,
) {
	if err := guard.ValidateAndAdvance(task.FenceToken); err != nil {
		logger.Warn("rejecting stale task", "task_id", task.ID, "fence_token", task.FenceToken, "error", err)
		return
	}

	var act taskAction
	_ = json.Unmarshal(task.Action, &act)

	reportCtx := context.WithoutCancel(ctx)
	cfg, compSpec, hasCompSpec, err := validateTaskPaths(baseCfg, task.ID, task.CompletionSpec)
	if err != nil {
		logger.Error("task path validation failed", "task_id", task.ID, "fence_token", task.FenceToken, "error", err)
		_ = reportResultWithRetry(reportCtx, logger, cpClient, nil, task.ID, task.FenceToken, "failed", nil, err.Error())
		return
	}
	cfg.StartURL = act.URL

	var compBaseline map[string]verify.FileFingerprint
	if hasCompSpec && compSpec.WatchDir != "" && compSpec.Glob != "" {
		baseline, snapErr := verify.SnapshotDir(compSpec.WatchDir)
		if snapErr != nil {
			logger.Error("failed to snapshot completion watch_dir", "task_id", task.ID, "watch_dir", compSpec.WatchDir, "error", snapErr)
			_ = reportResultWithRetry(reportCtx, logger, cpClient, nil, task.ID, task.FenceToken, "failed", nil, snapErr.Error())
			return
		}
		compBaseline = baseline
	}

	if err := cpClient.ReportProgress(ctx, task.ID, task.FenceToken, "running"); err != nil {
		logger.Warn("failed to report running state", "task_id", task.ID, "error", err)
	}
	if err := chromeMgr.StartForTask(ctx, task.ID, cfg); err != nil {
		_ = reportResultWithRetry(reportCtx, logger, cpClient, nil, task.ID, task.FenceToken, "failed", nil, err.Error())
		return
	}
	defer func() {
		_ = watchdog.ReleaseAll(context.Background(), "task_complete")
		_ = chromeMgr.StopForTask(context.Background(), task.ID)
	}()

	if err := executeTaskAction(ctx, act, watchdog, selkiesClient, cfg.Width, cfg.Height); err != nil {
		_ = reportResultWithRetry(reportCtx, logger, cpClient, nil, task.ID, task.FenceToken, "failed", nil, err.Error())
		return
	}

	resultPayload := map[string]any{"status": "ok"}

	if hasCompSpec && compSpec.WatchDir != "" && compSpec.Glob != "" {
		if err := cpClient.ReportProgress(ctx, task.ID, task.FenceToken, "verifying"); err != nil {
			logger.Warn("failed to report verifying state", "task_id", task.ID, "error", err)
		}
		art, err := verify.VerifyCompletionWithBaseline(ctx, compSpec, 200*time.Millisecond, compBaseline)
		if err != nil {
			_ = reportResultWithRetry(reportCtx, logger, cpClient, nil, task.ID, task.FenceToken, "failed", nil, err.Error())
			return
		}
		uploaded, err := cpClient.UploadArtifactFile(ctx, task.ID, task.FenceToken, art.Path)
		if err != nil {
			_ = reportResultWithRetry(reportCtx, logger, cpClient, nil, task.ID, task.FenceToken, "failed", nil, err.Error())
			return
		}
		resultPayload["artifact"] = uploaded.Filename
		resultPayload["sha256"] = uploaded.SHA256
		resultPayload["size_bytes"] = uploaded.SizeBytes
	}

	if frame, err := selkiesClient.CaptureSingleFrameWebP(ctx); err != nil {
		logger.Warn("failed to capture completion WebP frame", "task_id", task.ID, "error", err)
	} else if len(frame) > 0 {
		if err := cpClient.UploadFrameWebP(ctx, frame); err != nil {
			logger.Warn("failed to upload completion WebP frame", "task_id", task.ID, "error", err)
		}
	}

	_ = reportResultWithRetry(reportCtx, logger, cpClient, nil, task.ID, task.FenceToken, "completed", resultPayload, "")
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOr(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func isConflictError(err error) bool {
	if errors.Is(err, client.ErrConflict) {
		return true
	}
	var httpErr *client.HTTPError
	return errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusConflict
}

func reportResultWithRetry(
	ctx context.Context,
	logger *slog.Logger,
	cp controlPlaneAPI,
	sleepFn sleepFunc,
	taskID string,
	fenceToken int64,
	state string,
	result map[string]any,
	errMsg string,
) error {
	if sleepFn == nil {
		sleepFn = defaultSleep
	}
	retryCtx, cancel := context.WithTimeout(ctx, reportRetryMaxWall)
	defer cancel()

	backoff := reportRetryBase
	var lastErr error
	for attempt := 1; attempt <= maxReportAttempts; attempt++ {
		err := cp.ReportResult(retryCtx, taskID, fenceToken, state, result, errMsg)
		if err == nil {
			return nil
		}
		lastErr = err
		if isConflictError(err) {
			logger.Warn("aborting task result retry on HTTP 409 conflict",
				"task_id", taskID, "fence_token", fenceToken, "state", state, "attempt", attempt, "error", err)
			return err
		}
		logger.Warn("failed to report task result",
			"task_id", taskID, "fence_token", fenceToken, "state", state, "attempt", attempt, "error", err)
		if attempt < maxReportAttempts {
			if sErr := sleepFn(retryCtx, backoff); sErr != nil {
				return sErr
			}
			backoff *= 2
		}
	}
	logger.Error("exhausted retries reporting task result",
		"task_id", taskID, "fence_token", fenceToken, "state", state, "error", lastErr)
	return lastErr
}

func sanitizeTaskIDSegment(taskID string) (string, error) {
	trimmed := strings.TrimSpace(taskID)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return "", errors.New("task_id must not be empty or dot segment")
	}
	if strings.ContainsAny(trimmed, "/\\\x00") || strings.Contains(trimmed, "..") {
		return "", errors.New("task_id contains forbidden path characters")
	}
	return trimmed, nil
}

func validateTaskPaths(baseCfg chrome.TaskConfig, taskID string, rawSpec json.RawMessage) (chrome.TaskConfig, verify.CompletionSpec, bool, error) {
	cfg := baseCfg
	cleanProfile, err := chrome.ValidateJailedPath(cfg.ProfileDir, cfg.AllowedPrefixes)
	if err != nil {
		return cfg, verify.CompletionSpec{}, false, fmt.Errorf("profile_dir: %w", err)
	}
	cleanDownload, err := chrome.ValidateJailedPath(cfg.DownloadDir, cfg.AllowedPrefixes)
	if err != nil {
		return cfg, verify.CompletionSpec{}, false, fmt.Errorf("download_dir: %w", err)
	}
	cfg.ProfileDir = cleanProfile
	cfg.DownloadDir = cleanDownload

	var spec verify.CompletionSpec
	if len(rawSpec) > 0 && string(rawSpec) != "null" {
		if err := json.Unmarshal(rawSpec, &spec); err != nil {
			return cfg, verify.CompletionSpec{}, false, fmt.Errorf("completion_spec: invalid JSON: %w", err)
		}
		spec.WatchDir = strings.TrimSpace(spec.WatchDir)
		spec.Glob = strings.TrimSpace(spec.Glob)
		if spec.WatchDir != "" {
			cleanWatch, err := chrome.ValidateJailedPath(spec.WatchDir, cfg.AllowedPrefixes)
			if err != nil {
				return cfg, verify.CompletionSpec{}, false, fmt.Errorf("completion_spec.watch_dir: %w", err)
			}
			spec.WatchDir = cleanWatch
			return cfg, spec, true, nil
		}
		if spec.Glob != "" {
			safeTaskID, err := sanitizeTaskIDSegment(taskID)
			if err != nil {
				return cfg, verify.CompletionSpec{}, false, fmt.Errorf("completion_spec.task_id: %w", err)
			}
			isolatedDir := filepath.Join(cfg.DownloadDir, safeTaskID)
			cleanIsolated, err := chrome.ValidateJailedPath(isolatedDir, cfg.AllowedPrefixes)
			if err != nil {
				return cfg, verify.CompletionSpec{}, false, fmt.Errorf("completion_spec.isolated_download_dir: %w", err)
			}
			cfg.DownloadDir = cleanIsolated
			spec.WatchDir = cleanIsolated
			return cfg, spec, true, nil
		}
	}
	return cfg, spec, false, nil
}

func executeTaskAction(
	ctx context.Context,
	act taskAction,
	watchdog *deadman.Watchdog,
	selkiesClient *selkies.Client,
	width, height int,
) error {
	targetX, targetY := act.X, act.Y
	if act.XNorm > 0 || act.YNorm > 0 {
		targetX, targetY = act.XNorm, act.YNorm
	}
	fromPt := selkies.Point{X: act.FromX, Y: act.FromY}
	toPt := selkies.Point{X: targetX, Y: targetY}
	btn := strings.TrimSpace(act.Button)
	if btn == "" {
		btn = "left"
	}

	switch strings.TrimSpace(act.Type) {
	case "click":
		if watchdog != nil {
			watchdog.PressButton(btn)
			watchdog.Touch()
		}
		var err error
		if btn == "left" {
			err = selkiesClient.MoveAndClick(ctx, fromPt, toPt, width, height, 12)
		} else {
			if err = selkiesClient.MouseMove(ctx, fromPt, toPt, width, height, 12); err == nil {
				if watchdog != nil {
					watchdog.Touch()
				}
				if err = selkiesClient.MouseDown(ctx, btn, toPt, width, height); err == nil {
					err = selkiesClient.MouseUp(ctx, btn, toPt, width, height)
				}
			}
		}
		if err != nil {
			return err
		}
		if watchdog != nil {
			watchdog.ReleaseButton(btn)
		}
	case "mouse_down":
		if watchdog != nil {
			watchdog.PressButton(btn)
		}
		if err := selkiesClient.MouseMove(ctx, fromPt, toPt, width, height, 12); err != nil {
			return err
		}
		if watchdog != nil {
			watchdog.Touch()
		}
		return selkiesClient.MouseDown(ctx, btn, toPt, width, height)
	case "mouse_up":
		if err := selkiesClient.MouseUp(ctx, btn, toPt, width, height); err != nil {
			return err
		}
		if watchdog != nil {
			watchdog.ReleaseButton(btn)
		}
	case "move", "mouse_move":
		if watchdog != nil {
			watchdog.Touch()
		}
		return selkiesClient.MouseMove(ctx, fromPt, toPt, width, height, 12)
	case "scroll":
		if watchdog != nil {
			watchdog.Touch()
		}
		return selkiesClient.Scroll(ctx, toPt, width, height, act.DeltaX, act.DeltaY)
	case "key", "key_press", "shortcut":
		for _, mod := range act.Modifiers {
			if watchdog != nil {
				watchdog.PressModifier(mod)
			}
			if err := selkiesClient.KeyDown(ctx, mod); err != nil {
				return err
			}
		}
		if strings.TrimSpace(act.Key) != "" {
			if watchdog != nil {
				watchdog.PressModifier(act.Key)
				watchdog.Touch()
			}
			if err := selkiesClient.KeyDown(ctx, act.Key); err != nil {
				return err
			}
			if err := selkiesClient.KeyUp(ctx, act.Key); err != nil {
				return err
			}
			if watchdog != nil {
				watchdog.ReleaseModifier(act.Key)
			}
		}
		for i := len(act.Modifiers) - 1; i >= 0; i-- {
			mod := act.Modifiers[i]
			if err := selkiesClient.KeyUp(ctx, mod); err != nil {
				return err
			}
			if watchdog != nil {
				watchdog.ReleaseModifier(mod)
			}
		}
	case "key_down":
		if watchdog != nil {
			watchdog.PressModifier(act.Key)
		}
		return selkiesClient.KeyDown(ctx, act.Key)
	case "key_up":
		if err := selkiesClient.KeyUp(ctx, act.Key); err != nil {
			return err
		}
		if watchdog != nil {
			watchdog.ReleaseModifier(act.Key)
		}
	case "type", "text":
		if watchdog != nil {
			watchdog.Touch()
		}
		return selkiesClient.SendText(ctx, act.Text)
	case "release_all":
		if watchdog != nil {
			return watchdog.ReleaseAll(ctx, "explicit_action")
		}
	}
	return nil
}
