package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cycliclab/chrome-group-control/services/node-agent/internal/chrome"
	"github.com/cycliclab/chrome-group-control/services/node-agent/internal/client"
	"github.com/cycliclab/chrome-group-control/services/node-agent/internal/deadman"
	"github.com/cycliclab/chrome-group-control/services/node-agent/internal/fencing"
	"github.com/cycliclab/chrome-group-control/services/node-agent/internal/selkies"
	"github.com/cycliclab/chrome-group-control/services/node-agent/internal/verify"
)

type taskAction struct {
	Type  string  `json:"type"`
	URL   string  `json:"url,omitempty"`
	FromX float64 `json:"from_x,omitempty"`
	FromY float64 `json:"from_y,omitempty"`
	X     float64 `json:"x,omitempty"`
	Y     float64 `json:"y,omitempty"`
	XNorm float64 `json:"x_norm,omitempty"`
	YNorm float64 `json:"y_norm,omitempty"`
	Key   string  `json:"key,omitempty"`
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
	)

	ticker := time.NewTicker(time.Duration(leaseIntervalSec) * time.Second)
	defer ticker.Stop()

	runPoll := func() {
		leaseResp, err := cpClient.RenewLease(ctx)
		if err != nil {
			logger.Warn("lease renewal failed; releasing held inputs", "error", err)
			_ = watchdog.ReleaseAll(context.Background(), "lease_renewal_failed")
			return
		}
		if err := guard.ValidateAndAdvance(leaseResp.Lease.FenceToken); err != nil {
			logger.Warn("stale lease fence token ignored", "token", leaseResp.Lease.FenceToken, "error", err)
			_ = watchdog.ReleaseAll(context.Background(), "stale_fence_token")
			return
		}
		for _, task := range leaseResp.Tasks {
			executeTask(ctx, logger, task, guard, watchdog, chromeMgr, selkiesClient, cpClient, chrome.TaskConfig{
				ProfileDir:      profileDir,
				DownloadDir:     downloadDir,
				AllowedPrefixes: allowedPrefixes,
				Width:           width,
				Height:          height,
			})
		}
	}

	runPoll()
	for {
		select {
		case <-ctx.Done():
			logger.Info("shutdown signal received; releasing inputs and stopping task-scoped Chrome")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			_ = watchdog.ReleaseAll(shutdownCtx, "sigterm")
			_ = chromeMgr.StopAll(shutdownCtx)
			cancel()
			logger.Info("cgc-node-agent stopped cleanly")
			return
		case <-ticker.C:
			runPoll()
		}
	}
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

	cfg := baseCfg
	cfg.StartURL = act.URL

	if err := cpClient.ReportProgress(ctx, task.ID, task.FenceToken, "running"); err != nil {
		logger.Warn("failed to report running state", "task_id", task.ID, "error", err)
	}

	if err := chromeMgr.StartForTask(ctx, task.ID, cfg); err != nil {
		_ = cpClient.ReportResult(ctx, task.ID, task.FenceToken, "failed", nil, err.Error())
		return
	}
	defer func() {
		_ = watchdog.ReleaseAll(context.Background(), "task_complete")
		_ = chromeMgr.StopForTask(context.Background(), task.ID)
	}()

	if act.Type == "click" {
		targetX, targetY := act.X, act.Y
		if act.XNorm > 0 || act.YNorm > 0 {
			targetX, targetY = act.XNorm, act.YNorm
		}
		if err := selkiesClient.MoveAndClick(ctx,
			selkies.Point{X: act.FromX, Y: act.FromY},
			selkies.Point{X: targetX, Y: targetY},
			cfg.Width, cfg.Height, 12,
		); err != nil {
			_ = cpClient.ReportResult(ctx, task.ID, task.FenceToken, "failed", nil, err.Error())
			return
		}
	}

	resultPayload := map[string]any{"status": "ok"}

	if len(task.CompletionSpec) > 0 && string(task.CompletionSpec) != "null" {
		var spec verify.CompletionSpec
		if err := json.Unmarshal(task.CompletionSpec, &spec); err == nil && spec.WatchDir != "" && spec.Glob != "" {
			if err := cpClient.ReportProgress(ctx, task.ID, task.FenceToken, "verifying"); err != nil {
				logger.Warn("failed to report verifying state", "task_id", task.ID, "error", err)
			}
			art, err := verify.VerifyCompletion(ctx, spec, 200*time.Millisecond)
			if err != nil {
				_ = cpClient.ReportResult(ctx, task.ID, task.FenceToken, "failed", nil, err.Error())
				return
			}
			uploaded, err := cpClient.UploadArtifactFile(ctx, task.ID, task.FenceToken, art.Path)
			if err != nil {
				_ = cpClient.ReportResult(ctx, task.ID, task.FenceToken, "failed", nil, err.Error())
				return
			}
			resultPayload["artifact"] = uploaded.Filename
			resultPayload["sha256"] = uploaded.SHA256
			resultPayload["size_bytes"] = uploaded.SizeBytes
		}
	}

	if frame, err := selkiesClient.CaptureSingleFrameWebP(ctx); err != nil {
		logger.Warn("failed to capture completion WebP frame", "task_id", task.ID, "error", err)
	} else if len(frame) > 0 {
		if err := cpClient.UploadFrameWebP(ctx, frame); err != nil {
			logger.Warn("failed to upload completion WebP frame", "task_id", task.ID, "error", err)
		}
	}

	reportResultWithRetry(ctx, logger, cpClient, task.ID, task.FenceToken, "completed", resultPayload, "")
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

func reportResultWithRetry(
	ctx context.Context,
	logger *slog.Logger,
	cpClient *client.Client,
	taskID string,
	fenceToken int64,
	state string,
	result map[string]any,
	errMsg string,
) {
	backoff := 200 * time.Millisecond
	for attempt := 1; attempt <= 3; attempt++ {
		err := cpClient.ReportResult(ctx, taskID, fenceToken, state, result, errMsg)
		if err == nil {
			return
		}
		logger.Warn("failed to report task result", "task_id", taskID, "state", state, "attempt", attempt, "error", err)
		if attempt < 3 {
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
		}
	}
	logger.Error("exhausted retries reporting task result", "task_id", taskID, "state", state)
}
