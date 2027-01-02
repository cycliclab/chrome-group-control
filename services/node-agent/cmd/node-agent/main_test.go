package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/chrome"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/client"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/deadman"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/fencing"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/selkies"
)

type fakeCP struct {
	mu           sync.Mutex
	maxClaims    []int
	renewFn      func(maxClaim int) (*client.LeaseResponse, error)
	reportCalls  []reportCall
	reportErrFn  func(attempt int) error
	reportNotify chan reportCall
}

type reportCall struct {
	taskID     string
	fenceToken int64
	state      string
	errMsg     string
}

func (f *fakeCP) RenewLeaseWithOptions(_ context.Context, maxClaim int) (*client.LeaseResponse, error) {
	f.mu.Lock()
	f.maxClaims = append(f.maxClaims, maxClaim)
	fn := f.renewFn
	f.mu.Unlock()
	if fn != nil {
		return fn(maxClaim)
	}
	return &client.LeaseResponse{Lease: client.Lease{FenceToken: 1}}, nil
}

func (f *fakeCP) ReportResult(_ context.Context, taskID string, fenceToken int64, state string, _ any, errMsg string) error {
	f.mu.Lock()
	call := reportCall{taskID: taskID, fenceToken: fenceToken, state: state, errMsg: errMsg}
	f.reportCalls = append(f.reportCalls, call)
	attempt := len(f.reportCalls)
	fn := f.reportErrFn
	notify := f.reportNotify
	f.mu.Unlock()
	if notify != nil {
		select {
		case notify <- call:
		default:
		}
	}
	if fn != nil {
		return fn(attempt)
	}
	return nil
}

type noopReleaser struct{}

func (noopReleaser) ReleaseAll(_ context.Context, _ string) error { return nil }

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestLeaseLoopNotBlockedByLongTaskAndBackpressureMaxClaimZero(t *testing.T) {
	taskStarted := make(chan struct{})
	releaseTask := make(chan struct{})
	renewWhileBusy := make(chan int, 16)

	var dispatchedOnce sync.Once
	cp := &fakeCP{}
	cp.renewFn = func(maxClaim int) (*client.LeaseResponse, error) {
		var tasks []client.Task
		if maxClaim > 0 {
			dispatchedOnce.Do(func() {
				tasks = []client.Task{{ID: "task-long", NodeID: "node-1", FenceToken: 1}}
			})
		}
		select {
		case renewWhileBusy <- maxClaim:
		default:
		}
		return &client.LeaseResponse{
			Lease: client.Lease{NodeID: "node-1", FenceToken: 1},
			Tasks: tasks,
		}, nil
	}

	r := newRunner(runnerConfig{
		Logger:        discardLogger(),
		CP:            cp,
		Watchdog:      noopReleaser{},
		Guard:         fencing.NewGuard(0),
		LeaseInterval: 15 * time.Millisecond,
		QueueCap:      1,
		ExecTask: func(_ context.Context, _ client.Task) {
			close(taskStarted)
			<-releaseTask
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx)
	}()

	select {
	case <-taskStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for long task to start")
	}

	// While task is blocked, leaseLoop must keep sending heartbeats with max_claim == 0.
	zeroClaimCount := 0
	deadline := time.After(2 * time.Second)
	for zeroClaimCount < 3 {
		select {
		case mc := <-renewWhileBusy:
			if mc == 0 {
				zeroClaimCount++
			}
		case <-deadline:
			t.Fatalf("expected >= 3 lease renewals with max_claim=0 while busy, got %d", zeroClaimCount)
		}
	}

	// Release task and verify next renewal returns to max_claim == 1.
	close(releaseTask)
	sawIdleOne := false
	deadline2 := time.After(2 * time.Second)
	for !sawIdleOne {
		select {
		case mc := <-renewWhileBusy:
			if mc == 1 {
				sawIdleOne = true
			}
		case <-deadline2:
			t.Fatal("expected max_claim to return to 1 after task completion")
		}
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runner did not shut down cleanly")
	}
}

func TestOverflowTaskReportedFailedWithoutBlockingLeaseLoop(t *testing.T) {
	notify := make(chan reportCall, 4)
	cp := &fakeCP{reportNotify: notify}
	var once sync.Once
	cp.renewFn = func(_ int) (*client.LeaseResponse, error) {
		var tasks []client.Task
		once.Do(func() {
			// Server ignores max_claim=1 and returns 3 tasks while QueueCap=1 and 1 worker,
			// guaranteeing at least one task overflows regardless of worker scheduling.
			tasks = []client.Task{
				{ID: "t1", NodeID: "n1", FenceToken: 1},
				{ID: "t2", NodeID: "n1", FenceToken: 1},
				{ID: "t3-overflow", NodeID: "n1", FenceToken: 1},
			}
		})
		return &client.LeaseResponse{Lease: client.Lease{FenceToken: 1}, Tasks: tasks}, nil
	}

	blockExec := make(chan struct{})
	r := newRunner(runnerConfig{
		Logger:        discardLogger(),
		CP:            cp,
		Watchdog:      noopReleaser{},
		Guard:         fencing.NewGuard(0),
		LeaseInterval: 20 * time.Millisecond,
		QueueCap:      1,
		SleepFn:       func(_ context.Context, _ time.Duration) error { return nil },
		ExecTask: func(_ context.Context, _ client.Task) {
			<-blockExec
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx)
	}()

	select {
	case call := <-notify:
		if (call.taskID != "t2" && call.taskID != "t3-overflow") || call.state != "failed" {
			t.Fatalf("unexpected overflow report: %+v", call)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected overflow task to be reported failed")
	}

	close(blockExec)
	cancel()
	<-done
}

func TestReportResultWithRetry5xxFailedAnd409Abort(t *testing.T) {
	t.Run("transient 5xx on failed report succeeds on 5th attempt with 1s,2s,4s,8s sleeps", func(t *testing.T) {
		cp := &fakeCP{
			reportErrFn: func(attempt int) error {
				if attempt < 5 {
					return &client.HTTPError{StatusCode: http.StatusServiceUnavailable, Method: "POST", Path: "/result", Body: "unavailable"}
				}
				return nil
			},
		}
		var sleeps []time.Duration
		err := reportResultWithRetry(
			context.Background(),
			discardLogger(),
			cp,
			func(_ context.Context, d time.Duration) error {
				sleeps = append(sleeps, d)
				return nil
			},
			"task-5xx", 3, "failed", nil, "boom",
		)
		if err != nil {
			t.Fatalf("expected success on 5th attempt, got %v", err)
		}
		if len(cp.reportCalls) != 5 {
			t.Fatalf("expected 5 attempts, got %d", len(cp.reportCalls))
		}
		wantSleeps := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
		if len(sleeps) != len(wantSleeps) {
			t.Fatalf("expected %v sleeps, got %v", wantSleeps, sleeps)
		}
		var total time.Duration
		for i, d := range sleeps {
			if d != wantSleeps[i] {
				t.Fatalf("sleep[%d]: want %v, got %v", i, wantSleeps[i], d)
			}
			total += d
		}
		if total > reportRetryMaxWall {
			t.Fatalf("total retry sleep %v exceeded cap %v", total, reportRetryMaxWall)
		}
	})

	t.Run("HTTP 409 aborts immediately without retry or sleep", func(t *testing.T) {
		cp := &fakeCP{
			reportErrFn: func(_ int) error {
				return &client.HTTPError{StatusCode: http.StatusConflict, Method: "POST", Path: "/result", Body: "STALE_FENCE_TOKEN"}
			},
		}
		sleepCalled := 0
		err := reportResultWithRetry(
			context.Background(),
			discardLogger(),
			cp,
			func(_ context.Context, _ time.Duration) error {
				sleepCalled++
				return nil
			},
			"task-409", 2, "failed", nil, "stale",
		)
		if !errors.Is(err, client.ErrConflict) {
			t.Fatalf("expected client.ErrConflict, got %v", err)
		}
		if len(cp.reportCalls) != 1 || sleepCalled != 0 {
			t.Fatalf("expected 1 attempt and 0 sleeps on 409, got attempts=%d sleeps=%d", len(cp.reportCalls), sleepCalled)
		}
	})

	t.Run("wire client serializes max_claim=0 and maps 409 to ErrConflict", func(t *testing.T) {
		var gotLeasePayload map[string]any
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/worker/nodes/node-wire/lease" {
				_ = json.NewDecoder(r.Body).Decode(&gotLeasePayload)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"lease":{"node_id":"node-wire","fence_token":5},"tasks":[]}`))
				return
			}
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"STALE_FENCE_TOKEN"}`))
		}))
		defer ts.Close()

		c, err := client.NewClient(client.Config{
			BaseURL:        ts.URL,
			NodeID:         "node-wire",
			DevAuthHeaders: true,
		})
		if err != nil {
			t.Fatalf("new client: %v", err)
		}

		if _, err := c.RenewLeaseWithOptions(context.Background(), 0); err != nil {
			t.Fatalf("renew lease max_claim=0: %v", err)
		}
		rawVal, exists := gotLeasePayload["max_claim"]
		if !exists || rawVal != float64(0) {
			t.Fatalf("expected max_claim=0 present in JSON payload, got %+v", gotLeasePayload)
		}

		err = c.ReportResult(context.Background(), "task-w", 4, "failed", nil, "stale")
		if !errors.Is(err, client.ErrConflict) {
			t.Fatalf("expected ReportResult 409 to unwrap to client.ErrConflict, got %v", err)
		}
	})

	t.Run("detached shutdown context still delivers terminal report", func(t *testing.T) {
		parentCtx, cancel := context.WithCancel(context.Background())
		cancel()

		cp := &fakeCP{
			reportErrFn: func(_ int) error { return nil },
		}
		err := reportResultWithRetry(
			context.WithoutCancel(parentCtx),
			discardLogger(),
			cp,
			func(_ context.Context, _ time.Duration) error { return nil },
			"task-shutdown", 7, "completed", map[string]any{"status": "ok"}, "",
		)
		if err != nil {
			t.Fatalf("expected terminal report to succeed with WithoutCancel, got %v", err)
		}
		if len(cp.reportCalls) != 1 || cp.reportCalls[0].state != "completed" {
			t.Fatalf("unexpected reportCalls: %+v", cp.reportCalls)
		}
	})
}

func TestRuntimeConfigTrustNarrowing(t *testing.T) {
	base := t.TempDir()
	jail := filepath.Join(base, "jail")
	sub := filepath.Join(jail, "sub")
	other := filepath.Join(base, "other")
	_ = os.MkdirAll(sub, 0o755)
	_ = os.MkdirAll(other, 0o755)

	rt := newRuntimeConfig(filepath.Join(jail, "p0"), filepath.Join(jail, "d0"), []string{jail})

	// Equal ceiling accepted.
	rt.ApplyRemoteConfig(discardLogger(), &client.NodeConfig{
		AllowedRootPrefixes: []string{jail},
	})
	_, _, got := rt.Snapshot()
	if len(got) != 1 || got[0] != jail {
		t.Fatalf("expected equal ceiling accepted, got %v", got)
	}

	// Widening rejected completely.
	rt.ApplyRemoteConfig(discardLogger(), &client.NodeConfig{
		AllowedRootPrefixes: []string{jail, other},
	})
	_, _, got = rt.Snapshot()
	if len(got) != 1 || got[0] != jail {
		t.Fatalf("expected widening rejected, got %v", got)
	}

	// Root or /etc rejected.
	rt.ApplyRemoteConfig(discardLogger(), &client.NodeConfig{
		AllowedRootPrefixes: []string{"/"},
	})
	rt.ApplyRemoteConfig(discardLogger(), &client.NodeConfig{
		AllowedRootPrefixes: []string{"/etc"},
	})
	_, _, got = rt.Snapshot()
	if len(got) != 1 || got[0] != jail {
		t.Fatalf("expected root/etc rejected, got %v", got)
	}

	// Strict subset accepted + directory inside narrowed subset accepted, outside rejected.
	rt.ApplyRemoteConfig(discardLogger(), &client.NodeConfig{
		AllowedRootPrefixes: []string{sub},
		ChromeProfileDir:    filepath.Join(sub, "prof"),
		ChromeDownloadDir:   filepath.Join(jail, "outside-narrowed"),
	})
	prof, dl, got := rt.Snapshot()
	if len(got) != 1 || got[0] != sub {
		t.Fatalf("expected narrowed prefix %q, got %v", sub, got)
	}
	if prof != filepath.Join(sub, "prof") {
		t.Fatalf("expected accepted profile dir under sub, got %q", prof)
	}
	if dl != filepath.Join(jail, "d0") {
		t.Fatalf("expected rejected download dir outside narrowed prefix to keep %q, got %q", filepath.Join(jail, "d0"), dl)
	}
}

func TestValidateTaskPathsRejectsOutOfBoundsWatchDir(t *testing.T) {
	base := t.TempDir()
	jail := filepath.Join(base, "jail")
	outside := filepath.Join(base, "outside")
	_ = os.MkdirAll(jail, 0o755)
	_ = os.MkdirAll(outside, 0o755)

	cfg := chrome.TaskConfig{
		ProfileDir:      filepath.Join(jail, "profile"),
		DownloadDir:     filepath.Join(jail, "download"),
		AllowedPrefixes: []string{jail},
	}

	badSpec := json.RawMessage(`{"watch_dir":"` + outside + `","glob":"*.pdf"}`)
	if _, _, _, err := validateTaskPaths(cfg, "task-1", badSpec); err == nil {
		t.Fatalf("expected out-of-bounds watch_dir to fail validation")
	}

	link := filepath.Join(jail, "escape")
	if err := os.Symlink("/etc", link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	symSpec := json.RawMessage(`{"watch_dir":"` + link + `","glob":"*"}`)
	if _, _, _, err := validateTaskPaths(cfg, "task-1", symSpec); err == nil {
		t.Fatalf("expected symlink-escaping watch_dir to fail validation")
	}

	malformedSpec := json.RawMessage(`{"watch_dir":`)
	if _, _, _, err := validateTaskPaths(cfg, "task-1", malformedSpec); err == nil {
		t.Fatalf("expected malformed completion_spec JSON to fail closed")
	}

	goodWatch := filepath.Join(jail, "download", "task1")
	goodSpec := json.RawMessage(`{"watch_dir":"` + goodWatch + `","glob":"*.pdf"}`)
	_, spec, hasSpec, err := validateTaskPaths(cfg, "task-1", goodSpec)
	if err != nil || !hasSpec || spec.WatchDir != goodWatch {
		t.Fatalf("expected valid watch_dir, got err=%v hasSpec=%v spec=%+v", err, hasSpec, spec)
	}
}

func TestPollOnceAppliesNodeConfigOnlyAfterFenceAdvance(t *testing.T) {
	base := t.TempDir()
	jail := filepath.Join(base, "jail")
	sub := filepath.Join(jail, "sub")
	_ = os.MkdirAll(sub, 0o755)

	rt := newRuntimeConfig(filepath.Join(jail, "p0"), filepath.Join(jail, "d0"), []string{jail})
	guard := fencing.NewGuard(10)

	cp := &fakeCP{}
	cp.renewFn = func(_ int) (*client.LeaseResponse, error) {
		return &client.LeaseResponse{
			Lease: client.Lease{FenceToken: 5},
			NodeConfig: &client.NodeConfig{
				AllowedRootPrefixes: []string{sub},
			},
		}, nil
	}
	r := newRunner(runnerConfig{
		Logger: discardLogger(),
		CP:     cp,
		Guard:  guard,
		Config: rt,
	})
	r.pollOnce(context.Background())
	_, _, got := rt.Snapshot()
	if len(got) != 1 || got[0] != jail {
		t.Fatalf("stale lease response must not update runtimeConfig, got %v", got)
	}

	cp.renewFn = func(_ int) (*client.LeaseResponse, error) {
		return &client.LeaseResponse{
			Lease: client.Lease{FenceToken: 11},
			NodeConfig: &client.NodeConfig{
				AllowedRootPrefixes: []string{sub},
			},
		}, nil
	}
	r.pollOnce(context.Background())
	_, _, got = rt.Snapshot()
	if len(got) != 1 || got[0] != sub {
		t.Fatalf("fresh lease response should narrow runtimeConfig to %q, got %v", sub, got)
	}
}

func TestExecuteTaskActionWiresWatchdogAcrossKeyboardAndMouse(t *testing.T) {
	var mu sync.Mutex
	var actions []map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		mu.Lock()
		actions = append(actions, payload)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	sc, err := selkies.NewClient(ts.URL, "", ts.Client())
	if err != nil {
		t.Fatalf("new selkies client: %v", err)
	}
	wd := deadman.NewWatchdogWithTimeout(sc.ReleaseInputs, 80*time.Millisecond)

	// 1. Shortcut with Control_L + "c" releases cleanly on success.
	if err := executeTaskAction(context.Background(), taskAction{
		Type:      "shortcut",
		Modifiers: []string{"Control_L"},
		Key:       "c",
	}, wd, sc, 1280, 720); err != nil {
		t.Fatalf("shortcut action: %v", err)
	}
	if mods, btns := wd.HeldState(); len(mods) != 0 || len(btns) != 0 {
		t.Fatalf("expected empty held state after shortcut, got mods=%v btns=%v", mods, btns)
	}

	// 2. mouse_down + key_down leaves held inputs tracked and auto-releases on watchdog timeout.
	if err := executeTaskAction(context.Background(), taskAction{
		Type: "key_down",
		Key:  "Control_L",
	}, wd, sc, 1280, 720); err != nil {
		t.Fatalf("key_down action: %v", err)
	}
	if err := executeTaskAction(context.Background(), taskAction{
		Type:   "mouse_down",
		Button: "left",
		XNorm:  0.5,
		YNorm:  0.5,
	}, wd, sc, 1280, 720); err != nil {
		t.Fatalf("mouse_down action: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if mods, btns := wd.HeldState(); len(mods) != 0 || len(btns) != 0 {
		t.Fatalf("expected watchdog timeout to clear held state, got mods=%v btns=%v", mods, btns)
	}

	mu.Lock()
	defer mu.Unlock()
	var sawKeyUpControl, sawMouseUpLeft bool
	for _, a := range actions {
		if a["action"] == "key_up" && a["key"] == "Control" {
			sawKeyUpControl = true
		}
		if a["action"] == "mouse_up" && a["button"] == "left" {
			sawMouseUpLeft = true
		}
	}
	if !sawKeyUpControl || !sawMouseUpLeft {
		t.Fatalf("expected watchdog to emit canonical key_up(Control) & mouse_up(left), got actions=%+v", actions)
	}
}

func TestValidateTaskPathsIsolatesDownloadDirWhenWatchDirEmpty(t *testing.T) {
	base := t.TempDir()
	jail := filepath.Join(base, "jail")
	_ = os.MkdirAll(jail, 0o755)

	cfg := chrome.TaskConfig{
		ProfileDir:      filepath.Join(jail, "profile"),
		DownloadDir:     filepath.Join(jail, "download"),
		AllowedPrefixes: []string{jail},
	}

	// Empty watch_dir with glob isolates cfg.DownloadDir and spec.WatchDir to <download_dir>/<task_id>.
	isoSpec := json.RawMessage(`{"glob":"*.pdf","stable_window_ms":200}`)
	gotCfg, gotSpec, hasSpec, err := validateTaskPaths(cfg, "task-abc-123", isoSpec)
	if err != nil || !hasSpec {
		t.Fatalf("expected isolated completion spec, got err=%v hasSpec=%v", err, hasSpec)
	}
	wantDir := filepath.Join(jail, "download", "task-abc-123")
	if gotCfg.DownloadDir != wantDir || gotSpec.WatchDir != wantDir {
		t.Fatalf("expected isolated dir %q, got download=%q watch=%q", wantDir, gotCfg.DownloadDir, gotSpec.WatchDir)
	}

	// Unsafe taskID must fail closed when isolating download dir.
	if _, _, _, err := validateTaskPaths(cfg, "../escape", isoSpec); err == nil {
		t.Fatalf("expected unsafe taskID to fail closed")
	}
}
