package agent_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/chrome"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/client"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/deadman"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/fencing"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/selkies"
	"github.com/cycliclab/dsh-chrome-fleet/services/node-agent/internal/verify"
)

// 1. Fencing Guard monotonic enforcement.
func TestFencingGuardMonotonic(t *testing.T) {
	g := fencing.NewGuard(0)
	if err := g.ValidateAndAdvance(0); !errors.Is(err, fencing.ErrStaleFenceToken) {
		t.Fatalf("expected ErrStaleFenceToken for 0, got %v", err)
	}
	if err := g.ValidateAndAdvance(5); err != nil {
		t.Fatalf("unexpected error advancing to 5: %v", err)
	}
	if err := g.ValidateAndAdvance(5); err != nil {
		t.Fatalf("equal token 5 should be accepted, got %v", err)
	}
	if err := g.ValidateAndAdvance(4); !errors.Is(err, fencing.ErrStaleFenceToken) {
		t.Fatalf("expected ErrStaleFenceToken for regressive token 4, got %v", err)
	}
	if g.HighestSeen() != 5 {
		t.Fatalf("expected HighestSeen=5, got %d", g.HighestSeen())
	}
}

// 2. Local Modifier-Key Dead-Man's Timer releases held inputs on timeout and explicit ReleaseAll.
func TestDeadmanWatchdogReleasesOnTimeout(t *testing.T) {
	var mu sync.Mutex
	var releasedMods, releasedBtns []string
	done := make(chan struct{}, 1)

	wd := deadman.NewWatchdogWithTimeout(func(_ context.Context, mods, btns []string) error {
		mu.Lock()
		releasedMods = append([]string(nil), mods...)
		releasedBtns = append([]string(nil), btns...)
		mu.Unlock()
		select {
		case done <- struct{}{}:
		default:
		}
		return nil
	}, 60*time.Millisecond)

	wd.PressModifier("Control")
	wd.PressModifier("Shift")
	wd.PressButton("left")

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("dead-man's timer did not fire release callback")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(releasedMods) != 2 || releasedMods[0] != "Control" || releasedMods[1] != "Shift" {
		t.Fatalf("expected Control+Shift released, got %v", releasedMods)
	}
	if len(releasedBtns) != 1 || releasedBtns[0] != "left" {
		t.Fatalf("expected left button released, got %v", releasedBtns)
	}
	mods, btns := wd.HeldState()
	if len(mods) != 0 || len(btns) != 0 {
		t.Fatalf("expected empty ledger after timeout, got mods=%v btns=%v", mods, btns)
	}
}

// Fake ProcessRunner for deterministic task-scoped Chrome lifecycle tests.
type fakeProcess struct {
	mu       sync.Mutex
	signaled []os.Signal
	done     chan struct{}
}

func (f *fakeProcess) PID() int { return 4242 }
func (f *fakeProcess) Signal(sig os.Signal) error {
	f.mu.Lock()
	f.signaled = append(f.signaled, sig)
	f.mu.Unlock()
	select {
	case <-f.done:
	default:
		close(f.done)
	}
	return nil
}
func (f *fakeProcess) Wait() error {
	<-f.done
	return nil
}

type fakeRunner struct {
	mu         sync.Mutex
	lastBinary string
	lastArgs   []string
	lastProc   *fakeProcess
}

func (r *fakeRunner) Start(_ context.Context, binary string, args []string) (chrome.Process, error) {
	p := &fakeProcess{done: make(chan struct{})}
	r.mu.Lock()
	r.lastBinary = binary
	r.lastArgs = append([]string(nil), args...)
	r.lastProc = p
	r.mu.Unlock()
	return p, nil
}

// 3. Task-Scoped Chrome Lifecycle + Zero-CDP Preferences + Path Jail + Forbidden Flag Rejection.
func TestChromeTaskScopedLifecycleAndZeroCDPPreferences(t *testing.T) {
	root := t.TempDir()
	profileDir := filepath.Join(root, "profiles", "node-a")
	downloadDir := filepath.Join(root, "downloads", "node-a")

	// Pre-seed existing Preferences key to ensure merge preserves it.
	if err := os.MkdirAll(filepath.Join(profileDir, "Default"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "Default", "Preferences"), []byte(`{"profile":{"name":"keep-me"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &fakeRunner{}
	mgr := chrome.NewLifecycleManager(runner)

	// Idle invariant: 0 Chrome processes running before task dispatch.
	if mgr.ActiveCount() != 0 {
		t.Fatalf("expected 0 Chrome processes when idle, got %d", mgr.ActiveCount())
	}

	// Path-jail must reject traversal & sensitive directories.
	if _, err := chrome.ValidateJailedPath("/etc/passwd", []string{root}); !errors.Is(err, chrome.ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for /etc/passwd, got %v", err)
	}
	if _, err := chrome.ValidateJailedPath(filepath.Join(root, "..", "etc"), []string{root}); !errors.Is(err, chrome.ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for traversal, got %v", err)
	}

	// Forbidden flag check must reject remote debugging & automation flags.
	badArgs := []string{"--user-data-dir=" + profileDir, "--remote-" + "debugging-port=9222"}
	if err := chrome.AssertNoForbiddenFlags(badArgs); !errors.Is(err, chrome.ErrForbiddenFlag) {
		t.Fatalf("expected ErrForbiddenFlag for debugging flag, got %v", err)
	}

	// Start task-scoped Chrome.
	err := mgr.StartForTask(context.Background(), "task-1", chrome.TaskConfig{
		ProfileDir:      profileDir,
		DownloadDir:     downloadDir,
		AllowedPrefixes: []string{root},
		StartURL:        "https://example.com",
		Width:           1920,
		Height:          1080,
	})
	if err != nil {
		t.Fatalf("StartForTask failed: %v", err)
	}
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected 1 active Chrome process, got %d", mgr.ActiveCount())
	}

	// Verify Preferences JSON was atomically updated without losing existing keys.
	prefsBytes, err := os.ReadFile(filepath.Join(profileDir, "Default", "Preferences"))
	if err != nil {
		t.Fatalf("read Preferences: %v", err)
	}
	var prefs map[string]any
	if err := json.Unmarshal(prefsBytes, &prefs); err != nil {
		t.Fatalf("unmarshal Preferences: %v", err)
	}
	dl := prefs["download"].(map[string]any)
	if dl["default_directory"] != downloadDir || dl["prompt_for_download"] != false {
		t.Fatalf("unexpected download preferences: %+v", dl)
	}
	prof := prefs["profile"].(map[string]any)
	if prof["name"] != "keep-me" {
		t.Fatalf("existing Preferences key was lost: %+v", prof)
	}

	// Stop task-scoped Chrome gracefully via SIGTERM and confirm profile persists on disk.
	if err := mgr.StopForTask(context.Background(), "task-1"); err != nil {
		t.Fatalf("StopForTask failed: %v", err)
	}
	if mgr.ActiveCount() != 0 {
		t.Fatalf("expected 0 Chrome processes after StopForTask, got %d", mgr.ActiveCount())
	}
	runner.lastProc.mu.Lock()
	gotSig := runner.lastProc.signaled
	runner.lastProc.mu.Unlock()
	if len(gotSig) == 0 || gotSig[0] != syscall.SIGTERM {
		t.Fatalf("expected SIGTERM sent to Chrome, got %v", gotSig)
	}
	if _, err := os.Stat(filepath.Join(profileDir, "Default", "Preferences")); err != nil {
		t.Fatalf("expected --user-data-dir preserved on disk after shutdown: %v", err)
	}
}

// 4. Loopback-Only Selkies Client + Bezier Input + On-Demand Single WebP Frame.
func TestSelkiesLoopbackOnlyAndBezierInput(t *testing.T) {
	if _, err := selkies.NewClient("http://192.168.1.50:8082", "tok", nil); !errors.Is(err, selkies.ErrNonLoopbackAddress) {
		t.Fatalf("expected ErrNonLoopbackAddress for non-loopback IP, got %v", err)
	}

	var mu sync.Mutex
	var actions []string
	webpFake := []byte("RIFF\x10\x00\x00\x00WEBPVP8 test")

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer master-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/computer-use" {
			var payload map[string]any
			_ = json.NewDecoder(r.Body).Decode(&payload)
			mu.Lock()
			actions = append(actions, payload["action"].(string))
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path == "/api/frame" {
			w.Header().Set("Content-Type", "image/webp")
			_, _ = w.Write(webpFake)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	sc, err := selkies.NewClient(ts.URL, "master-secret", ts.Client())
	if err != nil {
		t.Fatalf("NewClient loopback failed: %v", err)
	}
	if err := sc.MoveAndClick(context.Background(), selkies.Point{X: 0.1, Y: 0.1}, selkies.Point{X: 0.8, Y: 0.6}, 1920, 1080, 6); err != nil {
		t.Fatalf("MoveAndClick failed: %v", err)
	}
	if err := sc.ReleaseInputs(context.Background(), []string{"Control"}, []string{"left"}); err != nil {
		t.Fatalf("ReleaseInputs failed: %v", err)
	}
	frame, err := sc.CaptureSingleFrameWebP(context.Background())
	if err != nil || !bytes.Equal(frame, webpFake) {
		t.Fatalf("CaptureSingleFrameWebP mismatch: err=%v len=%d", err, len(frame))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(actions) < 8 {
		t.Fatalf("expected bezier mouse_move steps + left_click + releases, got %v", actions)
	}
}

// 5. Declarative CompletionSpec Local Verification + Outbound Artifact Upload.
func TestCompletionSpecAndOutboundControlPlaneUpload(t *testing.T) {
	watchDir := t.TempDir()

	// Write a temporary .crdownload file first, then rename to final .zip.
	tmpPart := filepath.Join(watchDir, "repo-main.zip.crdownload")
	finalZip := filepath.Join(watchDir, "repo-main.zip")
	payload := []byte("PK\x03\x04fake-github-archive-bytes")
	expectedSum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(expectedSum[:])

	if err := os.WriteFile(tmpPart, payload[:5], 0o600); err != nil {
		t.Fatal(err)
	}

	go func() {
		time.Sleep(40 * time.Millisecond)
		_ = os.WriteFile(tmpPart, payload, 0o600)
		_ = os.Rename(tmpPart, finalZip)
	}()

	art, err := verify.VerifyCompletion(context.Background(), verify.CompletionSpec{
		WatchDir:       watchDir,
		Glob:           "*.zip",
		ExcludeSuffix:  []string{".crdownload", ".part"},
		StableWindowMs: 80,
		TimeoutSec:     5,
	}, 20*time.Millisecond)
	if err != nil {
		t.Fatalf("VerifyCompletion failed: %v", err)
	}
	if art.Filename != "repo-main.zip" || art.SHA256 != expectedHex {
		t.Fatalf("unexpected verified artifact: %+v", art)
	}

	// Verify outbound Control Plane worker client flow (lease -> progress -> grant -> PUT -> frame -> result).
	var uploadedBytes []byte
	var mu sync.Mutex
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-CGC-Protocol-Version") != "1" {
			w.WriteHeader(http.StatusUpgradeRequired)
			return
		}
		switch r.URL.Path {
		case "/api/v1/worker/nodes/node-w3/lease":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"lease": map[string]any{"node_id": "node-w3", "holder_id": "h1", "fence_token": 7, "lease_duration_sec": 45},
				"tasks": []any{},
			})
		case "/api/v1/worker/tasks/task-99/artifact-grant":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"upload_url": ts.URL + "/upload/task-99/repo-main.zip",
				"method":     "PUT",
				"filename":   "repo-main.zip",
				"expires_at": time.Now().UTC().Add(5 * time.Minute),
			})
		case "/upload/task-99/repo-main.zip":
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			uploadedBytes = b
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case "/api/v1/worker/tasks/task-99/progress", "/api/v1/worker/tasks/task-99/result", "/api/v1/worker/nodes/node-w3/frame":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	cp, err := client.NewClient(client.Config{
		BaseURL:        ts.URL,
		NodeID:         "node-w3",
		Hostname:       "node-w3",
		Role:           "worker",
		HolderID:       "h1",
		HTTPClient:     ts.Client(),
		DevAuthHeaders: true,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	lr, err := cp.RenewLease(context.Background())
	if err != nil || lr.Lease.FenceToken != 7 {
		t.Fatalf("RenewLease failed: %v / %+v", err, lr)
	}
	up, err := cp.UploadArtifactFile(context.Background(), "task-99", 7, art.Path)
	if err != nil || up.SHA256 != expectedHex {
		t.Fatalf("UploadArtifactFile failed: %v / %+v", err, up)
	}
	mu.Lock()
	defer mu.Unlock()
	if !bytes.Equal(uploadedBytes, payload) {
		t.Fatalf("uploaded artifact bytes mismatch: got %d bytes", len(uploadedBytes))
	}
}

func TestDeadmanWatchdogX11KeysymNormalizationAndTimeoutRelease(t *testing.T) {
	var mu sync.Mutex
	var gotMods, gotBtns []string
	done := make(chan struct{}, 1)

	wd := deadman.NewWatchdogWithTimeout(func(_ context.Context, mods, btns []string) error {
		mu.Lock()
		gotMods = append([]string(nil), mods...)
		gotBtns = append([]string(nil), btns...)
		mu.Unlock()
		select {
		case done <- struct{}{}:
		default:
		}
		return nil
	}, 60*time.Millisecond)

	wd.PressModifier("Control_L")
	wd.PressModifier("Alt_R")
	wd.PressModifier("Shift_L")
	wd.PressModifier("Super_L")
	wd.PressButton("left")

	mods, btns := wd.HeldState()
	wantMods := []string{"Alt", "Control", "Meta", "Shift"}
	if len(mods) != len(wantMods) || len(btns) != 1 || btns[0] != "left" {
		t.Fatalf("expected canonical held state %v + [left], got %v + %v", wantMods, mods, btns)
	}
	for i, w := range wantMods {
		if mods[i] != w {
			t.Fatalf("mods[%d] = %q, want %q", i, mods[i], w)
		}
	}

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("dead-man watchdog did not fire timeout release for X11 keysyms")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotMods) != len(wantMods) || len(gotBtns) != 1 || gotBtns[0] != "left" {
		t.Fatalf("unexpected timeout release payload: mods=%v btns=%v", gotMods, gotBtns)
	}
	for i, w := range wantMods {
		if gotMods[i] != w {
			t.Fatalf("released mods[%d] = %q, want %q", i, gotMods[i], w)
		}
	}

	// Cross-side alias release (Control_L pressed, Control_R released) clears ledger.
	wd.PressModifier("Control_L")
	wd.ReleaseModifier("Control_R")
	modsAfter, _ := wd.HeldState()
	if len(modsAfter) != 0 {
		t.Fatalf("expected Control_R to release Control_L, got %v", modsAfter)
	}
}

func TestSelkiesFrameCapRejectsOver4MiB(t *testing.T) {
	var serveSize int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/frame" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "image/webp")
		_, _ = w.Write(bytes.Repeat([]byte("W"), serveSize))
	}))
	defer ts.Close()

	sc, err := selkies.NewClient(ts.URL, "", ts.Client())
	if err != nil {
		t.Fatalf("new selkies client: %v", err)
	}

	// Exact 4 MiB succeeds.
	serveSize = 4 << 20
	frame, err := sc.CaptureSingleFrameWebP(context.Background())
	if err != nil || len(frame) != 4<<20 {
		t.Fatalf("expected exact 4 MiB frame to succeed, got len=%d err=%v", len(frame), err)
	}

	// 4 MiB + 1 byte rejected.
	serveSize = (4 << 20) + 1
	if _, err := sc.CaptureSingleFrameWebP(context.Background()); err == nil {
		t.Fatalf("expected > 4 MiB frame to be rejected")
	}
}

// S4: VerifyCompletionWithBaseline ignores pre-existing unmodified files and rejects symlinks.
func TestVerifyCompletionBaselineAndSymlinkRejection(t *testing.T) {
	root := t.TempDir()
	watchDir := filepath.Join(root, "watch")
	outsideDir := filepath.Join(root, "outside")
	if err := os.MkdirAll(watchDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Pre-existing file in shared watchDir.
	oldFile := filepath.Join(watchDir, "old.pdf")
	if err := os.WriteFile(oldFile, []byte("stale-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseline, err := verify.SnapshotDir(watchDir)
	if err != nil {
		t.Fatalf("SnapshotDir: %v", err)
	}
	if _, ok := baseline["old.pdf"]; !ok {
		t.Fatalf("expected old.pdf in baseline snapshot")
	}

	// Symlink inside watchDir pointing outside must be ignored (rejected by os.Lstat).
	secret := filepath.Join(outsideDir, "secret.pdf")
	if err := os.WriteFile(secret, []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(watchDir, "link.pdf")); err != nil {
		t.Fatal(err)
	}

	// With only old.pdf (baseline) and link.pdf (symlink), verification must time out.
	spec := verify.CompletionSpec{
		WatchDir:       watchDir,
		Glob:           "*.pdf",
		StableWindowMs: 50,
		TimeoutSec:     1,
	}
	ctx1, cancel1 := context.WithTimeout(context.Background(), 220*time.Millisecond)
	defer cancel1()
	if art, err := verify.VerifyCompletionWithBaseline(ctx1, spec, 25*time.Millisecond, baseline); err == nil {
		t.Fatalf("expected timeout when only baseline and symlink files exist, got artifact=%+v", art)
	}

	// Writing a brand-new regular file after baseline succeeds and returns the new file.
	newPayload := []byte("fresh-task-report")
	go func() {
		time.Sleep(40 * time.Millisecond)
		_ = os.WriteFile(filepath.Join(watchDir, "fresh.pdf"), newPayload, 0o644)
	}()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	art, err := verify.VerifyCompletionWithBaseline(ctx2, spec, 25*time.Millisecond, baseline)
	if err != nil {
		t.Fatalf("expected fresh.pdf to verify, got error: %v", err)
	}
	if art.Filename != "fresh.pdf" || art.SizeBytes != int64(len(newPayload)) {
		t.Fatalf("unexpected verified artifact: %+v", art)
	}
	sum := sha256.Sum256(newPayload)
	if art.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha256 mismatch: got %s", art.SHA256)
	}
}

// S4: UploadArtifactFile sends control-plane headers only on same-origin URLs, strips them cross-origin, and rejects symlinks.
func TestUploadArtifactFileOriginHeaderSplit(t *testing.T) {
	dir := t.TempDir()
	artifactPath := filepath.Join(dir, "report.pdf")
	payload := []byte("pdf-stream-payload")
	if err := os.WriteFile(artifactPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.pdf")
	if err := os.Symlink(artifactPath, linkPath); err != nil {
		t.Fatal(err)
	}

	// External presigned-style target (cross-origin server on a different port).
	var crossHeaders http.Header
	crossSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		crossHeaders = r.Header.Clone()
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer crossSrv.Close()

	var (
		sameHeaders  http.Header
		useCross     bool
		useRedirect  bool
	)
	var cpSrv *httptest.Server
	cpSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/worker/tasks/t-1/artifact-grant":
			target := cpSrv.URL + "/api/v1/worker/tasks/t-1/artifacts/report.pdf?sig=ok"
			if useCross {
				target = crossSrv.URL + "/bucket/report.pdf?X-Amz-Signature=deadbeef"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"upload_url": target,
				"method":     "PUT",
				"filename":   "report.pdf",
				"expires_at": time.Now().Add(time.Minute).Format(time.RFC3339),
			})
		case r.Method == http.MethodPut:
			if useRedirect {
				http.Redirect(w, r, crossSrv.URL+"/redirected/report.pdf?sig=ext", http.StatusFound)
				return
			}
			sameHeaders = r.Header.Clone()
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cpSrv.Close()

	c, err := client.NewClient(client.Config{
		BaseURL:        cpSrv.URL,
		NodeID:         "node-s4",
		DevAuthHeaders: true,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	// 1. Symlink must be rejected before uploading.
	if _, err := c.UploadArtifactFile(context.Background(), "t-1", 1, linkPath); err == nil {
		t.Fatalf("expected symlink artifact upload to fail closed")
	}

	// 2. Same-origin upload keeps X-CGC-Protocol-Version and worker auth headers.
	useCross = false
	if _, err := c.UploadArtifactFile(context.Background(), "t-1", 1, artifactPath); err != nil {
		t.Fatalf("same-origin upload failed: %v", err)
	}
	if sameHeaders.Get("X-CGC-Protocol-Version") != "1" ||
		sameHeaders.Get("X-CGC-Role") != "worker" ||
		sameHeaders.Get("X-CGC-Actor-ID") != "node-s4" {
		t.Fatalf("same-origin upload missing expected headers: %v", sameHeaders)
	}

	// 3. Cross-origin upload strips Authorization, X-CGC-Role, X-CGC-Actor-ID, and X-CGC-Protocol-Version.
	useCross = true
	if _, err := c.UploadArtifactFile(context.Background(), "t-1", 1, artifactPath); err != nil {
		t.Fatalf("cross-origin upload failed: %v", err)
	}
	for _, forbidden := range []string{"Authorization", "X-CGC-Role", "X-CGC-Actor-ID", "X-CGC-Protocol-Version"} {
		if got := crossHeaders.Get(forbidden); got != "" {
			t.Fatalf("cross-origin upload leaked header %s=%q", forbidden, got)
		}
	}

	// 4. Same-origin upload redirected to a cross-origin host must also strip X-CGC-* and Authorization headers.
	crossHeaders = nil
	useCross = false
	useRedirect = true
	if _, err := c.UploadArtifactFile(context.Background(), "t-1", 1, artifactPath); err != nil {
		t.Fatalf("cross-origin redirect upload failed: %v", err)
	}
	if crossHeaders == nil {
		t.Fatalf("expected redirected request to reach cross-origin server")
	}
	for _, forbidden := range []string{"Authorization", "X-CGC-Role", "X-CGC-Actor-ID", "X-CGC-Protocol-Version"} {
		if got := crossHeaders.Get(forbidden); got != "" {
			t.Fatalf("cross-origin redirect leaked header %s=%q", forbidden, got)
		}
	}
}
