package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/api"
	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/gateway"
	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/model"
	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/store"
)

type testHarness struct {
	store  *store.MemoryStore
	hub    *gateway.Hub
	server *httptest.Server
	artDir string
}

func newHarness(t *testing.T, queueSize int) *testHarness {
	t.Helper()
	artDir := t.TempDir()
	st := store.NewMemoryStore()
	hub := gateway.NewHub(queueSize)
	srv := api.NewServer(st, hub, api.Config{
		OperatorToken:       "test-operator-secret",
		ArtifactSecret:      []byte("unit-test-hmac-secret-32-bytes!!"),
		ArtifactDir:         artDir,
		AllowDevAuthHeaders: true,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &testHarness{
		store:  st,
		hub:    hub,
		server: ts,
		artDir: artDir,
	}
}

func (h *testHarness) doReq(t *testing.T, method, path string, body any, headers map[string]string) *http.Response {
	t.Helper()
	var reader io.Reader
	switch v := body.(type) {
	case nil:
	case []byte:
		reader = bytes.NewReader(v)
	case string:
		reader = bytes.NewBufferString(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
	}

	fullURL := path
	if len(path) > 0 && path[0] == '/' {
		fullURL = h.server.URL + path
	}
	req, err := http.NewRequest(method, fullURL, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if _, ok := headers[api.HeaderProtocolVersion]; !ok {
		req.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, fullURL, err)
	}
	return resp
}

func operatorHeaders() map[string]string {
	return map[string]string{
		"Authorization":      "Bearer test-operator-secret",
		api.HeaderDevActorID: "op-alice",
		"Content-Type":       "application/json",
	}
}

func workerHeaders(nodeID string) map[string]string {
	return map[string]string{
		api.HeaderDevRole:    api.RoleWorker,
		api.HeaderDevActorID: nodeID,
		"Content-Type":       "application/json",
	}
}

// 1. Monotonic task state transitions and stale fence_token rejection (409).
func TestMonotonicTransitionsAndStaleFenceToken(t *testing.T) {
	h := newHarness(t, 8)
	ch, unreg := h.hub.Register("node-1")
	defer unreg()

	// Renew lease #1 from initial agent process holder -> fence_token >= 1
	resp := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/node-1/lease", map[string]any{
		"hostname":           "chrome-1",
		"holder_id":          "node-1-proc-1",
		"lease_duration_sec": 30,
	}, workerHeaders("node-1"))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 lease, got %d", resp.StatusCode)
	}
	var leaseResp struct {
		Lease model.NodeLease `json:"lease"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&leaseResp)
	staleFence := leaseResp.Lease.FenceToken

	// Renew lease #2 from restarted agent process holder -> monotonically advances fence_token.
	resp2 := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/node-1/lease", map[string]any{
		"hostname":           "chrome-1",
		"holder_id":          "node-1-proc-2",
		"lease_duration_sec": 30,
	}, workerHeaders("node-1"))
	defer resp2.Body.Close()
	var leaseResp2 struct {
		Lease model.NodeLease `json:"lease"`
	}
	_ = json.NewDecoder(resp2.Body).Decode(&leaseResp2)
	currentFence := leaseResp2.Lease.FenceToken
	if currentFence <= staleFence {
		t.Fatalf("expected monotonic fence_token > %d, got %d", staleFence, currentFence)
	}

	// Operator dispatches single-node task.
	createResp := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"node-1"},
		"action":   map[string]any{"type": "navigate", "url": "https://example.com"},
	}, operatorHeaders())
	defer createResp.Body.Close()
	if createResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", createResp.StatusCode)
	}
	cmd := <-ch

	// Stale fence_token MUST be rejected with 409 Conflict.
	staleResp := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+cmd.TaskID+"/progress", map[string]any{
		"fence_token": staleFence,
		"state":       model.TaskRunning,
	}, workerHeaders("node-1"))
	defer staleResp.Body.Close()
	if staleResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for stale fence_token, got %d", staleResp.StatusCode)
	}

	// Valid forward transitions: dispatched -> running -> verifying -> completed.
	for _, st := range []model.TaskState{model.TaskRunning, model.TaskVerifying} {
		r := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+cmd.TaskID+"/progress", map[string]any{
			"fence_token": currentFence,
			"state":       st,
		}, workerHeaders("node-1"))
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for transition to %s, got %d", st, r.StatusCode)
		}
	}

	doneResp := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+cmd.TaskID+"/result", map[string]any{
		"fence_token": currentFence,
		"state":       model.TaskCompleted,
		"result":      map[string]any{"ok": true},
	}, workerHeaders("node-1"))
	doneResp.Body.Close()
	if doneResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for completed, got %d", doneResp.StatusCode)
	}

	// Backward / post-terminal transition MUST be rejected with 409 Conflict.
	regressResp := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+cmd.TaskID+"/progress", map[string]any{
		"fence_token": currentFence,
		"state":       model.TaskRunning,
	}, workerHeaders("node-1"))
	regressResp.Body.Close()
	if regressResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for post-terminal regression, got %d", regressResp.StatusCode)
	}
}

// 2. Strict Unidirectional RBAC: role=worker reverse commands & cross-node access -> 403 + audit log.
func TestStrictUnidirectionalWorkerRBAC(t *testing.T) {
	h := newHarness(t, 8)
	_, _ = h.store.UpsertNode(context.Background(), model.Node{ID: "node-a", Hostname: "a", Role: model.NodeRoleWorker, Status: model.NodeStatusOnline})
	_, _ = h.store.UpsertNode(context.Background(), model.Node{ID: "node-b", Hostname: "b", Role: model.NodeRoleWorker, Status: model.NodeStatusOnline})

	// Worker attempts reverse operator command (dispatch task).
	r1 := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"node-b"},
		"action":   map[string]any{"type": "click"},
	}, workerHeaders("node-a"))
	r1.Body.Close()
	if r1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for worker reverse dispatch, got %d", r1.StatusCode)
	}

	// Worker attempts MCP call.
	r2 := h.doReq(t, http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/list",
	}, workerHeaders("node-a"))
	r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for worker MCP call, got %d", r2.StatusCode)
	}

	// Worker attempts cross-node lease renewal on node-b.
	r3 := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/node-b/lease", map[string]any{
		"hostname": "b",
	}, workerHeaders("node-a"))
	r3.Body.Close()
	if r3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-node lease, got %d", r3.StatusCode)
	}

	// Audit log must record all 3 denied attempts.
	logs, err := h.store.ListAuditLogs(context.Background(), 20)
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	deniedCount := 0
	for _, entry := range logs {
		if entry.ActorRole == api.RoleWorker && entry.ActorID == "node-a" && entry.Decision == "DENIED" {
			deniedCount++
		}
	}
	if deniedCount < 3 {
		t.Fatalf("expected >= 3 DENIED audit entries for node-a, got %d", deniedCount)
	}
}

// 3. Multi-node broadcast requires explicit operator approval (403 APPROVAL_REQUIRED without approved=true).
func TestMultiNodeBroadcastApprovalGating(t *testing.T) {
	h := newHarness(t, 8)
	_, _ = h.store.UpsertNode(context.Background(), model.Node{ID: "n1", Hostname: "n1", Role: model.NodeRoleWorker, Status: model.NodeStatusOnline})
	_, _ = h.store.UpsertNode(context.Background(), model.Node{ID: "n2", Hostname: "n2", Role: model.NodeRoleWorker, Status: model.NodeStatusOnline})

	rDenied := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"n1", "n2"},
		"action":   map[string]any{"type": "screenshot"},
		"approved": false,
	}, operatorHeaders())
	defer rDenied.Body.Close()
	if rDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 APPROVAL_REQUIRED, got %d", rDenied.StatusCode)
	}

	rAllowed := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"n1", "n2"},
		"action":   map[string]any{"type": "screenshot"},
		"approved": true,
	}, operatorHeaders())
	defer rAllowed.Body.Close()
	if rAllowed.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 when approved=true, got %d", rAllowed.StatusCode)
	}
}

// 4. 50-node synthetic backpressure isolation: 1 stalled node must NOT block 49 healthy nodes.
func TestFiftyNodeBackpressureIsolation(t *testing.T) {
	h := newHarness(t, 2) // tiny per-node queue to trigger backpressure deterministically
	const totalNodes = 50
	nodeIDs := make([]string, 0, totalNodes)
	unregs := make([]func(), 0, totalNodes)
	channels := make(map[string]<-chan gateway.DispatchedCommand, totalNodes)

	for i := 0; i < totalNodes; i++ {
		id := fmt.Sprintf("node-%02d", i)
		nodeIDs = append(nodeIDs, id)
		_, _ = h.store.UpsertNode(context.Background(), model.Node{ID: id, Hostname: id, Role: model.NodeRoleWorker, Status: model.NodeStatusOnline})
		ch, unreg := h.hub.Register(id)
		channels[id] = ch
		unregs = append(unregs, unreg)
	}
	defer func() {
		for _, u := range unregs {
			u()
		}
	}()

	// Pre-fill node-00's queue to capacity and never drain it (simulating a stalled node).
	for i := 0; i < 2; i++ {
		if err := h.hub.Enqueue("node-00", gateway.DispatchedCommand{TaskID: fmt.Sprintf("prefill-%d", i), NodeID: "node-00"}); err != nil {
			t.Fatalf("prefill enqueue failed: %v", err)
		}
	}

	// Drain all 49 healthy nodes concurrently.
	var wg sync.WaitGroup
	received := make([]int, totalNodes)
	for i := 1; i < totalNodes; i++ {
		idx := i
		id := nodeIDs[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-channels[id]:
				received[idx] = 1
			case <-time.After(3 * time.Second):
			}
		}()
	}

	start := time.Now()
	resp := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": nodeIDs,
		"action":   map[string]any{"type": "ping"},
		"approved": true,
	}, operatorHeaders())
	defer resp.Body.Close()
	elapsed := time.Since(start)

	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", resp.StatusCode)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("broadcast blocked too long (%v); stalled node must not block healthy nodes", elapsed)
	}

	var body struct {
		DispatchResults []struct {
			NodeID         string `json:"node_id"`
			DispatchStatus string `json:"dispatch_status"`
		} `json:"dispatch_results"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)

	var backpressureCount, dispatchedCount int
	for _, r := range body.DispatchResults {
		if r.NodeID == "node-00" && r.DispatchStatus == "backpressure" {
			backpressureCount++
		}
		if r.NodeID != "node-00" && r.DispatchStatus == "dispatched" {
			dispatchedCount++
		}
	}
	if backpressureCount != 1 || dispatchedCount != 49 {
		t.Fatalf("expected 1 backpressure + 49 dispatched, got %d backpressure + %d dispatched", backpressureCount, dispatchedCount)
	}

	wg.Wait()
	for i := 1; i < totalNodes; i++ {
		if received[i] != 1 {
			t.Fatalf("healthy node %s did not receive command", nodeIDs[i])
		}
	}
}

// 5. Controller-Local dual-role execution participation and toggle via settings.
func TestControllerLocalDualRole(t *testing.T) {
	h := newHarness(t, 8)
	resp := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/controller-local-1/lease", map[string]any{
		"hostname": "controller-host",
		"role":     model.NodeRoleControllerLocal,
	}, workerHeaders("controller-local-1"))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 lease for controller-local, got %d", resp.StatusCode)
	}

	// Enabled by default -> task accepted.
	r1 := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"controller-local-1"},
		"action":   map[string]any{"type": "navigate"},
	}, operatorHeaders())
	defer r1.Body.Close()
	var d1 struct {
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(r1.Body).Decode(&d1)
	if len(d1.Tasks) != 1 {
		t.Fatalf("expected controller-local task to be created, got %d", len(d1.Tasks))
	}

	// Disable controller-local in settings -> rejected.
	rSet := h.doReq(t, http.MethodPut, "/api/v1/settings", model.FleetSettings{
		ControllerLocalEnabled: false,
		DefaultTaskTimeoutSec:  600,
		AllowedRootPrefixes:    []string{"/var/lib/cgc", "/home"},
	}, operatorHeaders())
	rSet.Body.Close()
	if rSet.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 update settings, got %d", rSet.StatusCode)
	}

	r2 := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"controller-local-1"},
		"action":   map[string]any{"type": "navigate"},
	}, operatorHeaders())
	defer r2.Body.Close()
	var d2 struct {
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(r2.Body).Decode(&d2)
	if len(d2.Tasks) != 0 {
		t.Fatalf("expected 0 tasks when controller_local_enabled=false, got %d", len(d2.Tasks))
	}
}

// 6. Background task execution + Artifact Grant + Chunked PUT + Static WebP Frame retrieval.
func TestBackgroundTaskArtifactAndFramePersistence(t *testing.T) {
	h := newHarness(t, 8)
	_, unreg := h.hub.Register("worker-art")
	defer unreg()

	leaseResp := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/worker-art/lease", map[string]any{
		"hostname": "worker-art",
	}, workerHeaders("worker-art"))
	var lr struct {
		Lease model.NodeLease `json:"lease"`
	}
	_ = json.NewDecoder(leaseResp.Body).Decode(&lr)
	leaseResp.Body.Close()

	// Dispatch task with CompletionSpec.
	createResp := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"worker-art"},
		"action":   map[string]any{"type": "export_video"},
		"completion_spec": map[string]any{
			"watch_dir":        "/var/lib/cgc/downloads",
			"glob":             "*.mp4",
			"exclude_suffix":   []string{".crdownload", ".part"},
			"stable_window_ms": 3000,
			"timeout_sec":      120,
		},
	}, operatorHeaders())
	var cr struct {
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&cr)
	createResp.Body.Close()
	taskID := cr.Tasks[0].ID

	// Worker transitions to running, uploads WebP frame, requests artifact grant, uploads artifact, completes.
	h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+taskID+"/progress", map[string]any{
		"fence_token": lr.Lease.FenceToken,
		"state":       model.TaskRunning,
	}, workerHeaders("worker-art")).Body.Close()

	webpBytes := []byte("RIFF\x10\x00\x00\x00WEBPVP8 fakeframe")
	frameHeaders := workerHeaders("worker-art")
	frameHeaders["Content-Type"] = "image/webp"
	frResp := h.doReq(t, http.MethodPut, "/api/v1/worker/nodes/worker-art/frame", webpBytes, frameHeaders)
	frResp.Body.Close()
	if frResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 frame upload, got %d", frResp.StatusCode)
	}

	grantResp := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+taskID+"/artifact-grant", map[string]any{
		"filename":    "output-01.mp4",
		"fence_token": lr.Lease.FenceToken,
	}, workerHeaders("worker-art"))
	var grant struct {
		UploadURL string `json:"upload_url"`
	}
	_ = json.NewDecoder(grantResp.Body).Decode(&grant)
	grantResp.Body.Close()
	if grantResp.StatusCode != http.StatusOK || grant.UploadURL == "" {
		t.Fatalf("expected 200 artifact grant, got %d", grantResp.StatusCode)
	}

	artifactPayload := []byte("fake-mp4-binary-payload-1234567890")
	putHeaders := workerHeaders("worker-art")
	putHeaders["Content-Type"] = "application/octet-stream"
	upResp := h.doReq(t, http.MethodPut, grant.UploadURL, artifactPayload, putHeaders)
	upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 artifact upload, got %d", upResp.StatusCode)
	}

	h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+taskID+"/result", map[string]any{
		"fence_token": lr.Lease.FenceToken,
		"state":       model.TaskCompleted,
		"result":      map[string]any{"artifact": "output-01.mp4"},
	}, workerHeaders("worker-art")).Body.Close()

	// Operator reconnects later and fetches task + artifact + frame.
	getTaskResp := h.doReq(t, http.MethodGet, "/api/v1/tasks/"+taskID, nil, operatorHeaders())
	defer getTaskResp.Body.Close()
	var tr struct {
		Task      model.FleetTask      `json:"task"`
		Artifacts []model.TaskArtifact `json:"artifacts"`
	}
	_ = json.NewDecoder(getTaskResp.Body).Decode(&tr)
	if tr.Task.State != model.TaskCompleted || len(tr.Artifacts) != 1 || tr.Artifacts[0].Filename != "output-01.mp4" {
		t.Fatalf("unexpected task/artifact state: %+v / %+v", tr.Task.State, tr.Artifacts)
	}
	if _, err := os.Stat(filepath.Join(h.artDir, taskID, "output-01.mp4")); err != nil {
		t.Fatalf("expected artifact file persisted on disk: %v", err)
	}

	getFrameResp := h.doReq(t, http.MethodGet, "/api/v1/nodes/worker-art/frame", nil, operatorHeaders())
	defer getFrameResp.Body.Close()
	gotFrame, _ := io.ReadAll(getFrameResp.Body)
	if getFrameResp.StatusCode != http.StatusOK || !bytes.Equal(gotFrame, webpBytes) {
		t.Fatalf("expected exact WebP frame bytes, got status %d len %d", getFrameResp.StatusCode, len(gotFrame))
	}
}

// 7. Lease expiration marks node offline and fails in-flight tasks.
func TestLeaseExpirationFailsInFlightTasks(t *testing.T) {
	h := newHarness(t, 8)
	_, unreg := h.hub.Register("expiring-node")
	defer unreg()

	h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/expiring-node/lease", map[string]any{
		"hostname":           "expiring-node",
		"lease_duration_sec": 1,
	}, workerHeaders("expiring-node")).Body.Close()

	crResp := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"expiring-node"},
		"action":   map[string]any{"type": "long_task"},
	}, operatorHeaders())
	var cr struct {
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(crResp.Body).Decode(&cr)
	crResp.Body.Close()
	taskID := cr.Tasks[0].ID

	offline, err := h.store.SweepExpiredLeases(context.Background(), time.Now().UTC().Add(2*time.Minute))
	if err != nil {
		t.Fatalf("sweep failed: %v", err)
	}
	if len(offline) != 1 || offline[0] != "expiring-node" {
		t.Fatalf("expected expiring-node offline, got %v", offline)
	}

	node, _ := h.store.GetNode(context.Background(), "expiring-node")
	if node.Status != model.NodeStatusOffline {
		t.Fatalf("expected node offline, got %s", node.Status)
	}
	task, _ := h.store.GetTask(context.Background(), taskID)
	if task.State != model.TaskFailed {
		t.Fatalf("expected in-flight task failed after lease expiry, got %s", task.State)
	}
}

// 8. Per-node path-jail validation rejects traversal & sensitive dirs, accepts valid jailed paths.
func TestPerNodePathJailValidation(t *testing.T) {
	h := newHarness(t, 8)
	_, _ = h.store.UpsertNode(context.Background(), model.Node{ID: "cfg-node", Hostname: "cfg-node", Role: model.NodeRoleWorker, Status: model.NodeStatusOnline})

	badPaths := []string{"/etc/passwd", "/var/lib/cgc/../../etc/shadow", "/home/alice/.ssh/keys"}
	for _, p := range badPaths {
		resp := h.doReq(t, http.MethodPut, "/api/v1/nodes/cfg-node/config", map[string]any{
			"chrome_profile_dir": p,
		}, operatorHeaders())
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 INVALID_PATH for %q, got %d", p, resp.StatusCode)
		}
	}

	goodProfile := "/var/lib/cgc/profiles/node-1"
	goodDownload := "/var/lib/cgc/downloads/node-1"
	resp := h.doReq(t, http.MethodPut, "/api/v1/nodes/cfg-node/config", map[string]any{
		"chrome_profile_dir":  goodProfile,
		"chrome_download_dir": goodDownload,
	}, operatorHeaders())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid jailed paths, got %d", resp.StatusCode)
	}
	var updated model.Node
	_ = json.NewDecoder(resp.Body).Decode(&updated)
	if updated.ChromeProfileDir != goodProfile || updated.ChromeDownloadDir != goodDownload {
		t.Fatalf("unexpected updated config: %+v", updated)
	}
}

// 9. Standalone Streamable HTTP MCP endpoint (/mcp) JSON-RPC 2.0 flow.
func TestStreamableHTTPMCP(t *testing.T) {
	h := newHarness(t, 8)
	_, _ = h.store.UpsertNode(context.Background(), model.Node{ID: "mcp-node", Hostname: "mcp-node", Role: model.NodeRoleWorker, Status: model.NodeStatusOnline})

	initResp := h.doReq(t, http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
	}, operatorHeaders())
	defer initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 MCP initialize, got %d", initResp.StatusCode)
	}

	listResp := h.doReq(t, http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/list",
	}, operatorHeaders())
	defer listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 MCP tools/list, got %d", listResp.StatusCode)
	}

	callResp := h.doReq(t, http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "fleet_list_nodes",
			"arguments": map[string]any{},
		},
	}, operatorHeaders())
	defer callResp.Body.Close()
	if callResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 MCP tools/call, got %d", callResp.StatusCode)
	}
	var rpc struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	_ = json.NewDecoder(callResp.Body).Decode(&rpc)
	if rpc.Result.IsError || len(rpc.Result.Content) == 0 || !bytes.Contains([]byte(rpc.Result.Content[0].Text), []byte("mcp-node")) {
		t.Fatalf("unexpected MCP tools/call result: %+v", rpc.Result)
	}
}

// 10. Protocol version mismatch returns 426 Upgrade Required.
func TestProtocolVersionMismatchReturns426(t *testing.T) {
	h := newHarness(t, 8)
	headers := operatorHeaders()
	headers[api.HeaderProtocolVersion] = "2"

	resp := h.doReq(t, http.MethodGet, "/api/v1/nodes", nil, headers)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 Upgrade Required for protocol version 2, got %d", resp.StatusCode)
	}
}
