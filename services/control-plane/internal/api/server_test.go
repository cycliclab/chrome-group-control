package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/api"
	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/store"
)

type testHarness struct {
	store  *store.MemoryStore
	server *httptest.Server
	artDir string
}

func newHarness(t *testing.T) *testHarness {
	t.Helper()
	artDir := t.TempDir()
	st := store.NewMemoryStore()
	srv := api.NewServer(st, api.Config{
		OperatorToken:       "test-operator-secret",
		ArtifactSecret:      []byte("unit-test-hmac-secret-32-bytes!!"),
		ArtifactDir:         artDir,
		AllowDevAuthHeaders: true,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &testHarness{
		store:  st,
		server: ts,
		artDir: artDir,
	}
}

func (h *testHarness) doReq(t *testing.T, method, path string, body any, headers map[string]string) *http.Response {
	t.Helper()
	var reader io.Reader
	switch v := body.(type) {
	case nil:
	case io.Reader:
		reader = v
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
		if k == api.HeaderProtocolVersion && v == "" {
			req.Header.Del(api.HeaderProtocolVersion)
			continue
		}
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
	h := newHarness(t)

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

	// Operator dispatches single-node task (queued for Lease Pull).
	createResp := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"node-1"},
		"action":   map[string]any{"type": "navigate", "url": "https://example.com"},
	}, operatorHeaders())
	defer createResp.Body.Close()
	if createResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", createResp.StatusCode)
	}

	// Worker polls lease endpoint to claim queued task (queued -> dispatched).
	pollResp := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/node-1/lease", map[string]any{
		"hostname":           "chrome-1",
		"holder_id":          "node-1-proc-2",
		"lease_duration_sec": 30,
	}, workerHeaders("node-1"))
	defer pollResp.Body.Close()
	if pollResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 lease poll, got %d", pollResp.StatusCode)
	}
	var pollBody struct {
		Lease model.NodeLease   `json:"lease"`
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(pollResp.Body).Decode(&pollBody)
	if len(pollBody.Tasks) != 1 || pollBody.Tasks[0].State != model.TaskDispatched {
		t.Fatalf("expected 1 dispatched task from lease pull, got %+v", pollBody.Tasks)
	}
	taskID := pollBody.Tasks[0].ID

	// Stale fence_token MUST be rejected with 409 Conflict.
	staleResp := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+taskID+"/progress", map[string]any{
		"fence_token": staleFence,
		"state":       model.TaskRunning,
	}, workerHeaders("node-1"))
	defer staleResp.Body.Close()
	if staleResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for stale fence_token, got %d", staleResp.StatusCode)
	}

	// Valid forward transitions: dispatched -> running -> verifying -> completed.
	for _, st := range []model.TaskState{model.TaskRunning, model.TaskVerifying} {
		r := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+taskID+"/progress", map[string]any{
			"fence_token": currentFence,
			"state":       st,
		}, workerHeaders("node-1"))
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for transition to %s, got %d", st, r.StatusCode)
		}
	}

	doneResp := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+taskID+"/result", map[string]any{
		"fence_token": currentFence,
		"state":       model.TaskCompleted,
		"result":      map[string]any{"ok": true},
	}, workerHeaders("node-1"))
	doneResp.Body.Close()
	if doneResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for completed, got %d", doneResp.StatusCode)
	}

	// Backward / post-terminal transition MUST be rejected with 409 Conflict.
	regressResp := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+taskID+"/progress", map[string]any{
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
	h := newHarness(t)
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
	h := newHarness(t)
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

// 4. 50-node Lease Pull isolation: 1 stalled node (never polls) must NOT block 49 healthy nodes.
func TestFiftyNodeBackpressureIsolation(t *testing.T) {
	h := newHarness(t)
	const totalNodes = 50
	nodeIDs := make([]string, 0, totalNodes)

	for i := 0; i < totalNodes; i++ {
		id := fmt.Sprintf("node-%02d", i)
		nodeIDs = append(nodeIDs, id)
		_, _ = h.store.UpsertNode(context.Background(), model.Node{ID: id, Hostname: id, Role: model.NodeRoleWorker, Status: model.NodeStatusOnline})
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
		Tasks           []model.FleetTask `json:"tasks"`
		DispatchResults []struct {
			NodeID         string `json:"node_id"`
			DispatchStatus string `json:"dispatch_status"`
		} `json:"dispatch_results"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)

	queuedCount := 0
	var stalledTaskID string
	for _, r := range body.DispatchResults {
		if r.DispatchStatus == "queued" {
			queuedCount++
		}
	}
	for _, task := range body.Tasks {
		if task.NodeID == "node-00" {
			stalledTaskID = task.ID
		}
	}
	if queuedCount != totalNodes || stalledTaskID == "" {
		t.Fatalf("expected %d queued dispatch results, got %d", totalNodes, queuedCount)
	}

	// Only the 49 healthy nodes poll their lease endpoint concurrently; node-00 stays stalled.
	var wg sync.WaitGroup
	claimed := make([]int, totalNodes)
	for i := 1; i < totalNodes; i++ {
		idx := i
		id := nodeIDs[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/"+id+"/lease", map[string]any{
				"hostname":           id,
				"holder_id":          id + "-proc",
				"lease_duration_sec": 30,
			}, workerHeaders(id))
			defer r.Body.Close()
			if r.StatusCode != http.StatusOK {
				return
			}
			var lr struct {
				Tasks []model.FleetTask `json:"tasks"`
			}
			_ = json.NewDecoder(r.Body).Decode(&lr)
			if len(lr.Tasks) == 1 && lr.Tasks[0].State == model.TaskDispatched {
				claimed[idx] = 1
			}
		}()
	}
	wg.Wait()

	for i := 1; i < totalNodes; i++ {
		if claimed[i] != 1 {
			t.Fatalf("healthy node %s did not claim queued task via lease pull", nodeIDs[i])
		}
	}
	stalledTask, err := h.store.GetTask(context.Background(), stalledTaskID)
	if err != nil || stalledTask.State != model.TaskQueued {
		t.Fatalf("expected stalled node-00 task to remain queued, got state=%s err=%v", stalledTask.State, err)
	}
}

// 5. Controller-Local dual-role execution participation and toggle via settings.
func TestControllerLocalDualRole(t *testing.T) {
	h := newHarness(t)
	_, err := h.store.UpsertNode(context.Background(), model.Node{
		ID:       "controller-local-1",
		Hostname: "controller-host",
		Role:     model.NodeRoleControllerLocal,
		Status:   model.NodeStatusOnline,
	})
	if err != nil {
		t.Fatalf("seed controller-local node: %v", err)
	}
	resp := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/controller-local-1/lease", map[string]any{
		"hostname": "controller-host",
	}, workerHeaders("controller-local-1"))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 lease for controller-local, got %d", resp.StatusCode)
	}
	persisted, err := h.store.GetNode(context.Background(), "controller-local-1")
	if err != nil || persisted.Role != model.NodeRoleControllerLocal {
		t.Fatalf("expected lease renewal to preserve controller-local role, got %+v err=%v", persisted, err)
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
	h := newHarness(t)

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

	// Worker claims task via Lease Pull (queued -> dispatched) before transitioning to running.
	claimResp := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/worker-art/lease", map[string]any{
		"hostname": "worker-art",
	}, workerHeaders("worker-art"))
	var claimBody struct {
		Lease model.NodeLease   `json:"lease"`
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(claimResp.Body).Decode(&claimBody)
	claimResp.Body.Close()
	if len(claimBody.Tasks) != 1 || claimBody.Tasks[0].ID != taskID {
		t.Fatalf("expected worker-art to claim task %s, got %+v", taskID, claimBody.Tasks)
	}

	// Worker transitions to running, uploads WebP frame, requests artifact grant, uploads artifact, completes.
	h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+taskID+"/progress", map[string]any{
		"fence_token": claimBody.Lease.FenceToken,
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
		"fence_token": claimBody.Lease.FenceToken,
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
		"fence_token": claimBody.Lease.FenceToken,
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
	h := newHarness(t)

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
	h := newHarness(t)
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
	h := newHarness(t)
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
	h := newHarness(t)
	headers := operatorHeaders()
	headers[api.HeaderProtocolVersion] = "2"

	resp := h.doReq(t, http.MethodGet, "/api/v1/nodes", nil, headers)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 Upgrade Required for protocol version 2, got %d", resp.StatusCode)
	}
}

// 11. Missing X-CGC-Protocol-Version returns 400 on REST and /mcp, exempting only /healthz and /metrics.
func TestProtocolVersionMissingReturns400AndExemptsHealthzMetrics(t *testing.T) {
	h := newHarness(t)

	noProtoOp := operatorHeaders()
	noProtoOp[api.HeaderProtocolVersion] = ""

	restResp := h.doReq(t, http.MethodGet, "/api/v1/nodes", nil, noProtoOp)
	var restErr struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(restResp.Body).Decode(&restErr)
	restResp.Body.Close()
	if restResp.StatusCode != http.StatusBadRequest || restErr.Error != "PROTOCOL_VERSION_MISSING" {
		t.Fatalf("expected 400 PROTOCOL_VERSION_MISSING on /api/v1/nodes, got %d %+v", restResp.StatusCode, restErr)
	}

	mcpResp := h.doReq(t, http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
	}, noProtoOp)
	var mcpErr struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(mcpResp.Body).Decode(&mcpErr)
	mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusBadRequest || mcpErr.Error != "PROTOCOL_VERSION_MISSING" {
		t.Fatalf("expected 400 PROTOCOL_VERSION_MISSING on /mcp, got %d %+v", mcpResp.StatusCode, mcpErr)
	}

	for _, exemptPath := range []string{"/healthz", "/metrics"} {
		r := h.doReq(t, http.MethodGet, exemptPath, nil, map[string]string{api.HeaderProtocolVersion: ""})
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on exempt path %s without protocol header, got %d", exemptPath, r.StatusCode)
		}
	}
}

// 12. FleetSettings validation rejects out-of-range timeouts and unsafe root prefixes, and all audit entries use ALLOWED/DENIED.
func TestFleetSettingsValidationAndAuditCasing(t *testing.T) {
	h := newHarness(t)

	invalidPayloads := []struct {
		name string
		body model.FleetSettings
	}{
		{
			name: "zero timeout",
			body: model.FleetSettings{DefaultTaskTimeoutSec: 0, AllowedRootPrefixes: []string{"/var/lib/cgc"}},
		},
		{
			name: "timeout below minimum",
			body: model.FleetSettings{DefaultTaskTimeoutSec: 4, AllowedRootPrefixes: []string{"/var/lib/cgc"}},
		},
		{
			name: "timeout above maximum",
			body: model.FleetSettings{DefaultTaskTimeoutSec: 3601, AllowedRootPrefixes: []string{"/var/lib/cgc"}},
		},
		{
			name: "empty root prefixes",
			body: model.FleetSettings{DefaultTaskTimeoutSec: 60, AllowedRootPrefixes: []string{}},
		},
		{
			name: "root slash prefix",
			body: model.FleetSettings{DefaultTaskTimeoutSec: 60, AllowedRootPrefixes: []string{"/"}},
		},
		{
			name: "sensitive /etc prefix",
			body: model.FleetSettings{DefaultTaskTimeoutSec: 60, AllowedRootPrefixes: []string{"/etc"}},
		},
		{
			name: "relative prefix",
			body: model.FleetSettings{DefaultTaskTimeoutSec: 60, AllowedRootPrefixes: []string{"var/lib/cgc"}},
		},
		{
			name: "traversal prefix",
			body: model.FleetSettings{DefaultTaskTimeoutSec: 60, AllowedRootPrefixes: []string{"/var/lib/cgc/.."}},
		},
		{
			name: "ssh prefix",
			body: model.FleetSettings{DefaultTaskTimeoutSec: 60, AllowedRootPrefixes: []string{"/home/user/.ssh"}},
		},
	}

	for _, tc := range invalidPayloads {
		resp := h.doReq(t, http.MethodPut, "/api/v1/settings", tc.body, operatorHeaders())
		var errBody struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || errBody.Error != "INVALID_SETTINGS" {
			t.Fatalf("%s: expected 400 INVALID_SETTINGS, got %d %+v", tc.name, resp.StatusCode, errBody)
		}
	}

	validResp := h.doReq(t, http.MethodPut, "/api/v1/settings", model.FleetSettings{
		ControllerLocalEnabled: true,
		DefaultTaskTimeoutSec:  300,
		AllowedRootPrefixes:    []string{"/var/lib/cgc", "/home/chrome"},
	}, operatorHeaders())
	validResp.Body.Close()
	if validResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid settings, got %d", validResp.StatusCode)
	}

	// Trigger store-level audit entries too (path jail denial + valid config + lease expiry) to verify casing parity.
	_, _ = h.store.UpsertNode(context.Background(), model.Node{ID: "audit-node", Hostname: "audit-node", Role: model.NodeRoleWorker, Status: model.NodeStatusOnline})
	badPath := "/etc/shadow"
	_, _ = h.store.UpdateNodeConfig(context.Background(), "audit-node", model.NodeConfigUpdate{ChromeProfileDir: &badPath})
	goodPath := "/var/lib/cgc/profiles/audit"
	_, _ = h.store.UpdateNodeConfig(context.Background(), "audit-node", model.NodeConfigUpdate{ChromeProfileDir: &goodPath})
	_, _ = h.store.RenewLease(context.Background(), "audit-node", "holder-1", 1)
	_, _ = h.store.SweepExpiredLeases(context.Background(), time.Now().UTC().Add(time.Minute))

	logs, err := h.store.ListAuditLogs(context.Background(), 200)
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	if len(logs) < len(invalidPayloads)+3 {
		t.Fatalf("expected at least %d audit entries, got %d", len(invalidPayloads)+3, len(logs))
	}
	for _, entry := range logs {
		if entry.Decision != "ALLOWED" && entry.Decision != "DENIED" {
			t.Fatalf("audit entry %d (%s) has non-canonical decision %q", entry.ID, entry.Action, entry.Decision)
		}
	}
}

// 13. S1: Worker role escalation is rejected (403 + DENIED audit) and UpsertNode preserves directories & role.
func TestWorkerRoleEscalationRejectedAndUpsertPreservesNodeDirs(t *testing.T) {
	h := newHarness(t)
	_, err := h.store.UpsertNode(context.Background(), model.Node{
		ID:                "worker-esc",
		Hostname:          "worker-esc",
		Role:              model.NodeRoleWorker,
		Status:            model.NodeStatusOnline,
		ChromeProfileDir:  "/var/lib/cgc/profiles/worker-esc",
		ChromeDownloadDir: "/var/lib/cgc/downloads/worker-esc",
	})
	if err != nil {
		t.Fatalf("seed worker-esc: %v", err)
	}

	// Attempt privilege escalation to controller-local via lease request.
	escResp := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/worker-esc/lease", map[string]any{
		"hostname": "worker-esc",
		"role":     model.NodeRoleControllerLocal,
	}, workerHeaders("worker-esc"))
	var escErr struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(escResp.Body).Decode(&escErr)
	escResp.Body.Close()
	if escResp.StatusCode != http.StatusForbidden || escErr.Error != "PERMISSION_DENIED" {
		t.Fatalf("expected 403 PERMISSION_DENIED on role escalation, got %d %+v", escResp.StatusCode, escErr)
	}

	// Legitimate lease renewal must preserve existing chrome_profile_dir and chrome_download_dir.
	okResp := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/worker-esc/lease", map[string]any{
		"hostname": "worker-esc",
		"role":     model.NodeRoleWorker,
	}, workerHeaders("worker-esc"))
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for normal worker lease, got %d", okResp.StatusCode)
	}
	node, err := h.store.GetNode(context.Background(), "worker-esc")
	if err != nil {
		t.Fatalf("get node: %v", err)
	}
	if node.ChromeProfileDir != "/var/lib/cgc/profiles/worker-esc" || node.ChromeDownloadDir != "/var/lib/cgc/downloads/worker-esc" {
		t.Fatalf("expected UpsertNode to preserve node dirs, got profile=%q download=%q", node.ChromeProfileDir, node.ChromeDownloadDir)
	}

	logs, _ := h.store.ListAuditLogs(context.Background(), 20)
	foundDenied := false
	for _, l := range logs {
		if l.Action == "worker_renew_lease" && l.TargetID == "worker-esc" && l.Decision == "DENIED" {
			foundDenied = true
			break
		}
	}
	if !foundDenied {
		t.Fatalf("expected DENIED audit log for worker role escalation")
	}
}

// 14. S1: Dual-table strict equality fencing rejects both forged high and stale low tokens with 409.
func TestDualTableStrictFencingRejectsForgedHighAndStaleTokens(t *testing.T) {
	h := newHarness(t)

	// Lease #1
	l1 := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/fence-node/lease", map[string]any{
		"hostname":  "fence-node",
		"holder_id": "holder-1",
	}, workerHeaders("fence-node"))
	var lr1 struct {
		Lease model.NodeLease `json:"lease"`
	}
	_ = json.NewDecoder(l1.Body).Decode(&lr1)
	l1.Body.Close()

	// Create and claim task at fence1.
	cr := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"fence-node"},
		"action":   map[string]any{"type": "click"},
	}, operatorHeaders())
	cr.Body.Close()

	claim := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/fence-node/lease", map[string]any{
		"hostname":  "fence-node",
		"holder_id": "holder-1",
	}, workerHeaders("fence-node"))
	var cb struct {
		Lease model.NodeLease   `json:"lease"`
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(claim.Body).Decode(&cb)
	claim.Body.Close()
	if len(cb.Tasks) != 1 {
		t.Fatalf("expected 1 claimed task, got %d", len(cb.Tasks))
	}
	taskID := cb.Tasks[0].ID
	curFence := cb.Lease.FenceToken

	// Forged high fence_token (curFence + 999) MUST return 409 on progress, result, and artifact-grant.
	for _, tc := range []struct {
		name string
		path string
		body map[string]any
	}{
		{"progress forged high", "/api/v1/worker/tasks/" + taskID + "/progress", map[string]any{"fence_token": curFence + 999, "state": model.TaskRunning}},
		{"result forged high", "/api/v1/worker/tasks/" + taskID + "/result", map[string]any{"fence_token": curFence + 999, "state": model.TaskCompleted}},
		{"artifact-grant forged high", "/api/v1/worker/tasks/" + taskID + "/artifact-grant", map[string]any{"fence_token": curFence + 999, "filename": "out.bin"}},
		{"artifact-grant stale low", "/api/v1/worker/tasks/" + taskID + "/artifact-grant", map[string]any{"fence_token": curFence - 1, "filename": "out.bin"}},
	} {
		r := h.doReq(t, http.MethodPost, tc.path, tc.body, workerHeaders("fence-node"))
		r.Body.Close()
		if r.StatusCode != http.StatusConflict {
			t.Fatalf("%s: expected 409 STALE_FENCE_TOKEN, got %d", tc.name, r.StatusCode)
		}
	}

	// Obtain valid artifact grant at curFence, then advance node lease (holder-2) before uploading -> upload MUST return 409.
	grantResp := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+taskID+"/artifact-grant", map[string]any{
		"fence_token": curFence,
		"filename":    "stale-upload.bin",
	}, workerHeaders("fence-node"))
	var grant struct {
		UploadURL string `json:"upload_url"`
	}
	_ = json.NewDecoder(grantResp.Body).Decode(&grant)
	grantResp.Body.Close()
	if grantResp.StatusCode != http.StatusOK || grant.UploadURL == "" {
		t.Fatalf("expected valid grant at curFence, got %d", grantResp.StatusCode)
	}

	// New holder advances node.fence_token -> old grant URL must now fail with 409 on upload.
	l2 := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/fence-node/lease", map[string]any{
		"hostname":  "fence-node",
		"holder_id": "holder-2",
	}, workerHeaders("fence-node"))
	l2.Body.Close()

	putHdrs := workerHeaders("fence-node")
	putHdrs["Content-Type"] = "application/octet-stream"
	upResp := h.doReq(t, http.MethodPut, grant.UploadURL, []byte("payload"), putHdrs)
	upResp.Body.Close()
	if upResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 STALE_FENCE_TOKEN on artifact upload after lease advance, got %d", upResp.StatusCode)
	}
}

// 15. S1: GET /api/v1/tasks cursor pagination + filters + invalid query 400 + MCP update_node_config audit.
func TestListTasksCursorPaginationAndMCPConfigAudit(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	_, _ = h.store.UpsertNode(ctx, model.Node{ID: "n-list-1", Hostname: "n1", Role: model.NodeRoleWorker, Status: model.NodeStatusOnline})
	_, _ = h.store.UpsertNode(ctx, model.Node{ID: "n-list-2", Hostname: "n2", Role: model.NodeRoleWorker, Status: model.NodeStatusOnline})

	baseTime := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		nodeID := "n-list-1"
		if i%2 == 1 {
			nodeID = "n-list-2"
		}
		_, err := h.store.CreateTask(ctx, model.FleetTask{
			ID:        fmt.Sprintf("task_%02d", i),
			NodeID:    nodeID,
			Action:    json.RawMessage(`{"type":"noop"}`),
			CreatedBy: "op-alice",
			CreatedAt: baseTime.Add(time.Duration(i) * time.Second),
		})
		if err != nil {
			t.Fatalf("seed task %d: %v", i, err)
		}
	}

	// Page 1 (limit=2) -> task_04, task_03 + next_cursor
	p1 := h.doReq(t, http.MethodGet, "/api/v1/tasks?limit=2", nil, operatorHeaders())
	var b1 struct {
		Tasks      []model.FleetTask `json:"tasks"`
		NextCursor string            `json:"next_cursor"`
	}
	_ = json.NewDecoder(p1.Body).Decode(&b1)
	p1.Body.Close()
	if p1.StatusCode != http.StatusOK || len(b1.Tasks) != 2 || b1.Tasks[0].ID != "task_04" || b1.Tasks[1].ID != "task_03" || b1.NextCursor == "" {
		t.Fatalf("unexpected page 1: status=%d tasks=%+v cursor=%q", p1.StatusCode, b1.Tasks, b1.NextCursor)
	}

	// Page 2 using before cursor -> task_02, task_01
	p2 := h.doReq(t, http.MethodGet, "/api/v1/tasks?limit=2&before="+b1.NextCursor, nil, operatorHeaders())
	var b2 struct {
		Tasks      []model.FleetTask `json:"tasks"`
		NextCursor string            `json:"next_cursor"`
	}
	_ = json.NewDecoder(p2.Body).Decode(&b2)
	p2.Body.Close()
	if p2.StatusCode != http.StatusOK || len(b2.Tasks) != 2 || b2.Tasks[0].ID != "task_02" || b2.Tasks[1].ID != "task_01" || b2.NextCursor == "" {
		t.Fatalf("unexpected page 2: status=%d tasks=%+v cursor=%q", p2.StatusCode, b2.Tasks, b2.NextCursor)
	}

	// Page 3 -> task_00, empty next_cursor
	p3 := h.doReq(t, http.MethodGet, "/api/v1/tasks?limit=2&before="+b2.NextCursor, nil, operatorHeaders())
	var b3 struct {
		Tasks      []model.FleetTask `json:"tasks"`
		NextCursor string            `json:"next_cursor"`
	}
	_ = json.NewDecoder(p3.Body).Decode(&b3)
	p3.Body.Close()
	if p3.StatusCode != http.StatusOK || len(b3.Tasks) != 1 || b3.Tasks[0].ID != "task_00" || b3.NextCursor != "" {
		t.Fatalf("unexpected page 3: status=%d tasks=%+v cursor=%q", p3.StatusCode, b3.Tasks, b3.NextCursor)
	}

	// Filter by node_id=n-list-2 -> 2 tasks
	fResp := h.doReq(t, http.MethodGet, "/api/v1/tasks?node_id=n-list-2&state=queued", nil, operatorHeaders())
	var fb struct {
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(fResp.Body).Decode(&fb)
	fResp.Body.Close()
	if fResp.StatusCode != http.StatusOK || len(fb.Tasks) != 2 {
		t.Fatalf("expected 2 filtered tasks for n-list-2, got status=%d len=%d", fResp.StatusCode, len(fb.Tasks))
	}

	// Invalid query params -> 400 INVALID_QUERY
	for _, badPath := range []string{"/api/v1/tasks?state=bogus", "/api/v1/tasks?limit=0", "/api/v1/tasks?limit=201", "/api/v1/tasks?before=!!!bad"} {
		r := h.doReq(t, http.MethodGet, badPath, nil, operatorHeaders())
		r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 INVALID_QUERY for %s, got %d", badPath, r.StatusCode)
		}
	}

	// MCP fleet_update_node_config must record ALLOWED and DENIED audit entries.
	mcpBad := h.doReq(t, http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/call",
		"params": map[string]any{
			"name":      "fleet_update_node_config",
			"arguments": map[string]any{"node_id": "n-list-1", "chrome_profile_dir": "/etc/passwd"},
		},
	}, operatorHeaders())
	mcpBad.Body.Close()
	mcpGood := h.doReq(t, http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 11, "method": "tools/call",
		"params": map[string]any{
			"name":      "fleet_update_node_config",
			"arguments": map[string]any{"node_id": "n-list-1", "chrome_profile_dir": "/var/lib/cgc/profiles/n-list-1"},
		},
	}, operatorHeaders())
	mcpGood.Body.Close()

	logs, _ := h.store.ListAuditLogs(ctx, 50)
	var mcpAllow, mcpDeny bool
	for _, l := range logs {
		if l.Action == "update_node_config" && l.TargetID == "n-list-1" && bytes.Contains(l.Detail, []byte(`"source":"mcp"`)) {
			if l.Decision == "ALLOWED" {
				mcpAllow = true
			}
			if l.Decision == "DENIED" {
				mcpDeny = true
			}
		}
	}
	if !mcpAllow || !mcpDeny {
		t.Fatalf("expected both ALLOWED and DENIED MCP audit entries, got allow=%v deny=%v", mcpAllow, mcpDeny)
	}
}

// 16. S1: max_claim=0 renews lease without claiming queued tasks; max_claim=N caps claimed batch.
func TestLeaseMaxClaimZeroBackpressure(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	_, _ = h.store.UpsertNode(ctx, model.Node{ID: "bp-node", Hostname: "bp-node", Role: model.NodeRoleWorker, Status: model.NodeStatusOnline})

	for i := 0; i < 3; i++ {
		_, _ = h.store.CreateTask(ctx, model.FleetTask{
			NodeID:    "bp-node",
			Action:    json.RawMessage(`{"type":"noop"}`),
			CreatedBy: "op-alice",
		})
	}

	// max_claim=0 must renew lease without claiming any tasks.
	r0 := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/bp-node/lease", map[string]any{
		"hostname":  "bp-node",
		"holder_id": "bp-holder",
		"max_claim": 0,
	}, workerHeaders("bp-node"))
	var b0 struct {
		Lease model.NodeLease   `json:"lease"`
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(r0.Body).Decode(&b0)
	r0.Body.Close()
	if r0.StatusCode != http.StatusOK || b0.Lease.FenceToken < 1 || len(b0.Tasks) != 0 {
		t.Fatalf("expected 0 tasks when max_claim=0, got status=%d tasks=%d", r0.StatusCode, len(b0.Tasks))
	}

	// max_claim=2 claims exactly 2 tasks, leaving 1 queued.
	r2 := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/bp-node/lease", map[string]any{
		"hostname":  "bp-node",
		"holder_id": "bp-holder",
		"max_claim": 2,
	}, workerHeaders("bp-node"))
	var b2 struct {
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(r2.Body).Decode(&b2)
	r2.Body.Close()
	if r2.StatusCode != http.StatusOK || len(b2.Tasks) != 2 {
		t.Fatalf("expected 2 claimed tasks when max_claim=2, got status=%d tasks=%d", r2.StatusCode, len(b2.Tasks))
	}
}

// 16. S2: Worker lease renewal returns effective node_config (profile/download dirs + allowed_root_prefixes).
func TestWorkerLeaseReturnsNodeConfig(t *testing.T) {
	h := newHarness(t)

	// Initial lease returns default allowed_root_prefixes and empty dir keys present in JSON.
	resp1 := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/node-cfg-1/lease", map[string]any{
		"hostname": "node-cfg-1",
	}, workerHeaders("node-cfg-1"))
	if resp1.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp1.Body)
		resp1.Body.Close()
		t.Fatalf("expected 200 on initial lease, got %d: %s", resp1.StatusCode, string(raw))
	}
	var body1 struct {
		NodeConfig map[string]any `json:"node_config"`
	}
	if err := json.NewDecoder(resp1.Body).Decode(&body1); err != nil {
		resp1.Body.Close()
		t.Fatalf("decode lease 1: %v", err)
	}
	resp1.Body.Close()
	if _, ok := body1.NodeConfig["chrome_profile_dir"]; !ok {
		t.Fatalf("expected chrome_profile_dir key in node_config, got %+v", body1.NodeConfig)
	}
	if _, ok := body1.NodeConfig["chrome_download_dir"]; !ok {
		t.Fatalf("expected chrome_download_dir key in node_config, got %+v", body1.NodeConfig)
	}

	// Update fleet settings and node directories.
	sResp := h.doReq(t, http.MethodPut, "/api/v1/settings", model.FleetSettings{
		DefaultTaskTimeoutSec: 90,
		AllowedRootPrefixes:   []string{"/var/lib/cgc", "/srv/cgc"},
	}, operatorHeaders())
	sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on PUT /api/v1/settings, got %d", sResp.StatusCode)
	}

	cResp := h.doReq(t, http.MethodPut, "/api/v1/nodes/node-cfg-1/config", map[string]any{
		"chrome_profile_dir":  "/srv/cgc/profile-1",
		"chrome_download_dir": "/srv/cgc/dl-1",
	}, operatorHeaders())
	cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on PUT /api/v1/nodes/node-cfg-1/config, got %d", cResp.StatusCode)
	}

	// Renew lease and verify updated node_config is returned.
	resp2 := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/node-cfg-1/lease", map[string]any{
		"hostname": "node-cfg-1",
	}, workerHeaders("node-cfg-1"))
	var body2 struct {
		NodeConfig model.NodeConfig `json:"node_config"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&body2); err != nil {
		resp2.Body.Close()
		t.Fatalf("decode lease 2: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on renewed lease, got %d", resp2.StatusCode)
	}
	if body2.NodeConfig.ChromeProfileDir != "/srv/cgc/profile-1" || body2.NodeConfig.ChromeDownloadDir != "/srv/cgc/dl-1" {
		t.Fatalf("unexpected dirs in node_config: %+v", body2.NodeConfig)
	}
	if len(body2.NodeConfig.AllowedRootPrefixes) != 2 || body2.NodeConfig.AllowedRootPrefixes[0] != "/var/lib/cgc" || body2.NodeConfig.AllowedRootPrefixes[1] != "/srv/cgc" {
		t.Fatalf("unexpected allowed_root_prefixes in node_config: %+v", body2.NodeConfig.AllowedRootPrefixes)
	}
}

// 17. S3: Default fleet settings use default_task_timeout_sec = 120.
func TestDefaultFleetSettingsTaskTimeout120(t *testing.T) {
	h := newHarness(t)
	resp := h.doReq(t, http.MethodGet, "/api/v1/settings", nil, operatorHeaders())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/settings, got %d", resp.StatusCode)
	}
	var got model.FleetSettings
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if got.DefaultTaskTimeoutSec != 120 {
		t.Fatalf("expected default_task_timeout_sec == 120, got %d", got.DefaultTaskTimeoutSec)
	}
}

type zeroByteReader struct{}

func (zeroByteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

// 18. S4: Invalid taskID rejected with 400 INVALID_TASK_ID on artifact-grant and artifact-upload.
func TestArtifactInvalidTaskIDRejected400(t *testing.T) {
	h := newHarness(t)

	for _, badID := range []string{"..evil", "task..1", "bad%5Cid"} {
		gResp := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+badID+"/artifact-grant", map[string]any{
			"fence_token": 1,
			"filename":    "report.pdf",
		}, workerHeaders("node-a"))
		var gBody map[string]any
		_ = json.NewDecoder(gResp.Body).Decode(&gBody)
		gResp.Body.Close()
		if gResp.StatusCode != http.StatusBadRequest || gBody["error"] != "INVALID_TASK_ID" {
			t.Fatalf("grant badID=%q: expected 400 INVALID_TASK_ID, got status=%d body=%v", badID, gResp.StatusCode, gBody)
		}

		uResp := h.doReq(t, http.MethodPut, "/api/v1/worker/tasks/"+badID+"/artifacts/report.pdf?exp=9999999999&fence=1&sig=deadbeef", []byte("x"), workerHeaders("node-a"))
		var uBody map[string]any
		_ = json.NewDecoder(uResp.Body).Decode(&uBody)
		uResp.Body.Close()
		if uResp.StatusCode != http.StatusBadRequest || uBody["error"] != "INVALID_TASK_ID" {
			t.Fatalf("upload badID=%q: expected 400 INVALID_TASK_ID, got status=%d body=%v", badID, uResp.StatusCode, uBody)
		}
	}
}

// 19. S4: Streaming artifact upload persists atomically with exact SHA-256 and leaves no .upload-* temp files.
func TestArtifactStreamingUploadSHA256AndPersistence(t *testing.T) {
	h := newHarness(t)

	l := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/stream-node/lease", map[string]any{
		"hostname":  "stream-node",
		"holder_id": "holder-1",
	}, workerHeaders("stream-node"))
	l.Body.Close()

	cr := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"stream-node"},
		"action":   map[string]any{"type": "click"},
	}, operatorHeaders())
	cr.Body.Close()

	claim := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/stream-node/lease", map[string]any{
		"hostname":  "stream-node",
		"holder_id": "holder-1",
	}, workerHeaders("stream-node"))
	var cb struct {
		Lease model.NodeLease   `json:"lease"`
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(claim.Body).Decode(&cb)
	claim.Body.Close()
	taskID := cb.Tasks[0].ID
	fence := cb.Lease.FenceToken

	grantResp := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+taskID+"/artifact-grant", map[string]any{
		"fence_token": fence,
		"filename":    "stream.bin",
	}, workerHeaders("stream-node"))
	var grant struct {
		UploadURL string `json:"upload_url"`
	}
	_ = json.NewDecoder(grantResp.Body).Decode(&grant)
	grantResp.Body.Close()

	payload := bytes.Repeat([]byte("cgc-stream-test-"), 8192)
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	putHdrs := workerHeaders("stream-node")
	putHdrs["Content-Type"] = "application/octet-stream"
	upResp := h.doReq(t, http.MethodPut, grant.UploadURL, payload, putHdrs)
	var saved model.TaskArtifact
	_ = json.NewDecoder(upResp.Body).Decode(&saved)
	upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d", upResp.StatusCode)
	}
	if saved.SHA256 != wantHex || saved.SizeBytes != int64(len(payload)) {
		t.Fatalf("unexpected artifact metadata: got sha=%s size=%d, want sha=%s size=%d", saved.SHA256, saved.SizeBytes, wantHex, len(payload))
	}

	diskPath := filepath.Join(h.artDir, taskID, "stream.bin")
	diskBytes, err := os.ReadFile(diskPath)
	if err != nil || !bytes.Equal(diskBytes, payload) {
		t.Fatalf("disk artifact mismatch: err=%v len=%d", err, len(diskBytes))
	}
	entries, err := os.ReadDir(filepath.Join(h.artDir, taskID))
	if err != nil || len(entries) != 1 || entries[0].Name() != "stream.bin" {
		t.Fatalf("expected only stream.bin in task dir (no temp residue), got %v (err=%v)", entries, err)
	}
}

// 20. S4: Streaming artifact upload exceeding 64 MiB returns 413 ARTIFACT_TOO_LARGE and cleans temp files.
func TestArtifactStreamingUploadExceedsLimitReturns413AndCleansTemp(t *testing.T) {
	h := newHarness(t)

	l := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/limit-node/lease", map[string]any{
		"hostname":  "limit-node",
		"holder_id": "holder-1",
	}, workerHeaders("limit-node"))
	l.Body.Close()

	cr := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"limit-node"},
		"action":   map[string]any{"type": "click"},
	}, operatorHeaders())
	cr.Body.Close()

	claim := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/limit-node/lease", map[string]any{
		"hostname":  "limit-node",
		"holder_id": "holder-1",
	}, workerHeaders("limit-node"))
	var cb struct {
		Lease model.NodeLease   `json:"lease"`
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(claim.Body).Decode(&cb)
	claim.Body.Close()
	taskID := cb.Tasks[0].ID
	fence := cb.Lease.FenceToken

	grantResp := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+taskID+"/artifact-grant", map[string]any{
		"fence_token": fence,
		"filename":    "too-big.bin",
	}, workerHeaders("limit-node"))
	var grant struct {
		UploadURL string `json:"upload_url"`
	}
	_ = json.NewDecoder(grantResp.Body).Decode(&grant)
	grantResp.Body.Close()

	putHdrs := workerHeaders("limit-node")
	putHdrs["Content-Type"] = "application/octet-stream"
	oversized := io.LimitReader(zeroByteReader{}, (64<<20)+1)
	upResp := h.doReq(t, http.MethodPut, grant.UploadURL, oversized, putHdrs)
	var errBody map[string]any
	_ = json.NewDecoder(upResp.Body).Decode(&errBody)
	upResp.Body.Close()
	if upResp.StatusCode != http.StatusRequestEntityTooLarge || errBody["error"] != "ARTIFACT_TOO_LARGE" {
		t.Fatalf("expected 413 ARTIFACT_TOO_LARGE, got status=%d body=%v", upResp.StatusCode, errBody)
	}

	entries, err := os.ReadDir(filepath.Join(h.artDir, taskID))
	if err != nil {
		t.Fatalf("readdir task artifact dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected zero leftover files after 413, found %d", len(entries))
	}
}

// 21. S4 Harden: Stale-fence upload to existing filename must not overwrite or delete prior committed artifact.
func TestArtifactStaleFenceUploadPreservesExistingArtifact(t *testing.T) {
	h := newHarness(t)

	l1 := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/race-node/lease", map[string]any{
		"hostname":  "race-node",
		"holder_id": "holder-1",
	}, workerHeaders("race-node"))
	l1.Body.Close()

	cr := h.doReq(t, http.MethodPost, "/api/v1/tasks", map[string]any{
		"node_ids": []string{"race-node"},
		"action":   map[string]any{"type": "click"},
	}, operatorHeaders())
	cr.Body.Close()

	claim := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/race-node/lease", map[string]any{
		"hostname":  "race-node",
		"holder_id": "holder-1",
	}, workerHeaders("race-node"))
	var cb struct {
		Lease model.NodeLease   `json:"lease"`
		Tasks []model.FleetTask `json:"tasks"`
	}
	_ = json.NewDecoder(claim.Body).Decode(&cb)
	claim.Body.Close()
	taskID := cb.Tasks[0].ID
	fence := cb.Lease.FenceToken

	grantResp := h.doReq(t, http.MethodPost, "/api/v1/worker/tasks/"+taskID+"/artifact-grant", map[string]any{
		"fence_token": fence,
		"filename":    "keep.bin",
	}, workerHeaders("race-node"))
	var grant struct {
		UploadURL string `json:"upload_url"`
	}
	_ = json.NewDecoder(grantResp.Body).Decode(&grant)
	grantResp.Body.Close()

	// First valid upload commits v1 to disk.
	v1 := []byte("committed-v1-payload")
	putHdrs := workerHeaders("race-node")
	putHdrs["Content-Type"] = "application/octet-stream"
	r1 := h.doReq(t, http.MethodPut, grant.UploadURL, v1, putHdrs)
	r1.Body.Close()
	if r1.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for v1 upload, got %d", r1.StatusCode)
	}

	// Advance fence via holder-2, then attempt stale upload v2 to the same filename.
	l2 := h.doReq(t, http.MethodPost, "/api/v1/worker/nodes/race-node/lease", map[string]any{
		"hostname":  "race-node",
		"holder_id": "holder-2",
	}, workerHeaders("race-node"))
	l2.Body.Close()

	r2 := h.doReq(t, http.MethodPut, grant.UploadURL, []byte("stale-v2-overwrite"), putHdrs)
	r2.Body.Close()
	if r2.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for stale v2 upload, got %d", r2.StatusCode)
	}

	// v1 on disk must remain intact and zero temp files should be left behind.
	got, err := os.ReadFile(filepath.Join(h.artDir, taskID, "keep.bin"))
	if err != nil || !bytes.Equal(got, v1) {
		t.Fatalf("expected committed v1 preserved on disk, err=%v got=%q", err, string(got))
	}
	entries, err := os.ReadDir(filepath.Join(h.artDir, taskID))
	if err != nil || len(entries) != 1 || entries[0].Name() != "keep.bin" {
		t.Fatalf("expected only keep.bin in task dir, got %v (err=%v)", entries, err)
	}
}
