package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/api"
	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/canary"
	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/gateway"
	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
)

func TestMetricsAndCanaryAndArtifactDownloadEndpoints(t *testing.T) {
	h := newHarness(t, 8)
	client := h.server.Client()

	// 1. Check Prometheus /metrics endpoint.
	mResp, err := client.Get(h.server.URL + "/metrics")
	if err != nil {
		t.Fatalf("get /metrics: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK || !strings.Contains(string(mBody), "cgc_nodes_total") {
		t.Fatalf("unexpected /metrics response: status=%d body=%s", mResp.StatusCode, string(mBody))
	}

	// 2. Create signed canary rollout and trigger Ring 0 lease-failure rollback over HTTP.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	sum := sha256.Sum256([]byte("agent-release-bytes"))
	manifest := canary.ReleaseManifest{
		Component:   "cgc-node-agent",
		Version:     "2.2.0",
		ArtifactURL: "https://releases.example.com/cgc-node-agent-2.2.0",
		SHA256Hex:   hex.EncodeToString(sum[:]),
	}
	sig := ed25519.Sign(priv, manifest.CanonicalPayload())

	createPayload, _ := json.Marshal(map[string]any{
		"id":                "rollout-e2e-1",
		"component":         manifest.Component,
		"version":           manifest.Version,
		"artifact_url":      manifest.ArtifactURL,
		"sha256":            manifest.SHA256Hex,
		"signature_base64":  base64.StdEncoding.EncodeToString(sig),
		"public_key_base64": base64.StdEncoding.EncodeToString(pub),
		"ring0":             []string{"node-01", "node-02"},
		"ring1":             []string{"node-03"},
		"bake_window_sec":   60,
	})
	req, _ := http.NewRequest(http.MethodPost, h.server.URL+"/api/v1/canary/rollouts", bytes.NewReader(createPayload))
	req.Header.Set("Authorization", "Bearer test-operator-secret")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("create rollout: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for create rollout, got %d", resp.StatusCode)
	}

	// Duplicate rollout ID must be rejected with 409 Conflict instead of silently overwriting.
	dupReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/api/v1/canary/rollouts", bytes.NewReader(createPayload))
	dupReq.Header.Set("Authorization", "Bearer test-operator-secret")
	dupReq.Header.Set("Content-Type", "application/json")
	dupReq.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)
	dupResp, err := client.Do(dupReq)
	if err != nil {
		t.Fatalf("duplicate rollout: %v", err)
	}
	dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate rollout id, got %d", dupResp.StatusCode)
	}

	evalPayload, _ := json.Marshal(map[string]any{
		"health": map[string]any{
			"node-01": map[string]any{"healthy": true},
			"node-02": map[string]any{"healthy": false, "failure_reason": "lease timeout"},
		},
	})
	evalReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/api/v1/canary/rollouts/rollout-e2e-1/evaluate", bytes.NewReader(evalPayload))
	evalReq.Header.Set("Authorization", "Bearer test-operator-secret")
	evalReq.Header.Set("Content-Type", "application/json")
	evalReq.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)
	evalResp, err := client.Do(evalReq)
	if err != nil {
		t.Fatalf("evaluate rollout: %v", err)
	}
	var decision canary.RolloutDecision
	_ = json.NewDecoder(evalResp.Body).Decode(&decision)
	evalResp.Body.Close()
	if evalResp.StatusCode != http.StatusOK || decision.State != canary.StateRolledBack {
		t.Fatalf("expected rolled_back decision, got status=%d decision=%+v", evalResp.StatusCode, decision)
	}

	// 3. Reject missing/invalid artifact download cleanly.
	artReq, _ := http.NewRequest(http.MethodGet, h.server.URL+"/api/v1/tasks/task-missing/artifacts/report.zip", nil)
	artReq.Header.Set("Authorization", "Bearer test-operator-secret")
	artReq.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)
	artResp, err := client.Do(artReq)
	if err != nil {
		t.Fatalf("download artifact: %v", err)
	}
	artResp.Body.Close()
	if artResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for missing artifact, got %d", artResp.StatusCode)
	}

	// 4. Reject unsafe taskID (path traversal attempt) cleanly.
	badReq, _ := http.NewRequest(http.MethodGet, h.server.URL+"/api/v1/tasks/..%5Cetc/artifacts/report.zip", nil)
	badReq.Header.Set("Authorization", "Bearer test-operator-secret")
	badReq.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)
	badResp, err := client.Do(badReq)
	if err != nil {
		t.Fatalf("bad taskID request: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsafe taskID, got %d", badResp.StatusCode)
	}
}

func TestCanaryRolloutPersistenceAcrossServerRestart(t *testing.T) {
	h := newHarness(t, 8)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	sum := sha256.Sum256([]byte("persisted-release-v2.3.0"))
	manifest := canary.ReleaseManifest{
		Component:   "cgc-node-agent",
		Version:     "2.3.0",
		ArtifactURL: "https://releases.example.com/cgc-node-agent-2.3.0",
		SHA256Hex:   hex.EncodeToString(sum[:]),
	}
	sig := ed25519.Sign(priv, manifest.CanonicalPayload())

	createResp := h.doReq(t, http.MethodPost, "/api/v1/canary/rollouts", map[string]any{
		"id":                "rollout-restart-1",
		"component":         manifest.Component,
		"version":           manifest.Version,
		"artifact_url":      manifest.ArtifactURL,
		"sha256":            manifest.SHA256Hex,
		"signature_base64":  base64.StdEncoding.EncodeToString(sig),
		"public_key_base64": base64.StdEncoding.EncodeToString(pub),
		"ring0":             []string{"node-01"},
		"ring1":             []string{"node-02"},
		"bake_window_sec":   60,
	}, map[string]string{"Authorization": "Bearer test-operator-secret"})
	createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", createResp.StatusCode)
	}

	// Simulate control-plane restart: brand-new Server instance backed by the same Store.
	restartedSrv := api.NewServer(h.store, gateway.NewHub(8), api.Config{
		OperatorToken:       "test-operator-secret",
		ArtifactSecret:      []byte("unit-test-hmac-secret-32-bytes!!"),
		ArtifactDir:         h.artDir,
		AllowDevAuthHeaders: true,
	})
	restartedTS := httptest.NewServer(restartedSrv.Handler())
	t.Cleanup(restartedTS.Close)

	getReq, _ := http.NewRequest(http.MethodGet, restartedTS.URL+"/api/v1/canary/rollouts/rollout-restart-1", nil)
	getReq.Header.Set("Authorization", "Bearer test-operator-secret")
	getReq.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)
	getResp, err := restartedTS.Client().Do(getReq)
	if err != nil {
		t.Fatalf("get rollout after restart: %v", err)
	}
	var got struct {
		ID          string              `json:"id"`
		State       canary.RolloutState `json:"state"`
		CurrentRing canary.Ring         `json:"current_ring"`
	}
	_ = json.NewDecoder(getResp.Body).Decode(&got)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || got.State != canary.StateBaking || got.CurrentRing != canary.Ring0 {
		t.Fatalf("expected persisted baking ring 0 after restart, got status=%d payload=%+v", getResp.StatusCode, got)
	}

	mResp, err := restartedTS.Client().Get(restartedTS.URL + "/metrics")
	if err != nil {
		t.Fatalf("metrics after restart: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	if !strings.Contains(string(mBody), "cgc_canary_rollouts_total 1") {
		t.Fatalf("expected cgc_canary_rollouts_total 1 after restart, got:\n%s", string(mBody))
	}
}

func TestMCPArtifactAndCanaryParity(t *testing.T) {
	h := newHarness(t, 8)
	opHeaders := map[string]string{"Authorization": "Bearer test-operator-secret"}

	callMCP := func(id int, method string, params any) (map[string]any, bool) {
		t.Helper()
		resp := h.doReq(t, http.MethodPost, "/mcp", map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
			"params":  params,
		}, opHeaders)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("mcp %s expected 200, got %d", method, resp.StatusCode)
		}
		var env struct {
			Result map[string]any `json:"result"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
			t.Fatalf("decode mcp %s: %v", method, err)
		}
		if method != "tools/call" {
			return env.Result, false
		}
		isErr, _ := env.Result["isError"].(bool)
		content, _ := env.Result["content"].([]any)
		if len(content) == 0 {
			t.Fatalf("empty mcp content for %s", method)
		}
		first, _ := content[0].(map[string]any)
		text, _ := first["text"].(string)
		var parsed map[string]any
		if err := json.Unmarshal([]byte(text), &parsed); err != nil {
			t.Fatalf("unmarshal mcp text %q: %v", text, err)
		}
		return parsed, isErr
	}

	// 1. tools/list must expose all 9 tools (5 base + 4 artifact/canary tools).
	listRes, _ := callMCP(1, "tools/list", nil)
	tools, _ := listRes["tools"].([]any)
	if len(tools) != 9 {
		t.Fatalf("expected 9 MCP tools, got %d", len(tools))
	}

	// 2. Seed a task + small artifact and an oversize (>1 MiB) artifact on disk & store.
	ctx := context.Background()
	_, err := h.store.UpsertNode(ctx, model.Node{ID: "node-01", Hostname: "node-01", Status: model.NodeStatusOnline})
	if err != nil {
		t.Fatalf("upsert node: %v", err)
	}
	task, err := h.store.CreateTask(ctx, model.FleetTask{
		NodeID:     "node-01",
		FenceToken: 1,
		State:      model.TaskQueued,
		Action:     json.RawMessage(`{"type":"noop"}`),
		CreatedBy:  "operator-1",
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	smallBytes := []byte("hello-fleet-artifact")
	smallSum := sha256.Sum256(smallBytes)
	taskDir := filepath.Join(h.artDir, task.ID)
	if err := os.MkdirAll(taskDir, 0o750); err != nil {
		t.Fatalf("mkdir taskDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "report.txt"), smallBytes, 0o640); err != nil {
		t.Fatalf("write small artifact: %v", err)
	}
	if _, err := h.store.SaveArtifact(ctx, model.TaskArtifact{
		TaskID:     task.ID,
		NodeID:     "node-01",
		Filename:   "report.txt",
		StorageKey: task.ID + "/report.txt",
		SizeBytes:  int64(len(smallBytes)),
		SHA256:     hex.EncodeToString(smallSum[:]),
	}); err != nil {
		t.Fatalf("save small artifact: %v", err)
	}

	bigBytes := bytes.Repeat([]byte("A"), (1<<20)+16)
	bigSum := sha256.Sum256(bigBytes)
	if err := os.WriteFile(filepath.Join(taskDir, "large.bin"), bigBytes, 0o640); err != nil {
		t.Fatalf("write big artifact: %v", err)
	}
	if _, err := h.store.SaveArtifact(ctx, model.TaskArtifact{
		TaskID:     task.ID,
		NodeID:     "node-01",
		Filename:   "large.bin",
		StorageKey: task.ID + "/large.bin",
		SizeBytes:  int64(len(bigBytes)),
		SHA256:     hex.EncodeToString(bigSum[:]),
	}); err != nil {
		t.Fatalf("save big artifact: %v", err)
	}

	// Metadata-only lookup succeeds without content_base64.
	metaRes, isErr := callMCP(2, "tools/call", map[string]any{
		"name":      "fleet_get_artifact",
		"arguments": map[string]any{"task_id": task.ID, "filename": "report.txt"},
	})
	if isErr || metaRes["content_base64"] != nil || metaRes["download_path"] == nil {
		t.Fatalf("unexpected metadata-only result: isErr=%v res=%+v", isErr, metaRes)
	}

	// Inline base64 lookup returns exact bytes.
	inlineRes, isErr := callMCP(3, "tools/call", map[string]any{
		"name":      "fleet_get_artifact",
		"arguments": map[string]any{"task_id": task.ID, "filename": "report.txt", "include_content": true},
	})
	if isErr {
		t.Fatalf("unexpected error for inline small artifact: %+v", inlineRes)
	}
	decoded, err := base64.StdEncoding.DecodeString(inlineRes["content_base64"].(string))
	if err != nil || string(decoded) != string(smallBytes) {
		t.Fatalf("decoded artifact mismatch: got %q err=%v", string(decoded), err)
	}

	// Oversize inline lookup must fail cleanly with ARTIFACT_TOO_LARGE_FOR_MCP.
	bigRes, isErr := callMCP(4, "tools/call", map[string]any{
		"name":      "fleet_get_artifact",
		"arguments": map[string]any{"task_id": task.ID, "filename": "large.bin", "include_content": true},
	})
	if !isErr || bigRes["error"] != "ARTIFACT_TOO_LARGE_FOR_MCP" {
		t.Fatalf("expected ARTIFACT_TOO_LARGE_FOR_MCP, got isErr=%v res=%+v", isErr, bigRes)
	}

	// Path traversal attempt must fail cleanly.
	travRes, isErr := callMCP(5, "tools/call", map[string]any{
		"name":      "fleet_get_artifact",
		"arguments": map[string]any{"task_id": "..\\etc", "filename": "passwd"},
	})
	if !isErr || travRes["error"] != "INVALID_TASK_ID" {
		t.Fatalf("expected INVALID_TASK_ID, got isErr=%v res=%+v", isErr, travRes)
	}

	// 3. Canary rollout lifecycle via MCP (invalid sig -> valid create -> get -> evaluate rollback -> closed).
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	relSum := sha256.Sum256([]byte("mcp-canary-v2.4.0"))
	manifest := canary.ReleaseManifest{
		Component:   "cgc-node-agent",
		Version:     "2.4.0",
		ArtifactURL: "https://releases.example.com/cgc-node-agent-2.4.0",
		SHA256Hex:   hex.EncodeToString(relSum[:]),
	}
	validSig := ed25519.Sign(priv, manifest.CanonicalPayload())

	badSigRes, isErr := callMCP(6, "tools/call", map[string]any{
		"name": "fleet_create_canary_rollout",
		"arguments": map[string]any{
			"id":                "rollout-mcp-bad",
			"component":         manifest.Component,
			"version":           manifest.Version,
			"artifact_url":      manifest.ArtifactURL,
			"sha256":            manifest.SHA256Hex,
			"signature_base64":  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, ed25519.SignatureSize)),
			"public_key_base64": base64.StdEncoding.EncodeToString(pub),
			"ring0":             []string{"node-01"},
		},
	})
	if !isErr || badSigRes["error"] != "INVALID_ROLLOUT" {
		t.Fatalf("expected INVALID_ROLLOUT for tampered sig, got isErr=%v res=%+v", isErr, badSigRes)
	}

	createRes, isErr := callMCP(7, "tools/call", map[string]any{
		"name": "fleet_create_canary_rollout",
		"arguments": map[string]any{
			"id":                "rollout-mcp-1",
			"component":         manifest.Component,
			"version":           manifest.Version,
			"artifact_url":      manifest.ArtifactURL,
			"sha256":            manifest.SHA256Hex,
			"signature_base64":  base64.StdEncoding.EncodeToString(validSig),
			"public_key_base64": base64.StdEncoding.EncodeToString(pub),
			"ring0":             []string{"node-01"},
			"bake_window_sec":   60,
		},
	})
	if isErr || createRes["state"] != string(canary.StateBaking) {
		t.Fatalf("expected baking rollout via MCP, got isErr=%v res=%+v", isErr, createRes)
	}

	getRes, isErr := callMCP(8, "tools/call", map[string]any{
		"name":      "fleet_get_canary_rollout",
		"arguments": map[string]any{"rollout_id": "rollout-mcp-1"},
	})
	if isErr || getRes["id"] != "rollout-mcp-1" || getRes["state"] != string(canary.StateBaking) {
		t.Fatalf("unexpected fleet_get_canary_rollout result: isErr=%v res=%+v", isErr, getRes)
	}

	evalRes, isErr := callMCP(9, "tools/call", map[string]any{
		"name": "fleet_evaluate_canary_rollout",
		"arguments": map[string]any{
			"rollout_id": "rollout-mcp-1",
			"health": map[string]any{
				"node-01": map[string]any{"healthy": false, "failure_reason": "lease lost"},
			},
		},
	})
	if isErr || evalRes["State"] != string(canary.StateRolledBack) {
		t.Fatalf("expected rolled_back via MCP, got isErr=%v res=%+v", isErr, evalRes)
	}

	closedRes, isErr := callMCP(10, "tools/call", map[string]any{
		"name": "fleet_evaluate_canary_rollout",
		"arguments": map[string]any{
			"rollout_id": "rollout-mcp-1",
			"health": map[string]any{
				"node-01": map[string]any{"healthy": true},
			},
		},
	})
	if !isErr || closedRes["error"] != "ROLLOUT_CLOSED" {
		t.Fatalf("expected ROLLOUT_CLOSED on second eval, got isErr=%v res=%+v", isErr, closedRes)
	}
}
