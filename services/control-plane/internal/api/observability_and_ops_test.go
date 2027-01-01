package api_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/api"
	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/canary"
	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/model"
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
