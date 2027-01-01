package soak_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/api"
	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/gateway"
	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/model"
	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/store"
)

func TestFiftyNodeSyntheticSoakAndWebPTurnaround(t *testing.T) {
	const (
		nodeCount  = 50
		rounds     = 3
		opToken    = "soak-operator-token"
		webpSample = "RIFF\x14\x00\x00\x00WEBPVP8 \x08\x00\x00\x00\x30\x01\x00\x9d\x01\x2a\x01\x00"
	)

	st := store.NewMemoryStore()
	hub := gateway.NewHub(16)
	srv := api.NewServer(st, hub, api.Config{
		OperatorToken:       opToken,
		ArtifactSecret:      []byte("soak-test-hmac-secret-32-bytes!!"),
		ArtifactDir:         t.TempDir(),
		AllowDevAuthHeaders: true,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	client := &http.Client{Timeout: 5 * time.Second}
	nodeIDs := make([]string, nodeCount)
	for i := 0; i < nodeCount; i++ {
		nodeIDs[i] = fmt.Sprintf("node-%02d", i+1)
	}

	// 1. Concurrently enroll all 50 worker nodes via outbound lease renewal.
	var wg sync.WaitGroup
	errCh := make(chan error, nodeCount*4)
	for _, id := range nodeIDs {
		nodeID := id
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload, _ := json.Marshal(map[string]any{
				"hostname":           nodeID + ".tailnet.ts.net",
				"tailscale_tag":      "tag:chrome-node",
				"role":               model.NodeRoleWorker,
				"width":              1920,
				"height":             1080,
				"group_name":         "soak-fleet",
				"holder_id":          nodeID + "-proc-1",
				"lease_duration_sec": 60,
			})
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/worker/nodes/"+nodeID+"/lease", bytes.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)
			req.Header.Set(api.HeaderDevRole, api.RoleWorker)
			req.Header.Set(api.HeaderDevActorID, nodeID)

			resp, err := client.Do(req)
			if err != nil {
				errCh <- fmt.Errorf("lease %s: %w", nodeID, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("lease %s: status %d", nodeID, resp.StatusCode)
			}
		}()
	}
	wg.Wait()

	// 2. Verify worker privilege escalation attempt is rejected even under 50-node load.
	badReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/nodes", nil)
	badReq.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)
	badReq.Header.Set(api.HeaderDevRole, api.RoleWorker)
	badReq.Header.Set(api.HeaderDevActorID, "node-01")
	badResp, err := client.Do(badReq)
	if err != nil {
		t.Fatalf("worker rbac probe: %v", err)
	}
	_, _ = io.Copy(io.Discard, badResp.Body)
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for worker calling /api/v1/nodes, got %d", badResp.StatusCode)
	}

	// 3. Dispatch 3 approved 50-node broadcast batches and measure queue dispatch latency.
	dispatchLatencies := make([]time.Duration, 0, rounds)
	for r := 0; r < rounds; r++ {
		body, _ := json.Marshal(map[string]any{
			"node_ids": nodeIDs,
			"action":   map[string]any{"type": "click", "x_norm": 0.5, "y_norm": 0.5},
			"approved": true,
			"batch_id": fmt.Sprintf("soak-batch-%d", r+1),
		})
		start := time.Now()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/tasks", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+opToken)
		req.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("dispatch batch %d: %v", r+1, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("dispatch batch %d: expected 202, got %d", r+1, resp.StatusCode)
		}
		dispatchLatencies = append(dispatchLatencies, time.Since(start))
	}

	// 4. Concurrently upload on-demand static WebP frames from all 50 nodes and measure Operator GET p95 turnaround.
	for _, id := range nodeIDs {
		nodeID := id
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/worker/nodes/"+nodeID+"/frame", bytes.NewReader([]byte(webpSample)))
			req.Header.Set("Content-Type", "image/webp")
			req.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)
			req.Header.Set(api.HeaderDevRole, api.RoleWorker)
			req.Header.Set(api.HeaderDevActorID, nodeID)

			resp, err := client.Do(req)
			if err != nil {
				errCh <- fmt.Errorf("put frame %s: %w", nodeID, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("put frame %s: status %d", nodeID, resp.StatusCode)
			}
		}()
	}
	wg.Wait()

	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	frameLatencies := make([]time.Duration, 0, nodeCount)
	for _, nodeID := range nodeIDs {
		start := time.Now()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/nodes/"+nodeID+"/frame", nil)
		req.Header.Set("Authorization", "Bearer "+opToken)
		req.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("get frame %s: %v", nodeID, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		etag := resp.Header.Get("ETag")
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || etag == "" {
			t.Fatalf("get frame %s: status=%d etag=%q", nodeID, resp.StatusCode, etag)
		}
		frameLatencies = append(frameLatencies, time.Since(start))

		// Verify ETag 304 Not Modified saves bandwidth on unchanged snapshots.
		req304, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/nodes/"+nodeID+"/frame", nil)
		req304.Header.Set("Authorization", "Bearer "+opToken)
		req304.Header.Set(api.HeaderProtocolVersion, model.ProtocolVersion)
		req304.Header.Set("If-None-Match", etag)
		resp304, err := client.Do(req304)
		if err != nil {
			t.Fatalf("get frame 304 %s: %v", nodeID, err)
		}
		resp304.Body.Close()
		if resp304.StatusCode != http.StatusNotModified {
			t.Fatalf("expected 304 Not Modified for %s, got %d", nodeID, resp304.StatusCode)
		}
	}

	sort.Slice(frameLatencies, func(i, j int) bool { return frameLatencies[i] < frameLatencies[j] })
	p95Idx := int(float64(len(frameLatencies)-1) * 0.95)
	p95 := frameLatencies[p95Idx]
	if p95 > 500*time.Millisecond {
		t.Fatalf("static WebP p95 turnaround exceeded 500ms budget: %v", p95)
	}
	t.Logf("50-node soak passed: batch_dispatch_max=%v webp_p95=%v", dispatchLatencies[len(dispatchLatencies)-1], p95)
}
