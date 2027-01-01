package canary

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func makeSignedManifest(t *testing.T, payload []byte) (ReleaseManifest, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	sum := sha256.Sum256(payload)
	m := ReleaseManifest{
		Component:   "cgc-node-agent",
		Version:     "2.1.0",
		ArtifactURL: "https://releases.example.com/cgc-node-agent-2.1.0-linux-amd64",
		SHA256Hex:   hex.EncodeToString(sum[:]),
	}
	m.Signature = ed25519.Sign(priv, m.CanonicalPayload())
	return m, pub
}

func TestManifestRejectsTamperedSignature(t *testing.T) {
	manifest, pub := makeSignedManifest(t, []byte("good-binary"))
	manifest.Version = "2.1.1-tampered"

	_, err := NewController("rollout-bad", manifest, pub, map[Ring][]string{
		Ring0: {"node-01"},
	}, time.Minute)
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}
}

func TestCanaryRing0LeaseFailureHaltsPromotionAndTriggersRollback(t *testing.T) {
	manifest, pub := makeSignedManifest(t, []byte("faulty-agent-binary"))
	ctrl, err := NewController("rollout-faulty", manifest, pub, map[Ring][]string{
		Ring0: {"node-01", "node-02", "node-03", "node-04", "node-05"},
		Ring1: {"node-06", "node-07", "node-08"},
		Ring2: {"node-09", "node-10"},
	}, 2*time.Minute)
	if err != nil {
		t.Fatalf("new controller: %v", err)
	}

	ring0Nodes, err := ctrl.StartRing0()
	if err != nil || len(ring0Nodes) != 5 {
		t.Fatalf("start ring0: nodes=%v err=%v", ring0Nodes, err)
	}

	// Simulate node-03 failing lease health check during Ring 0 bake window.
	decision, err := ctrl.EvaluateBakeWindow(map[string]NodeLeaseHealth{
		"node-01": {NodeID: "node-01", Healthy: true, ActiveSlot: "slot-b"},
		"node-02": {NodeID: "node-02", Healthy: true, ActiveSlot: "slot-b"},
		"node-03": {NodeID: "node-03", Healthy: false, ActiveSlot: "slot-b", FailureReason: "lease expired"},
		"node-04": {NodeID: "node-04", Healthy: true, ActiveSlot: "slot-b"},
		"node-05": {NodeID: "node-05", Healthy: true, ActiveSlot: "slot-b"},
	})
	if err != nil {
		t.Fatalf("evaluate bake window: %v", err)
	}
	if decision.State != StateRolledBack {
		t.Fatalf("expected StateRolledBack, got %s", decision.State)
	}
	if !decision.PreserveChromeData {
		t.Fatalf("expected PreserveChromeData=true during rollback")
	}
	if len(decision.FailedNodes) != 1 || decision.FailedNodes[0] != "node-03" {
		t.Fatalf("unexpected failed nodes: %v", decision.FailedNodes)
	}
	if len(decision.RollbackNodes) != 5 {
		t.Fatalf("expected all 5 Ring 0 nodes rolled back, got %v", decision.RollbackNodes)
	}
	// Rings 1 and 2 must never be touched.
	for _, n := range decision.RollbackNodes {
		if n == "node-06" || n == "node-09" {
			t.Fatalf("ring 1/2 node %s should never have been promoted", n)
		}
	}
}

func TestCanaryFullPromotionRing0ToRing1ToRing2(t *testing.T) {
	manifest, pub := makeSignedManifest(t, []byte("healthy-agent-binary"))
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

	ctrl, err := NewController("rollout-ok", manifest, pub, map[Ring][]string{
		Ring0: {"node-01"},
		Ring1: {"node-02", "node-03"},
		Ring2: {"node-04", "node-05"},
	}, 2*time.Minute)
	if err != nil {
		t.Fatalf("new controller: %v", err)
	}
	ctrl.now = func() time.Time { return now }

	if _, err := ctrl.StartRing0(); err != nil {
		t.Fatalf("start ring0: %v", err)
	}

	// Advance past Ring 0 bake window -> promotes to Ring 1.
	now = now.Add(3 * time.Minute)
	d1, err := ctrl.EvaluateBakeWindow(map[string]NodeLeaseHealth{
		"node-01": {NodeID: "node-01", Healthy: true},
	})
	if err != nil || d1.State != StateBaking || d1.CurrentRing != Ring1 {
		t.Fatalf("expected promotion to Ring1, got %+v err=%v", d1, err)
	}

	// Advance past Ring 1 bake window -> promotes to Ring 2.
	now = now.Add(3 * time.Minute)
	d2, err := ctrl.EvaluateBakeWindow(map[string]NodeLeaseHealth{
		"node-02": {NodeID: "node-02", Healthy: true},
		"node-03": {NodeID: "node-03", Healthy: true},
	})
	if err != nil || d2.State != StateBaking || d2.CurrentRing != Ring2 {
		t.Fatalf("expected promotion to Ring2, got %+v err=%v", d2, err)
	}

	// Advance past Ring 2 bake window -> completes rollout.
	now = now.Add(3 * time.Minute)
	d3, err := ctrl.EvaluateBakeWindow(map[string]NodeLeaseHealth{
		"node-04": {NodeID: "node-04", Healthy: true},
		"node-05": {NodeID: "node-05", Healthy: true},
	})
	if err != nil || d3.State != StateCompleted {
		t.Fatalf("expected StateCompleted, got %+v err=%v", d3, err)
	}
}
