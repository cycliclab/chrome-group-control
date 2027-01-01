package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
)

func TestPostgresStoreIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("CGC_TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("CGC_TEST_DATABASE_URL not set; skipping live PostgreSQL 16 integration test")
	}

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open(pgx): %v", err)
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("db.PingContext: %v", err)
	}

	st := NewPostgresStore(db)
	nodeID := "pg-int-node-01"

	node, err := st.UpsertNode(ctx, model.Node{
		ID:                 nodeID,
		Hostname:           "pg-int-host-01",
		TailscaleTag:       "tag:cgc-worker",
		Role:               model.NodeRoleWorker,
		Status:             model.NodeStatusOnline,
		ChromeProfileDir:   "/var/lib/cgc/profiles/pg-int-node-01",
		ChromeDownloadDir:  "/var/lib/cgc/downloads/pg-int-node-01",
		Width:              1280,
		Height:             720,
		GroupName:          "integration",
	})
	if err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}
	gotNode, err := st.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if gotNode.Hostname != node.Hostname {
		t.Fatalf("expected hostname %q, got %q", node.Hostname, gotNode.Hostname)
	}

	lease1, err := st.RenewLease(ctx, nodeID, "holder-a", 30)
	if err != nil {
		t.Fatalf("RenewLease #1: %v", err)
	}
	lease2, err := st.RenewLease(ctx, nodeID, "holder-b", 30)
	if err != nil {
		t.Fatalf("RenewLease #2: %v", err)
	}
	if lease2.FenceToken <= lease1.FenceToken {
		t.Fatalf("expected monotonic fence token on holder change: %d -> %d", lease1.FenceToken, lease2.FenceToken)
	}

	createdTask, err := st.CreateTask(ctx, model.FleetTask{
		ID:         "pg-int-task-01",
		NodeID:     nodeID,
		FenceToken: lease2.FenceToken,
		State:      model.TaskQueued,
		Action:     json.RawMessage(`{"type":"navigate","url":"https://example.com"}`),
		CreatedBy:  "ci-integration",
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	claimed, err := st.ClaimQueuedTasks(ctx, nodeID, 5)
	if err != nil {
		t.Fatalf("ClaimQueuedTasks: %v", err)
	}
	if len(claimed) == 0 || claimed[0].ID != createdTask.ID {
		t.Fatalf("expected to claim task %q, got %+v", createdTask.ID, claimed)
	}
	if _, err := st.TransitionTask(ctx, createdTask.ID, nodeID, lease2.FenceToken, model.TaskRunning, nil, ""); err != nil {
		t.Fatalf("TransitionTask running: %v", err)
	}
	if _, err := st.TransitionTask(ctx, createdTask.ID, nodeID, lease2.FenceToken, model.TaskCompleted, json.RawMessage(`{"ok":true}`), ""); err != nil {
		t.Fatalf("TransitionTask completed: %v", err)
	}

	if err := st.AppendAudit(ctx, model.AuditLog{
		ActorRole: "operator",
		ActorID:   "ci-integration",
		Action:    "pg_integration_smoke",
		TargetID:  nodeID,
		Decision:  "ALLOWED",
		Detail:    json.RawMessage(`{"suite":"pgx-v5"}`),
	}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	logs, err := st.ListAuditLogs(ctx, 10)
	if err != nil || len(logs) == 0 {
		t.Fatalf("ListAuditLogs: len=%d err=%v", len(logs), err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	rollout, err := st.CreateCanaryRollout(ctx, model.CanaryRollout{
		ID:            "pg-int-rollout-01",
		Component:     "cgc-node-agent",
		Version:       "2.1.0",
		ArtifactURL:   "https://releases.example.com/cgc-node-agent-2.1.0",
		SHA256Hex:     strings.Repeat("b", 64),
		Signature:     bytes.Repeat([]byte{0xab}, 64),
		RingsJSON:     json.RawMessage(`{"0":["pg-int-node-01"]}`),
		CurrentRing:   0,
		State:         "baking",
		BakeWindowSec: 60,
		RingStartedAt: &now,
	})
	if err != nil {
		t.Fatalf("CreateCanaryRollout: %v", err)
	}
	if rollout.RecordVersion != 1 {
		t.Fatalf("expected RecordVersion=1, got %d", rollout.RecordVersion)
	}

	rollout.State = "completed"
	updated, err := st.UpdateCanaryRollout(ctx, rollout, 1)
	if err != nil {
		t.Fatalf("UpdateCanaryRollout (v1->v2): %v", err)
	}
	if updated.RecordVersion != 2 || updated.State != "completed" {
		t.Fatalf("unexpected updated rollout: %+v", updated)
	}
	if _, err := st.UpdateCanaryRollout(ctx, rollout, 1); !errors.Is(err, ErrRolloutConflict) {
		t.Fatalf("expected ErrRolloutConflict on stale CAS version 1, got %v", err)
	}
	count, err := st.CountCanaryRollouts(ctx)
	if err != nil || count < 1 {
		t.Fatalf("CountCanaryRollouts: count=%d err=%v", count, err)
	}
}
