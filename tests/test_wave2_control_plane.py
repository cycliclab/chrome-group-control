import json
import pathlib
import unittest

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestWave2ControlPlane(unittest.TestCase):
    def test_protocol_v1_schema_structure(self) -> None:
        schema_path = REPO_ROOT / "contracts" / "protocol" / "v1" / "schema.json"
        self.assertTrue(schema_path.is_file(), "contracts/protocol/v1/schema.json must exist")
        data = json.loads(schema_path.read_text(encoding="utf-8"))
        defs = data.get("$defs") or data.get("definitions") or {}
        for required_def in [
            "ProtocolVersion",
            "TaskState",
            "CompletionSpec",
            "NodeConfig",
            "FleetSettings",
            "ArtifactGrant",
            "ControlCommand",
            "WorkerReport",
        ]:
            self.assertIn(required_def, defs, f"Missing schema definition: {required_def}")
        self.assertEqual(defs["ProtocolVersion"].get("const"), "1")
        self.assertEqual(
            defs["TaskState"].get("enum"),
            ["queued", "dispatched", "running", "verifying", "completed", "failed", "expired"],
        )

    def test_postgres_migration_tables_and_append_only_audit(self) -> None:
        sql_path = REPO_ROOT / "services" / "control-plane" / "migrations" / "0001_init.sql"
        self.assertTrue(sql_path.is_file(), "0001_init.sql must exist")
        sql = sql_path.read_text(encoding="utf-8")
        for table in [
            "nodes",
            "node_leases",
            "fleet_tasks",
            "node_frames",
            "task_artifacts",
            "fleet_settings",
            "audit_logs",
        ]:
            self.assertRegex(
                sql,
                rf"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+{table}\b",
                f"Missing table {table} in 0001_init.sql",
            )
        self.assertIn("fence_token", sql)
        self.assertIn("BEFORE UPDATE OR DELETE ON audit_logs", sql)

    def test_control_plane_compose_is_lean_core(self) -> None:
        compose_path = REPO_ROOT / "deploy" / "control-plane" / "docker-compose.yml"
        self.assertTrue(compose_path.is_file(), "deploy/control-plane/docker-compose.yml must exist")
        doc = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        services = doc.get("services", {})
        self.assertIn("postgres", services)
        self.assertIn("control-plane", services)
        serialized = json.dumps(doc).lower()
        for forbidden in ["awx", "teleport", "receptor", "remote-debugging-port"]:
            self.assertNotIn(forbidden, serialized, f"Core compose must not couple to {forbidden}")

    def test_go_control_plane_source_layout(self) -> None:
        go_root = REPO_ROOT / "services" / "control-plane"
        expected_files = [
            "go.mod",
            "cmd/control-plane/main.go",
            "internal/model/types.go",
            "internal/store/store.go",
            "internal/store/memory.go",
            "internal/store/postgres.go",
            "internal/lease/sweeper.go",
            "migrations/0003_slice_hardening.sql",
            "internal/api/server.go",
            "internal/api/server_test.go",
        ]
        for rel in expected_files:
            self.assertTrue((go_root / rel).is_file(), f"Missing Go source file: {rel}")
        self.assertFalse((go_root / "internal" / "gateway").exists(), "Dead internal/gateway package must remain removed")

        go_mod = (go_root / "go.mod").read_text(encoding="utf-8")
        self.assertIn("module github.com/cycliclab/dsh-chrome-fleet/services/control-plane", go_mod)
        self.assertIn("go 1.24", go_mod)


if __name__ == "__main__":
    unittest.main()
