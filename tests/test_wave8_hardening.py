"""Wave 8 verification tests: Control Plane observability/canary/artifact APIs, Monorepo root, and E2E schema alignment."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestWave8HardeningAndObservability(unittest.TestCase):
    def test_root_package_is_monorepo_workspace(self) -> None:
        root_pkg = json.loads((REPO_ROOT / "package.json").read_text(encoding="utf-8"))
        self.assertTrue(root_pkg.get("private"), "Root package.json must be a private monorepo workspace root")
        self.assertIn("packages/*", root_pkg.get("workspaces", []))

    def test_control_plane_wires_metrics_canary_and_artifact_download(self) -> None:
        server_go = (REPO_ROOT / "services/control-plane/internal/api/server.go").read_text(encoding="utf-8")
        for route in (
            "GET /metrics",
            "GET /api/v1/tasks/{id}/artifacts/{filename}",
            "POST /api/v1/canary/rollouts",
            "GET /api/v1/canary/rollouts/{id}",
            "POST /api/v1/canary/rollouts/{id}/evaluate",
        ):
            self.assertIn(route, server_go, f"Missing route {route} in server.go")

    def test_dsh_plugin_and_node_agent_end_to_end_alignment(self) -> None:
        host_ts = (REPO_ROOT / "packages/dsh-plugin/src/host/index.ts").read_text(encoding="utf-8")
        self.assertIn("/tasks/:id/artifacts/:filename", host_ts)

        agent_main = (REPO_ROOT / "services/node-agent/cmd/node-agent/main.go").read_text(encoding="utf-8")
        self.assertIn('json:"x_norm,omitempty"', agent_main)
        self.assertIn('json:"y_norm,omitempty"', agent_main)


if __name__ == "__main__":
    unittest.main()
