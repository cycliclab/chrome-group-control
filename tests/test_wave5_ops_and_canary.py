"""Wave 5 verification tests: Canary A/B rollout, stateless Ansible CLI, and Optional Enterprise Ops Pack."""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ANSIBLE_DIR = REPO_ROOT / "deploy" / "node-installer" / "ansible"
OPTIONAL_OPS_DIR = REPO_ROOT / "deploy" / "optional-ops"
CONTROL_PLANE_COMPOSE = REPO_ROOT / "deploy" / "control-plane" / "docker-compose.yml"


class TestWave5CanaryAndOptionalOps(unittest.TestCase):
    def test_go_canary_and_abslot_sources_exist(self) -> None:
        required = [
            REPO_ROOT / "services/control-plane/internal/canary/rollout.go",
            REPO_ROOT / "services/control-plane/internal/canary/rollout_test.go",
            REPO_ROOT / "services/node-agent/internal/updater/abslot.go",
            REPO_ROOT / "services/node-agent/internal/updater/abslot_test.go",
        ]
        for path in required:
            self.assertTrue(path.is_file(), f"Missing Wave 5 Go source file: {path.relative_to(REPO_ROOT)}")

    def test_stateless_ansible_cli_playbooks_valid_and_clean(self) -> None:
        inventory = ANSIBLE_DIR / "inventory.example.ini"
        self.assertTrue(inventory.is_file())
        self.assertIn("[chrome_nodes_ring0]", inventory.read_text(encoding="utf-8"))

        for playbook_name in ("bootstrap-node.yml", "upgrade-chrome.yml"):
            pb_path = ANSIBLE_DIR / playbook_name
            self.assertTrue(pb_path.is_file(), f"Missing playbook {playbook_name}")
            raw = pb_path.read_text(encoding="utf-8")
            self.assertNotIn("ansible-flow-mcp", raw)
            parsed = yaml.safe_load(raw)
            self.assertIsInstance(parsed, list)
            self.assertGreater(len(parsed), 0)

    def test_optional_ops_pack_awx_receptor_and_teleport(self) -> None:
        readme = OPTIONAL_OPS_DIR / "README.md"
        self.assertTrue(readme.is_file())

        awx_compose = yaml.safe_load(
            (OPTIONAL_OPS_DIR / "awx-receptor" / "docker-compose.yml").read_text(encoding="utf-8")
        )
        self.assertIn("awx-web", awx_compose["services"])
        self.assertIn("receptor", awx_compose["services"])
        self.assertIn("awx-postgres", awx_compose["services"])

        receptor_conf = yaml.safe_load(
            (OPTIONAL_OPS_DIR / "awx-receptor" / "receptor.conf").read_text(encoding="utf-8")
        )
        self.assertIsInstance(receptor_conf, list)

        teleport_cfg = yaml.safe_load(
            (OPTIONAL_OPS_DIR / "teleport" / "teleport.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(teleport_cfg["teleport"]["log"]["format"]["output"], "json")
        self.assertEqual(teleport_cfg["ssh_service"]["labels"]["tailscale_tag"], "tag:ops")
        self.assertTrue(teleport_cfg["ssh_service"]["enhanced_recording"]["enabled"])

    def test_core_control_plane_has_zero_dependency_on_optional_ops(self) -> None:
        core_compose = CONTROL_PLANE_COMPOSE.read_text(encoding="utf-8").lower()
        for forbidden in ("awx", "receptor", "teleport", "optional-ops"):
            self.assertNotIn(
                forbidden,
                core_compose,
                f"Core control-plane docker-compose must not depend on optional-ops component {forbidden!r}",
            )


if __name__ == "__main__":
    unittest.main()
