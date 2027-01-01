import pathlib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestWave3NodeAgent(unittest.TestCase):
    def test_selkies_systemd_enforces_loopback_and_no_streaming(self) -> None:
        unit = (REPO_ROOT / "deploy" / "selkies" / "selkies.service").read_text(encoding="utf-8")
        self.assertIn("SELKIES_BIND_ADDR=127.0.0.1", unit)
        self.assertIn("--bind-addr=127.0.0.1", unit)
        self.assertIn("SELKIES_WEBRTC_ENABLE=false", unit)
        self.assertIn("SELKIES_EXTERNAL_LISTENER=false", unit)
        self.assertIn("IPAddressDeny=any", unit)
        self.assertIn("IPAddressAllow=127.0.0.1/32", unit)
        self.assertIn("NoNewPrivileges=true", unit)

    def test_node_agent_systemd_uses_ab_release_slot(self) -> None:
        unit = (REPO_ROOT / "deploy" / "node-agent" / "cgc-node-agent.service").read_text(encoding="utf-8")
        self.assertIn("/opt/cgc/releases/current/cgc-node-agent", unit)
        self.assertIn("ReadWritePaths=/var/lib/cgc", unit)
        self.assertIn("KillMode=mixed", unit)
        self.assertIn("Restart=always", unit)

    def test_loopback_audit_script_exists_and_checks_ss(self) -> None:
        script = (REPO_ROOT / "deploy" / "selkies" / "verify-loopback.sh").read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", script)
        self.assertIn("ss -tulnp", script)
        self.assertIn("127.0.0.1", script)

    def test_node_agent_go_module_layout(self) -> None:
        go_root = REPO_ROOT / "services" / "node-agent"
        expected = [
            "go.mod",
            "cmd/node-agent/main.go",
            "internal/fencing/guard.go",
            "internal/deadman/watchdog.go",
            "internal/chrome/launcher.go",
            "internal/selkies/client.go",
            "internal/verify/completion.go",
            "internal/client/controlplane.go",
            "internal/agent_test.go",
        ]
        for rel in expected:
            self.assertTrue((go_root / rel).is_file(), f"Missing Node Agent file: {rel}")

        go_mod = (go_root / "go.mod").read_text(encoding="utf-8")
        self.assertIn("module github.com/cycliclab/chrome-group-control/services/node-agent", go_mod)
        self.assertIn("go 1.24", go_mod)


if __name__ == "__main__":
    unittest.main()
