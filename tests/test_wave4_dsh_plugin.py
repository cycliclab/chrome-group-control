"""Wave 4 verification tests: Headless dsh web guardrails & @cycliclab/dsh-chrome-group-control contract."""

from __future__ import annotations

import json
import os
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DSH_WEB_DIR = REPO_ROOT / "deploy" / "dsh-web"
PLUGIN_DIR = REPO_ROOT / "packages" / "dsh-plugin"


def _active_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


class TestWave4DshWebDeploy(unittest.TestCase):
    def test_systemd_unit_guardrails(self) -> None:
        unit_path = DSH_WEB_DIR / "dsh-web.service"
        self.assertTrue(unit_path.is_file(), "deploy/dsh-web/dsh-web.service must exist")
        content = unit_path.read_text(encoding="utf-8")
        active = "\n".join(_active_lines(content))

        self.assertIn("DSH_WORKSPACE_CHANGES_ENABLED=false", active)
        self.assertIn("NO_PROXY=", active)
        self.assertNotIn("[::1]", active, "Active NO_PROXY directive must not contain bracketed [::1] (#14514)")
        self.assertIn("MemoryHigh=", active)
        self.assertIn("MemoryMax=", active)
        self.assertIn("dsh web", active)
        self.assertIn("NoNewPrivileges=yes", active)

    def test_env_example_pins_dsh_rc4_and_guardrails(self) -> None:
        env_path = DSH_WEB_DIR / ".env.example"
        self.assertTrue(env_path.is_file())
        content = env_path.read_text(encoding="utf-8")
        active = "\n".join(_active_lines(content))

        self.assertIn("DSH_PINNED_VERSION=0.3.0-rc.4", active)
        self.assertIn("DSH_WORKSPACE_CHANGES_ENABLED=false", active)
        self.assertIn("CGC_PROTOCOL_VERSION=1", active)
        self.assertNotIn("[::1]", active)

    def test_rss_watchdog_script_exists_and_executable(self) -> None:
        watchdog = DSH_WEB_DIR / "rss-watchdog.sh"
        self.assertTrue(watchdog.is_file())
        self.assertTrue(os.access(watchdog, os.X_OK), "rss-watchdog.sh must be executable")
        content = watchdog.read_text(encoding="utf-8")
        self.assertIn("VmRSS", content)
        self.assertIn("systemctl restart", content)


class TestWave4DshPluginContract(unittest.TestCase):
    def test_package_json_contract(self) -> None:
        pkg_path = PLUGIN_DIR / "package.json"
        self.assertTrue(pkg_path.is_file())
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))

        self.assertEqual(pkg["name"], "@cycliclab/dsh-chrome-group-control")
        self.assertEqual(pkg["type"], "module")
        self.assertEqual(pkg["publishConfig"], {"access": "public", "provenance": True})

        self.assertEqual(
            pkg["engines"],
            {
                "node": "^24.22.3 || >=26.13.1",
                "dsh": ">=0.3.0-rc.4 <0.4.0-0",
            },
        )
        self.assertEqual(
            pkg["peerDependencies"],
            {
                "@deepseek-ai/cordis": "^4.2.0",
                "react": "^19.0.0",
            },
        )

        expected_files = [
            "dist",
            "cordis.patch.yml",
            "config/cordis.patch.example.yml",
            "README.md",
            "README.zh-CN.md",
            "LICENSE",
            "CHANGELOG.md",
        ]
        self.assertEqual(pkg["files"], expected_files)

        exports = pkg["exports"]
        for key in (".", "./client", "./shared", "./package.json"):
            self.assertIn(key, exports)
        self.assertEqual(exports["."]["import"], "./dist/host/index.js")
        self.assertEqual(exports["./client"]["import"], "./dist/client/index.js")
        self.assertEqual(exports["./shared"]["import"], "./dist/shared/index.js")

    def test_cordis_patch_files_reference_scoped_package(self) -> None:
        for rel in ("cordis.patch.yml", "config/cordis.patch.example.yml"):
            fp = PLUGIN_DIR / rel
            self.assertTrue(fp.is_file(), f"Missing {rel}")
            data = yaml.safe_load(fp.read_text(encoding="utf-8"))
            self.assertIsInstance(data, list)
            self.assertEqual(data[0]["insert"][0]["name"], "@cycliclab/dsh-chrome-group-control")

    def test_zero_video_or_legacy_references_in_thin_plugin(self) -> None:
        forbidden_re = re.compile(
            r"(<video\b|<iframe\b|RTCPeerConnection|WebTransport|ansible-flow-mcp|\bglass\b)",
            re.IGNORECASE,
        )
        src_dir = PLUGIN_DIR / "src"
        self.assertTrue(src_dir.is_dir())
        files = sorted(src_dir.rglob("*"))
        self.assertGreater(len(files), 0)
        for fp in files:
            if not fp.is_file():
                continue
            text = fp.read_text(encoding="utf-8")
            match = forbidden_re.search(text)
            if match is not None:
                self.fail(
                    f"Forbidden pattern {match.group(0)!r} found in {fp.relative_to(REPO_ROOT)}"
                )


if __name__ == "__main__":
    unittest.main()
