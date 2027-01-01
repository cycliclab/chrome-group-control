"""Wave 7 verification tests: npm OIDC Trusted Publishing, tarball cleanliness gate, docs, and OpenSpec archive."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_DIR = REPO_ROOT / "packages" / "dsh-plugin"


class TestWave7NpmReleaseAndArchive(unittest.TestCase):
    def test_plugin_allowlisted_docs_and_keywords(self) -> None:
        pkg = json.loads((PLUGIN_DIR / "package.json").read_text(encoding="utf-8"))
        for kw in ("dsh-market", "awesome-dsh-plugin", "dsh-plugin"):
            self.assertIn(kw, pkg.get("keywords", []))
        for rel in ("README.md", "README.zh-CN.md", "LICENSE", "CHANGELOG.md"):
            self.assertTrue((PLUGIN_DIR / rel).is_file(), f"Missing packages/dsh-plugin/{rel}")

    def test_release_plugin_workflow_uses_npm_oidc_provenance(self) -> None:
        wf_path = REPO_ROOT / ".github/workflows/release-plugin.yml"
        self.assertTrue(wf_path.is_file())
        raw = wf_path.read_text(encoding="utf-8")
        wf = yaml.safe_load(raw)
        self.assertEqual(wf["permissions"]["id-token"], "write")
        self.assertIn("plugin-v*", raw)
        self.assertIn("npm publish --provenance --access public", raw)
        self.assertIn("verify-npm-tarball.py", raw)

    def test_root_readmes_separate_plugin_install_and_fleet_deployment(self) -> None:
        en = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        zh = (REPO_ROOT / "README.zh-CN.md").read_text(encoding="utf-8")
        self.assertIn("@cycliclab/dsh-chrome-group-control", en)
        self.assertIn("30-Second DSH npm Plugin Install", en)
        self.assertIn("Self-Hosted Control Plane & Node Fleet Deployment", en)
        self.assertIn("@cycliclab/dsh-chrome-group-control", zh)
        self.assertIn("30 秒安装 DSH npm 插件", zh)
        self.assertIn("自托管控制面与节点集群部署", zh)

    def test_openspec_v2_change_is_archived(self) -> None:
        active = REPO_ROOT / "openspec/changes/v2-production-control-plane"
        archived = REPO_ROOT / "openspec/changes/archive/2027-01-01-v2-production-control-plane"
        self.assertFalse(active.exists(), "Active v2-production-control-plane should be moved to archive")
        self.assertTrue((archived / "tasks.md").is_file())
        self.assertTrue((archived / "proposal.md").is_file())
        self.assertTrue((archived / "design.md").is_file())

    def test_npm_tarball_gate_script_syntax(self) -> None:
        script = REPO_ROOT / "scripts/verify-npm-tarball.py"
        self.assertTrue(script.is_file())
        if (PLUGIN_DIR / "dist").is_dir():
            res = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"verify-npm-tarball.py failed: {res.stdout}\n{res.stderr}")
            out = json.loads(res.stdout)
            self.assertEqual(out["status"], "PASS")
            self.assertLessEqual(out["unpackedSize"], 500 * 1024)


if __name__ == "__main__":
    unittest.main()
