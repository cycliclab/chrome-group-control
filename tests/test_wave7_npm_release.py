"""Wave 7 verification tests: private local DSH plugin packaging, docs separation, and OpenSpec archive."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_DIR = REPO_ROOT / "packages" / "dsh-plugin"


class TestWave7DocsAndArchive(unittest.TestCase):
    def test_plugin_is_private_and_npm_publishing_is_removed(self) -> None:
        pkg = json.loads((PLUGIN_DIR / "package.json").read_text(encoding="utf-8"))
        self.assertTrue(pkg.get("private"))
        self.assertNotIn("publishConfig", pkg)
        for removed in (
            ".github/workflows/release-plugin.yml",
            ".github/workflows/release.yml",
            "scripts/verify-npm-tarball.py",
        ):
            self.assertFalse((REPO_ROOT / removed).exists(), f"npm release file should be removed: {removed}")
        for rel in ("README.md", "README.zh-CN.md", "LICENSE", "CHANGELOG.md"):
            self.assertTrue((PLUGIN_DIR / rel).is_file(), f"Missing packages/dsh-plugin/{rel}")

    def test_root_readmes_separate_plugin_setup_and_fleet_deployment(self) -> None:
        en = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        zh = (REPO_ROOT / "README.zh-CN.md").read_text(encoding="utf-8")
        self.assertIn("## Install", en)
        self.assertIn("## Compatibility", en)
        self.assertIn("## Self-Hosted Backend Deployment", en)
        self.assertNotIn("verify-npm-tarball.py", en)
        self.assertIn("## 安装与加载", zh)
        self.assertIn("## 兼容性", zh)
        self.assertIn("## 自托管后端部署", zh)
        self.assertNotIn("verify-npm-tarball.py", zh)

    def test_openspec_v2_change_is_archived(self) -> None:
        active = REPO_ROOT / "openspec/changes/v2-production-control-plane"
        archived = REPO_ROOT / "openspec/changes/archive/2027-01-01-v2-production-control-plane"
        self.assertFalse(active.exists(), "Active v2-production-control-plane should be moved to archive")
        self.assertTrue((archived / "tasks.md").is_file())
        self.assertTrue((archived / "proposal.md").is_file())
        self.assertTrue((archived / "design.md").is_file())


if __name__ == "__main__":
    unittest.main()
