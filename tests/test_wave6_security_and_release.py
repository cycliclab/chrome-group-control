"""Wave 6 verification tests: 50-node soak harness, full-stack security audit, and backend Dockerfile."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestWave6SecurityAndRelease(unittest.TestCase):
    def test_security_audit_passes_all_six_domains(self) -> None:
        script = REPO_ROOT / "scripts" / "security-audit.py"
        self.assertTrue(script.is_file())
        res = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, f"security-audit.py failed: {res.stdout}\n{res.stderr}")
        report = json.loads(res.stdout)
        self.assertEqual(report["status"], "PASS")
        self.assertGreaterEqual(len(report["checks"]), 7)

    def test_soak_harness_and_go_soak_test_exist(self) -> None:
        harness = REPO_ROOT / "scripts" / "soak-harness.sh"
        self.assertTrue(harness.is_file())
        self.assertTrue(os.access(harness, os.X_OK), "scripts/soak-harness.sh must be executable")
        self.assertTrue((REPO_ROOT / "services/control-plane/internal/soak/soak_test.go").is_file())

    def test_backend_dockerfile_and_no_github_workflows(self) -> None:
        dockerfile = REPO_ROOT / "services/control-plane/Dockerfile"
        self.assertTrue(dockerfile.is_file())
        df_text = dockerfile.read_text(encoding="utf-8")
        self.assertIn("golang:1.24", df_text)
        self.assertIn("distroless/static-debian12:nonroot", df_text)
        self.assertIn("CGO_ENABLED=0", df_text)
        self.assertFalse((REPO_ROOT / ".github/workflows").exists(), "GitHub Actions workflows must remain removed")


if __name__ == "__main__":
    unittest.main()
