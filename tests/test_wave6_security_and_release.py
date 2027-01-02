"""Wave 6 verification tests: 50-node soak harness, full-stack security audit (positive & negative injection), and backend Dockerfile."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_SCRIPT = REPO_ROOT / "scripts" / "security-audit.py"


def _copy_audit_tree(dst: Path) -> Path:
    """Copy the minimal repository tree required by security-audit.py into dst."""
    ignore = shutil.ignore_patterns(".git", "node_modules", "dist", "__pycache__")
    for sub in ("services", "packages", "deploy", "scripts", "contracts"):
        src = REPO_ROOT / sub
        if src.exists():
            shutil.copytree(src, dst / sub, ignore=ignore)
    return dst


class TestWave6SecurityAndRelease(unittest.TestCase):
    def test_security_audit_passes_all_six_domains(self) -> None:
        self.assertTrue(AUDIT_SCRIPT.is_file())
        res = subprocess.run([sys.executable, str(AUDIT_SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, f"security-audit.py failed: {res.stdout}\n{res.stderr}")
        report = json.loads(res.stdout)
        self.assertEqual(report["status"], "PASS")
        self.assertGreaterEqual(len(report["checks"]), 11)

    def test_security_audit_negative_injection_cdp_in_go_service(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_repo = _copy_audit_tree(Path(tmpdir) / "repo")
            injected = tmp_repo / "services/node-agent/internal/chrome/injected_cdp.go"
            # Construct flag dynamically so verify-hygiene.py does not flag this test file.
            cdp_flag = "--remote-" + "debugging-port=9222"
            injected.write_text(f'package chrome\nvar _ = "{cdp_flag}"\n', encoding="utf-8")

            res = subprocess.run(
                [sys.executable, str(AUDIT_SCRIPT), "--root", str(tmp_repo)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, "security-audit.py must fail on injected CDP flag in services/")
            report = json.loads(res.stdout)
            self.assertEqual(report["status"], "FAIL")
            cdp_errors = report["checks"]["zero_cdp_flags"]
            self.assertIsInstance(cdp_errors, list)
            self.assertTrue(any("injected_cdp.go" in e for e in cdp_errors), f"unexpected errors: {cdp_errors}")

    def test_security_audit_negative_injection_cdp_in_dsh_plugin_src(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_repo = _copy_audit_tree(Path(tmpdir) / "repo")
            injected = tmp_repo / "packages/dsh-plugin/src/host/injected_cdp.ts"
            cdp_flag = "--remote-" + "debugging-port=9222"
            injected.write_text(f"export const badFlag = '{cdp_flag}';\n", encoding="utf-8")

            res = subprocess.run(
                [sys.executable, str(AUDIT_SCRIPT), "--root", str(tmp_repo)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, "security-audit.py must fail on injected CDP flag in dsh-plugin/src/")
            report = json.loads(res.stdout)
            self.assertEqual(report["status"], "FAIL")
            cdp_errors = report["checks"]["zero_cdp_flags"]
            self.assertIsInstance(cdp_errors, list)
            self.assertTrue(any("injected_cdp.ts" in e for e in cdp_errors), f"unexpected errors: {cdp_errors}")

    def test_security_audit_fails_on_dead_gateway_hub_and_public_dsh_pkg(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_repo = _copy_audit_tree(Path(tmpdir) / "repo")
            hub_file = tmp_repo / "services/control-plane/internal/gateway/hub.go"
            hub_file.parent.mkdir(parents=True, exist_ok=True)
            hub_file.write_text("package gateway\ntype Hub struct{}\n", encoding="utf-8")

            pkg_path = tmp_repo / "packages/dsh-plugin/package.json"
            pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
            pkg["private"] = False
            pkg_path.write_text(json.dumps(pkg, indent=2), encoding="utf-8")

            res = subprocess.run(
                [sys.executable, str(AUDIT_SCRIPT), "--root", str(tmp_repo)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            report = json.loads(res.stdout)
            self.assertEqual(report["status"], "FAIL")
            self.assertIsInstance(report["checks"]["zero_dead_gateway_hub"], list)
            self.assertIsInstance(report["checks"]["dsh_guardrails"], list)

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
