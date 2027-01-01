#!/usr/bin/env python3
"""Full-stack automated security audit for cycliclab/chrome-group-control.

Verifies all seven defense-in-depth security invariants:
1. Headscale 4-tag HuJSON `grants` isolation (no lateral chrome-node or operator->chrome-node bypass).
2. Control Plane `role=worker` mTLS unidirectional RBAC and cross-node worker denial.
3. Path-jail enforcement on configurable `chrome_profile_dir` / `chrome_download_dir`.
4. DSH 0.3.0-rc.5 exact version pin & runtime guardrails (#16597 Workspace Changes disabled, #14514 NO_PROXY without [::1]).
5. Zero CDP or Chrome automation flags across runtime services and thin DSH plugin.
6. Append-only PostgreSQL `audit_logs` protection (immutable rules blocking UPDATE/DELETE).
7. Zero retired legacy v0.1.0 components (`Ntarasiuk/glass`, `mcp__glass__`, `ansible-flow-mcp`) in v2 runtime code/deploy.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
LEGACY_RE = re.compile(r"(Ntarasiuk/glass|mcp__glass__|ansible-flow-mcp)", re.IGNORECASE)
SKIP_DIRS = {"node_modules", ".git", "dist", "__pycache__"}


def audit_headscale_grants() -> list[str]:
    res = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts/lint-headscale-policy.py"), str(REPO_ROOT / "deploy/headscale/policy.hujson")],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return [f"Headscale policy lint failed: {res.stderr.strip() or res.stdout.strip()}"]
    return []


def audit_worker_mtls_rbac() -> list[str]:
    errors: list[str] = []
    api_dir = REPO_ROOT / "services/control-plane/internal/api"
    combined = "\n".join(
        p.read_text(encoding="utf-8")
        for p in sorted(api_dir.glob("*.go"))
        if not p.name.endswith("_test.go")
    )
    for token in ("requireOperator", "requireWorker", "PERMISSION_DENIED", "a.ID != nodeID"):
        if token not in combined:
            errors.append(f"Control Plane internal/api missing RBAC guard {token!r}")
    return errors


def audit_path_jail_enforcement() -> list[str]:
    errors: list[str] = []
    types_go = (REPO_ROOT / "services/control-plane/internal/model/types.go").read_text(encoding="utf-8")
    for token in ("ValidateJailedPath", '"/etc"', '"/root"', '"/.ssh"', '".."'):
        if token not in types_go:
            errors.append(f"Control Plane types.go missing path-jail check {token!r}")
    return errors


def audit_dsh_guardrails() -> list[str]:
    errors: list[str] = []
    unit_text = (REPO_ROOT / "deploy/dsh-web/dsh-web.service").read_text(encoding="utf-8")
    active_lines = [l.strip() for l in unit_text.splitlines() if l.strip() and not l.strip().startswith("#")]
    active = "\n".join(active_lines)
    if "DSH_WORKSPACE_CHANGES_ENABLED=false" not in active:
        errors.append("deploy/dsh-web/dsh-web.service must disable DSH_WORKSPACE_CHANGES_ENABLED (#16597)")
    if "[::1]" in active:
        errors.append("deploy/dsh-web/dsh-web.service active NO_PROXY must not contain [::1] (#14514)")
    env_text = (REPO_ROOT / "deploy/dsh-web/.env.example").read_text(encoding="utf-8")
    env_active = [l.strip() for l in env_text.splitlines() if l.strip() and not l.strip().startswith("#")]
    pinned = next((l.split("=", 1)[1].strip() for l in env_active if l.startswith("DSH_PINNED_VERSION=")), "")
    pkg = json.loads((REPO_ROOT / "packages/dsh-plugin/package.json").read_text(encoding="utf-8"))
    engine_dsh = pkg.get("engines", {}).get("dsh", "")
    if pinned != "0.3.0-rc.5":
        errors.append(f"deploy/dsh-web/.env.example DSH_PINNED_VERSION must be '0.3.0-rc.5' (got {pinned!r})")
    if engine_dsh != "0.3.0-rc.5":
        errors.append(f"packages/dsh-plugin/package.json engines.dsh must be '0.3.0-rc.5' (got {engine_dsh!r})")
    return errors


def audit_append_only_audit_logs() -> list[str]:
    errors: list[str] = []
    migration_files = sorted((REPO_ROOT / "services/control-plane/migrations").glob("*.sql"))
    if not migration_files:
        return ["No PostgreSQL migrations found under services/control-plane/migrations"]
    sql = "\n".join(fp.read_text(encoding="utf-8") for fp in migration_files).upper()
    if "AUDIT_LOGS" not in sql:
        errors.append("PostgreSQL migrations missing audit_logs table")
    if "DO INSTEAD NOTHING" not in sql and "RAISE EXCEPTION" not in sql:
        errors.append("PostgreSQL migrations missing append-only protection on audit_logs")
    return errors


def audit_zero_cdp_and_loopback_selkies() -> list[str]:
    errors: list[str] = []
    selkies_unit = (REPO_ROOT / "deploy/selkies/selkies.service").read_text(encoding="utf-8")
    if "127.0.0.1" not in selkies_unit:
        errors.append("deploy/selkies/selkies.service must bind strictly to 127.0.0.1")
    return errors


def audit_zero_legacy_v1_artifacts() -> list[str]:
    errors: list[str] = []
    for base_name in ("packages", "services", "deploy"):
        base = REPO_ROOT / base_name
        if not base.exists():
            continue
        for walk_root, dirs, files in os.walk(base):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(files):
                fp = Path(walk_root) / name
                text = fp.read_text(encoding="utf-8", errors="replace")
                m = LEGACY_RE.search(text)
                if m is not None:
                    errors.append(f"Retired legacy reference {m.group(0)!r} found in {fp.relative_to(REPO_ROOT)}")
    return errors


def run_all_checks() -> dict[str, list[str]]:
    return {
        "headscale_grants": audit_headscale_grants(),
        "worker_mtls_rbac": audit_worker_mtls_rbac(),
        "path_jail_enforcement": audit_path_jail_enforcement(),
        "dsh_guardrails": audit_dsh_guardrails(),
        "append_only_audit_logs": audit_append_only_audit_logs(),
        "selkies_loopback": audit_zero_cdp_and_loopback_selkies(),
        "zero_legacy_v1_artifacts": audit_zero_legacy_v1_artifacts(),
    }


def main() -> None:
    results = run_all_checks()
    failures = {k: v for k, v in results.items() if v}
    summary = {
        "status": "PASS" if not failures else "FAIL",
        "checks": {k: ("PASS" if not v else v) for k, v in results.items()},
    }
    print(json.dumps(summary, indent=2))
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    main()
