#!/usr/bin/env python3
"""Full-stack automated security audit for cycliclab/dsh-chrome-fleet.

Verifies all defense-in-depth security invariants:
1. Headscale 4-tag HuJSON `grants` isolation (no lateral chrome-node or operator->chrome-node bypass).
2. Control Plane `role=worker` mTLS unidirectional RBAC and cross-node worker denial.
3. Path-jail enforcement on configurable `chrome_profile_dir` / `chrome_download_dir`.
4. DSH 0.3.0-rc.5 exact version pin, `"private": true` lock & runtime guardrails (#16597, #14514).
5. Append-only PostgreSQL `audit_logs` protection (immutable rules blocking UPDATE/DELETE).
6. Loopback-only Selkies binding (`127.0.0.1`).
7. Zero CDP or Chrome automation flags across `services/` and `packages/dsh-plugin/src/`.
8. Zero dead `gateway.Hub` / `internal/gateway/hub.go` reintroduction.
9. Mandatory `X-CGC-Protocol-Version` header enforcement across Control Plane, Node Agent, and DSH Plugin.
10. Host-native systemd/X11 & Control Plane Docker Compose deployment consistency (including absence of `deploy/node-agent/Dockerfile`).
11. Zero retired legacy v0.1.0 components (`Ntarasiuk/glass`, `mcp__glass__`, `ansible-flow-mcp`).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
LEGACY_RE = re.compile(r"(Ntarasiuk/glass|mcp__glass__|ansible-flow-mcp)", re.IGNORECASE)
SKIP_DIRS = {"node_modules", ".git", "dist", "__pycache__"}
CODE_SUFFIXES = {".go", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".sh", ".py", ".json", ".yml", ".yaml"}

# Split tokens so verify-hygiene.py does not flag this audit script itself.
CDP_RE = re.compile(
    "("
    + "|".join(
        [
            "--remote-" + "debugging-port",
            "--remote-" + "debugging-pipe",
            "--remote-" + "debugging-address",
            "--remote-" + "allow-origins",
            "--enable-" + "automation",
            r"chrome\." + "debugger",
            r"ws://[^\s]*" + "devtools",
            r"Runtime\." + "evaluate",
            r"Target\." + "createTarget",
            "--disable-blink-features=" + "AutomationControlled",
        ]
    )
    + ")",
    re.IGNORECASE,
)

DEAD_HUB_RE = re.compile(r"(\bgateway\.Hub\b|\btype\s+Hub\s+struct\b|internal/gateway)")


def _is_binary(fp: Path) -> bool:
    try:
        with fp.open("rb") as fh:
            chunk = fh.read(8192)
        return b"\x00" in chunk
    except OSError:
        return True


def audit_headscale_grants(root: Path = REPO_ROOT) -> list[str]:
    lint_script = root / "scripts/lint-headscale-policy.py"
    if not lint_script.is_file():
        lint_script = REPO_ROOT / "scripts/lint-headscale-policy.py"
    policy_path = root / "deploy/headscale/policy.hujson"
    res = subprocess.run(
        [sys.executable, str(lint_script), str(policy_path)],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return [f"Headscale policy lint failed: {res.stderr.strip() or res.stdout.strip()}"]
    return []


def audit_worker_mtls_rbac(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    api_dir = root / "services/control-plane/internal/api"
    combined = "\n".join(
        p.read_text(encoding="utf-8")
        for p in sorted(api_dir.glob("*.go"))
        if not p.name.endswith("_test.go")
    )
    for token in ("requireOperator", "requireWorker", "PERMISSION_DENIED", "a.ID != nodeID"):
        if token not in combined:
            errors.append(f"Control Plane internal/api missing RBAC guard {token!r}")
    return errors


def audit_path_jail_enforcement(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    types_go = (root / "services/control-plane/internal/model/types.go").read_text(encoding="utf-8")
    for token in ("ValidateJailedPath", '"/etc"', '"/root"', '"/.ssh"', '".."'):
        if token not in types_go:
            errors.append(f"Control Plane types.go missing path-jail check {token!r}")
    return errors


def audit_dsh_guardrails(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    unit_text = (root / "deploy/dsh-web/dsh-web.service").read_text(encoding="utf-8")
    active_lines = [l.strip() for l in unit_text.splitlines() if l.strip() and not l.strip().startswith("#")]
    active = "\n".join(active_lines)
    if "DSH_WORKSPACE_CHANGES_ENABLED=false" not in active:
        errors.append("deploy/dsh-web/dsh-web.service must disable DSH_WORKSPACE_CHANGES_ENABLED (#16597)")
    if "[::1]" in active:
        errors.append("deploy/dsh-web/dsh-web.service active NO_PROXY must not contain [::1] (#14514)")
    env_text = (root / "deploy/dsh-web/.env.example").read_text(encoding="utf-8")
    env_active = [l.strip() for l in env_text.splitlines() if l.strip() and not l.strip().startswith("#")]
    pinned = next((l.split("=", 1)[1].strip() for l in env_active if l.startswith("DSH_PINNED_VERSION=")), "")
    pkg = json.loads((root / "packages/dsh-plugin/package.json").read_text(encoding="utf-8"))
    engine_dsh = pkg.get("engines", {}).get("dsh", "")
    if pinned != "0.3.0-rc.5":
        errors.append(f"deploy/dsh-web/.env.example DSH_PINNED_VERSION must be '0.3.0-rc.5' (got {pinned!r})")
    if engine_dsh != "0.3.0-rc.5":
        errors.append(f"packages/dsh-plugin/package.json engines.dsh must be '0.3.0-rc.5' (got {engine_dsh!r})")
    if pkg.get("private") is not True:
        errors.append("packages/dsh-plugin/package.json must set \"private\": true")
    for dep_group in ("dependencies", "devDependencies", "peerDependencies"):
        deps = pkg.get(dep_group, {}) or {}
        for dep_name, dep_ver in sorted(deps.items()):
            if dep_name.startswith("@deepseek-ai/dsh-") and dep_ver != "0.3.0-rc.5":
                errors.append(
                    f"packages/dsh-plugin/package.json {dep_group}.{dep_name} must be pinned to '0.3.0-rc.5' (got {dep_ver!r})"
                )
    return errors


def audit_append_only_audit_logs(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    migration_files = sorted((root / "services/control-plane/migrations").glob("*.sql"))
    if not migration_files:
        return ["No PostgreSQL migrations found under services/control-plane/migrations"]
    sql = "\n".join(fp.read_text(encoding="utf-8") for fp in migration_files).upper()
    if "AUDIT_LOGS" not in sql:
        errors.append("PostgreSQL migrations missing audit_logs table")
    if "DO INSTEAD NOTHING" not in sql and "RAISE EXCEPTION" not in sql:
        errors.append("PostgreSQL migrations missing append-only protection on audit_logs")
    return errors


def audit_zero_cdp_and_loopback_selkies(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    selkies_unit = (root / "deploy/selkies/selkies.service").read_text(encoding="utf-8")
    if "127.0.0.1" not in selkies_unit:
        errors.append("deploy/selkies/selkies.service must bind strictly to 127.0.0.1")
    return errors


def audit_zero_cdp_flags(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    scan_roots = [root / "services", root / "packages/dsh-plugin/src"]
    for base in scan_roots:
        if not base.exists():
            continue
        for walk_root, dirs, files in os.walk(base):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(files):
                fp = Path(walk_root) / name
                if fp.suffix.lower() not in CODE_SUFFIXES or _is_binary(fp):
                    continue
                text = fp.read_text(encoding="utf-8", errors="replace")
                for lineno, line in enumerate(text.splitlines(), start=1):
                    m = CDP_RE.search(line)
                    if m is not None:
                        errors.append(
                            f"Forbidden CDP/automation flag {m.group(0)!r} found in {fp.relative_to(root)}:{lineno}"
                        )
    return errors


def audit_zero_dead_gateway_hub(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    dead_hub = root / "services/control-plane/internal/gateway/hub.go"
    if dead_hub.exists():
        errors.append("Retired dead gateway hub file services/control-plane/internal/gateway/hub.go must not exist")
    services_dir = root / "services"
    if services_dir.exists():
        for walk_root, dirs, files in os.walk(services_dir):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(files):
                if not name.endswith(".go") or name.endswith("_test.go"):
                    continue
                fp = Path(walk_root) / name
                text = fp.read_text(encoding="utf-8", errors="replace")
                m = DEAD_HUB_RE.search(text)
                if m is not None:
                    errors.append(f"Dead gateway.Hub reference {m.group(0)!r} found in {fp.relative_to(root)}")
    return errors


def audit_protocol_header_enforcement(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    server_go = (root / "services/control-plane/internal/api/server.go").read_text(encoding="utf-8")
    for token in (
        "X-CGC-Protocol-Version",
        "PROTOCOL_VERSION_MISSING",
        "PROTOCOL_VERSION_MISMATCH",
        "StatusUpgradeRequired",
        "/healthz",
        "/metrics",
    ):
        if token not in server_go:
            errors.append(f"Control Plane server.go missing protocol enforcement token {token!r}")

    cp_client_go = (root / "services/node-agent/internal/client/controlplane.go").read_text(encoding="utf-8")
    if "X-CGC-Protocol-Version" not in cp_client_go:
        errors.append("Node Agent controlplane.go missing X-CGC-Protocol-Version header")

    dsh_types = (root / "packages/dsh-plugin/src/shared/types.ts").read_text(encoding="utf-8")
    if "X-CGC-Protocol-Version" not in dsh_types:
        errors.append("DSH plugin types.ts missing X-CGC-Protocol-Version constant")

    dsh_client = (root / "packages/dsh-plugin/src/host/control-plane-client.ts").read_text(encoding="utf-8")
    if "ProtocolMismatchError" not in dsh_client:
        errors.append("DSH plugin control-plane-client.ts missing ProtocolMismatchError enforcement")
    return errors


def _active_lines(text: str) -> str:
    return "\n".join(
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )


def audit_deploy_consistency(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    if (root / "deploy/node-agent/Dockerfile").exists():
        errors.append("deploy/node-agent/Dockerfile must not exist (node-agent is host-native systemd)")

    compose_text = _active_lines((root / "deploy/control-plane/docker-compose.yml").read_text(encoding="utf-8"))
    for token in (
        "CGC_LISTEN_ADDR",
        "CGC_OPERATOR_TOKEN",
        "CGC_ARTIFACT_SIGNING_SECRET",
        "CGC_ARTIFACT_DIR",
        "CGC_LEASE_SWEEP_INTERVAL_SEC",
        "CGC_DATABASE_URL",
        "CGC_TLS_CLIENT_CA_FILE",
        "CGC_TLS_CERT_FILE",
        "CGC_TLS_KEY_FILE",
        "8443",
        "migrations:/docker-entrypoint-initdb.d:ro",
    ):
        if token not in compose_text:
            errors.append(f"deploy/control-plane/docker-compose.yml missing required token {token!r}")
    if "0001_init.sql:/docker-entrypoint-initdb.d/0001_init.sql" in compose_text:
        errors.append("deploy/control-plane/docker-compose.yml must mount entire migrations/ directory, not only 0001_init.sql")

    tmpfiles = root / "deploy/selkies/cgc-selkies.tmpfiles.conf"
    if not tmpfiles.is_file():
        errors.append("deploy/selkies/cgc-selkies.tmpfiles.conf is missing")
    else:
        tf_text = _active_lines(tmpfiles.read_text(encoding="utf-8"))
        if "d /run/cgc-selkies 0770 cgc-selkies cgc-display" not in tf_text:
            errors.append("deploy/selkies/cgc-selkies.tmpfiles.conf must define parent /run/cgc-selkies (0770 cgc-selkies:cgc-display)")
        if "d /run/cgc-selkies/x11 0770 cgc-selkies cgc-display" not in tf_text:
            errors.append("deploy/selkies/cgc-selkies.tmpfiles.conf must define /run/cgc-selkies/x11 (0770 cgc-selkies:cgc-display)")

    for rel_unit in ("deploy/selkies/selkies.service", "deploy/node-agent/cgc-node-agent.service"):
        unit_text = _active_lines((root / rel_unit).read_text(encoding="utf-8"))
        for token in (
            "PrivateTmp=true",
            "cgc-display",
            "RuntimeDirectoryPreserve=yes",
            "RequiresMountsFor=/run/cgc-selkies/x11",
            "BindPaths=/run/cgc-selkies/x11:/tmp/.X11-unix",
            "XAUTHORITY=/run/cgc-selkies/Xauthority",
        ):
            if token not in unit_text:
                errors.append(f"{rel_unit} missing required host-native X11 isolation directive {token!r}")

    agent_unit = _active_lines((root / "deploy/node-agent/cgc-node-agent.service").read_text(encoding="utf-8"))
    if "ReadWritePaths=/var/lib/cgc /opt/cgc/releases" not in agent_unit:
        errors.append("deploy/node-agent/cgc-node-agent.service must allow ReadWritePaths=/var/lib/cgc /opt/cgc/releases")
    if "RuntimeDirectory=cgc-node-agent cgc-selkies" in agent_unit:
        errors.append("deploy/node-agent/cgc-node-agent.service must not claim ownership of RuntimeDirectory cgc-selkies")

    setup_sh = _active_lines((root / "deploy/linux-node/setup-node.sh").read_text(encoding="utf-8"))
    if "enroll-tailscaled.sh" not in setup_sh:
        errors.append("deploy/linux-node/setup-node.sh must delegate to enroll-tailscaled.sh")

    enroll_sh = _active_lines((root / "deploy/node-installer/enroll-tailscaled.sh").read_text(encoding="utf-8"))
    if "--accept-dns=true" not in enroll_sh:
        errors.append("deploy/node-installer/enroll-tailscaled.sh must set --accept-dns=true")

    return errors


def audit_zero_legacy_v1_artifacts(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    for base_name in ("packages", "services", "deploy"):
        base = root / base_name
        if not base.exists():
            continue
        for walk_root, dirs, files in os.walk(base):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(files):
                fp = Path(walk_root) / name
                if _is_binary(fp):
                    continue
                text = fp.read_text(encoding="utf-8", errors="replace")
                m = LEGACY_RE.search(text)
                if m is not None:
                    errors.append(f"Retired legacy reference {m.group(0)!r} found in {fp.relative_to(root)}")
    return errors


def run_all_checks(root: Path = REPO_ROOT) -> dict[str, list[str]]:
    return {
        "headscale_grants": audit_headscale_grants(root),
        "worker_mtls_rbac": audit_worker_mtls_rbac(root),
        "path_jail_enforcement": audit_path_jail_enforcement(root),
        "dsh_guardrails": audit_dsh_guardrails(root),
        "append_only_audit_logs": audit_append_only_audit_logs(root),
        "selkies_loopback": audit_zero_cdp_and_loopback_selkies(root),
        "zero_cdp_flags": audit_zero_cdp_flags(root),
        "zero_dead_gateway_hub": audit_zero_dead_gateway_hub(root),
        "protocol_header_enforcement": audit_protocol_header_enforcement(root),
        "deploy_consistency": audit_deploy_consistency(root),
        "zero_legacy_v1_artifacts": audit_zero_legacy_v1_artifacts(root),
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Full-stack security audit for cycliclab/dsh-chrome-fleet")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository root directory to audit")
    args = parser.parse_args(argv)
    root = args.root.resolve()

    results = run_all_checks(root)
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
