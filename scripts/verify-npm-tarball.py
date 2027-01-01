#!/usr/bin/env python3
"""Wave 7 npm tarball cleanliness & <500 KB unpacked size gate for @cycliclab/dsh-chrome-group-control."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_DIR = REPO_ROOT / "packages" / "dsh-plugin"
MAX_UNPACKED_BYTES = 500 * 1024  # 500 KB strict budget

REQUIRED_FILES = {
    "package.json",
    "cordis.patch.yml",
    "config/cordis.patch.example.yml",
    "README.md",
    "README.zh-CN.md",
    "LICENSE",
    "CHANGELOG.md",
    "dist/host/index.js",
    "dist/client/index.js",
    "dist/shared/index.js",
}

FORBIDDEN_PREFIXES = ("services/", "deploy/", "openspec/", "tests/", ".github/", ".env")
FORBIDDEN_SUFFIXES = (".node", ".so", ".dll", ".dylib", ".exe", ".pem", ".key")


def verify_tarball(plugin_dir: Path = PLUGIN_DIR) -> dict:
    proc = subprocess.run(
        ["npm", "pack", "--dry-run", "--json"],
        cwd=str(plugin_dir),
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    if not isinstance(data, list) or not data:
        raise RuntimeError("Unexpected empty output from npm pack --dry-run --json")

    info = data[0]
    unpacked_size = int(info.get("unpackedSize", 0))
    files = {entry["path"] for entry in info.get("files", [])}

    errors: list[str] = []
    if unpacked_size <= 0 or unpacked_size > MAX_UNPACKED_BYTES:
        errors.append(
            f"Unpacked size {unpacked_size} bytes exceeds budget {MAX_UNPACKED_BYTES} bytes (500 KB)."
        )

    missing = sorted(REQUIRED_FILES - files)
    if missing:
        errors.append(f"Missing required files in npm tarball: {missing}")

    for rel in sorted(files):
        lower = rel.lower()
        if any(lower.startswith(prefix) for prefix in FORBIDDEN_PREFIXES):
            errors.append(f"Forbidden path leaked into npm tarball: {rel}")
        if any(lower.endswith(suffix) for suffix in FORBIDDEN_SUFFIXES):
            errors.append(f"Forbidden binary/secret artifact in npm tarball: {rel}")

    if errors:
        raise RuntimeError("\n".join(errors))

    return {
        "name": info.get("name"),
        "version": info.get("version"),
        "entryCount": len(files),
        "unpackedSize": unpacked_size,
        "budgetBytes": MAX_UNPACKED_BYTES,
    }


def main() -> None:
    try:
        summary = verify_tarball()
    except Exception as exc:
        print(f"::error::{exc}", file=sys.stderr)
        sys.exit(1)
    print(json.dumps({"status": "PASS", **summary}, indent=2))


if __name__ == "__main__":
    main()
