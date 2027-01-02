#!/usr/bin/env bash
# Deprecated v0.1.0 entry script — redirected to v2 production node installer.
# Use `deploy/node-installer/enroll-tailscaled.sh` for unattended Headscale enrollment
# and `deploy/node-installer/ansible/bootstrap-node.yml` for OS + pure Chrome setup.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

echo "[cgc] deploy/linux-node/setup-node.sh is superseded by v2 node-installer."
echo "[cgc] Delegating to: ${REPO_ROOT}/deploy/node-installer/enroll-tailscaled.sh"
exec "${REPO_ROOT}/deploy/node-installer/enroll-tailscaled.sh" "$@"
