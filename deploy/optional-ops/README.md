# Optional Enterprise Ops Pack (`deploy/optional-ops/`)

This directory contains **strictly opt-in** enterprise operations manifests for **100–500+ node fleets** or regulated environments:

1. **`awx-receptor/`** — Ansible AWX + Receptor resilient execution mesh backed by PostgreSQL for large-scale OS and `google-chrome-stable` fleet orchestration.
2. **`teleport/`** — Teleport break-glass audited SSH gateway running under Headscale `tag:ops` with short-lived CA certificates, reverse tunnels, immutable JSON audit logs, and enhanced session recording.

## Zero Core Coupling Guarantee

- Disabling or deleting `deploy/optional-ops/` has **zero impact** on the core Cloud Control Plane (`deploy/control-plane/`), Outbound Node Agents (`services/node-agent/`), or the `@cycliclab/dsh-chrome-group-control` thin DSH plugin (`packages/dsh-plugin/`).
- Fleets of 10–100 nodes should use the lean core path: Control-Plane-coordinated signed A/B binary canary rollouts (`Ring 0 -> Ring 1 -> Ring 2`) and stateless Ansible CLI playbooks under `deploy/node-installer/ansible/`.
