# dsh-chrome-fleet

Stateless **DeepSeek Harness (`dsh 0.3.0-rc.5`)** plugin for multi-node Linux Chrome fleet orchestration, backed by an independent Go `1.24` Control Plane, Headscale `v0.29.9` zero-trust mesh, and outbound-only Node Agents with loopback Selkies `v2.3.1`.

English | [简体中文](./README.zh-CN.md)

## Compatibility

| Component | Requirement |
| --- | --- |
| DeepSeek Harness | `0.3.0-rc.5` (pinned; `0.4.x` not targeted) |
| Node.js | `^24.22.3 \|\| >=26.13.1` |
| Peer dependencies | `@deepseek-ai/cordis ^4.2.0`, `react ^19.0.0` |
| Control Plane protocol | `X-CGC-Protocol-Version: 1` |
| License | MIT |

## Install

`packages/dsh-plugin` is a private workspace package installed directly from source (not published to npm):

```bash
git clone https://github.com/cycliclab/dsh-chrome-fleet.git
cd dsh-chrome-fleet
npm --prefix packages/dsh-plugin install
npm --prefix packages/dsh-plugin run build
dsh plugin --profile web add ./packages/dsh-plugin
```

Verify the plugin loads cleanly:

```bash
dsh web --dump-config
```

## Configuration

Add the plugin entry to `cordis.patch.yml` (or DSH `Settings -> Plugins`) with only the Control Plane URL and Operator token:

```yaml
- insert:
    - id: chrome-group-control
      name: '@cycliclab/dsh-chrome-group-control'
      config:
        controlPlaneUrl: 'https://control-plane.tailnet.ts.net:8443'
        apiToken: '${CGC_API_TOKEN}'
        requireBroadcastApproval: true
```

## Features

- **Stateless thin client**: Holds no fleet inventory, leases, task queues, or SSH/Tailscale keys locally. Restarting `dsh web` does not interrupt running Chrome tasks.
- **Static WebP fleet wall**: Renders `GroupControlWall` inside `sidebar.panellist` using on-demand static WebP `<img>` cards with `ETag`/`304` caching and zero video streaming.
- **Broadcast approval gate**: Multi-node task dispatch requires explicit operator confirmation (`403 APPROVAL_REQUIRED`).
- **In-wall configuration panel**: Edits global `FleetSettings` and per-node `chrome_profile_dir` / `chrome_download_dir` directly inside `GroupControlWall`, compatible with non-loopback Tailnet browser origins (#9103).
- **Artifact download proxy**: Downloads verified task artifacts via `GET /api/plugins/chrome-group-control/tasks/:id/artifacts/:filename`.

## Self-Hosted Backend Deployment

1. **Zero-trust mesh (`deploy/headscale/`, `deploy/derper/`)**: Headscale `v0.29.9` with Litestream `0.5.17`, fail-closed `derper` relays, and 4-tag HuJSON `grants` policy (`tag:controller`, `tag:chrome-node`, `tag:operator`, `tag:ops`).
2. **Control Plane (`services/control-plane/`, `deploy/control-plane/`)**: Go `1.24` daemon with PostgreSQL 16 (`CGC_DATABASE_URL`, `FOR UPDATE SKIP LOCKED`, `fence_token BIGINT`), mTLS `role=worker` RBAC, Prometheus `GET /metrics`, Canary rollout REST API, operator artifact download, and standalone Streamable HTTP MCP at `/mcp`.
3. **Node Agent (`services/node-agent/`, `deploy/selkies/`, `deploy/node-agent/`)**: Outbound-only Go `1.24` agent with zero inbound ports, loopback-only Selkies `v2.3.1` (`127.0.0.1`), task-scoped pure `google-chrome-stable` (zero CDP flags), 2 to 5 second modifier-key dead-man's timer, and local `CompletionSpec` verification.
4. **Canary rollouts & optional ops (`deploy/node-installer/ansible/`, `deploy/optional-ops/`)**: Ed25519 + SHA-256 `Ring 0 -> 1 -> 2` rollouts with atomic `/opt/cgc/releases/{slot-a,slot-b}` rollback. Optional AWX + Receptor and Teleport `tag:ops` live under `deploy/optional-ops/`.

## Uninstall

```bash
dsh plugin --profile web remove @cycliclab/dsh-chrome-group-control
```

Remove the corresponding `insert:` entry from `cordis.patch.yml`.

## Verification

```bash
npm run typecheck && npm run build && npm test
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 scripts/lint-headscale-policy.py deploy/headscale/policy.hujson
python3 scripts/security-audit.py
python3 scripts/verify-hygiene.py --require-dist
```

## License

MIT. See [`LICENSE`](./LICENSE).
