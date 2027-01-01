# Chrome Group Control (v2 Production Control Plane)

Production-grade multi-node Linux Chrome fleet orchestration with **zero-trust Headscale mesh**, **independent Go 1.24 Control Plane + PostgreSQL 16**, **outbound-only Node Agent + loopback Selkies v2.3.1**, and a **100% stateless DeepSeek Harness (`dsh 0.3.0-rc.4`) thin client plugin** (`packages/dsh-plugin`).

[中文文档](./README.zh-CN.md)

## Part 1 — Local DSH Thin Plugin Setup

Build and load the stateless thin client plugin directly from this repository into any `@deepseek-ai/dsh@0.3.0-rc.4` Headless instance running Node `^24.22.3 || >=26.13.1`:

```bash
npm --prefix packages/dsh-plugin install
npm --prefix packages/dsh-plugin run build
dsh plugin add ./packages/dsh-plugin
```

Configure only your Cloud Control Plane endpoint and Operator Bearer token in `cordis.patch.yml` (or DSH `Settings -> Plugins`):

```yaml
- insert:
    - id: chrome-group-control
      name: '@cycliclab/dsh-chrome-group-control'
      config:
        controlPlaneUrl: 'https://control-plane.tailnet.ts.net:8443'
        apiToken: '${CGC_API_TOKEN}'
        requireBroadcastApproval: true
```

Verify configuration and open `GroupControlWall` from `sidebar.panellist`:

```bash
dsh web --dump-config
```

- **Zero Local Fleet State**: Restarting `dsh web` (via `deploy/dsh-web/rss-watchdog.sh`) interrupts zero in-flight Chrome tasks.
- **Zero-Video-Stream Wall**: Static WebP `<img>` cards with `ETag`/`304` caching and explicit confirmation (`403 APPROVAL_REQUIRED`) for multi-node broadcasts.
- **In-Wall Fleet & Node Config Panel**: Edit `FleetSettings` and per-node `chrome_profile_dir` / `chrome_download_dir` directly inside `GroupControlWall`, even on non-loopback Tailnet browser origins (#9103).

## Part 2 — Self-Hosted Control Plane & Node Fleet Deployment

1. **Zero-Trust Mesh (`deploy/headscale/`, `deploy/derper/`)**
   - Headscale pinned to `v0.29.9` with continuous Litestream `0.5.17` replication.
   - Fail-closed standalone `derper` relays (`-verify-client-url-fail-open=false`) and 4-tag HuJSON `grants` policy (`tag:controller`, `tag:chrome-node`, `tag:operator`, `tag:ops`) blocking `chrome-node <-> chrome-node` lateral traffic and `operator -> chrome-node` bypasses.
2. **Cloud Control Plane (`services/control-plane/`, `deploy/control-plane/`)**
   - Independent Go `1.24` stdlib daemon + PostgreSQL 16 (`SELECT ... FOR UPDATE SKIP LOCKED`, `fence_token BIGINT`, bounded per-node backpressure `gateway.Hub`, strict unidirectional `role=worker` mTLS RBAC, HMAC-SHA256 artifact upload grants, operator artifact download, Prometheus `/metrics`, Canary rollout REST API, static WebP cache, standalone Streamable HTTP MCP at `/mcp`, `X-CGC-Protocol-Version: 1`).
3. **Outbound-Only Node Agent & Pure Chrome Runtime (`services/node-agent/`, `deploy/selkies/`, `deploy/node-agent/`)**
   - Zero inbound ports (`deploy/selkies/verify-loopback.sh`), Selkies `v2.3.1` bound strictly to `127.0.0.1`, task-scoped pure `google-chrome-stable` (zero idle Chrome processes, zero CDP flags), 2–5s modifier-key dead-man's timer, and local declarative `CompletionSpec` verifier.
4. **Canary Rollouts & Optional Enterprise Ops (`deploy/node-installer/ansible/`, `deploy/optional-ops/`)**
   - Signed Ed25519 + SHA-256 `Ring 0 -> Ring 1 -> Ring 2` canary rollouts with atomic `/opt/cgc/releases/{slot-a,slot-b}` rollback preserving Chrome profiles.
   - Stateless Ansible CLI playbooks for 10–100 nodes; strictly opt-in `deploy/optional-ops/` (Ansible AWX + Receptor & Teleport `tag:ops`) for 100–500+ scale.

## Security & Verification

```bash
python3 scripts/lint-headscale-policy.py deploy/headscale/policy.hujson
python3 scripts/security-audit.py
python3 scripts/verify-hygiene.py --require-dist
```

## License

MIT — see [`LICENSE`](./LICENSE).
