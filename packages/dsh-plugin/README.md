# `@cycliclab/dsh-chrome-group-control`

Stateless DeepSeek Harness (`@deepseek-ai/dsh@0.3.0-rc.4`) thin client plugin for **Chrome Group Control v2** (private workspace package, installed from source).

## Local Install

```bash
npm --prefix packages/dsh-plugin install
npm --prefix packages/dsh-plugin run build
dsh plugin add ./packages/dsh-plugin
```

Configure only two connection fields in `cordis.patch.yml` (or DSH `Settings -> Plugins`):

```yaml
- insert:
    - id: chrome-group-control
      name: '@cycliclab/dsh-chrome-group-control'
      config:
        controlPlaneUrl: 'https://control-plane.tailnet.ts.net:8443'
        apiToken: '${CGC_API_TOKEN}'
        requireBroadcastApproval: true
```

Verify cleanly:

```bash
dsh web --dump-config
```

## Highlights

- **100% Stateless Thin Client**: Holds zero fleet inventory, node leases, task queues, SSH keys, or Tailscale credentials locally. Restarting `dsh web` interrupts zero in-flight node tasks.
- **Zero-Video-Stream Static WebP Wall**: Renders node cards via on-demand static WebP `<img>` snapshots with `ETag` / `304 Not Modified` caching and explicit multi-node broadcast approval (`403 APPROVAL_REQUIRED`).
- **In-Wall Fleet & Node Configuration Panel**: Configure global `FleetSettings` and per-node `chrome_profile_dir` / `chrome_download_dir` directly in `GroupControlWall`, even from non-loopback Tailnet browser origins (#9103).
- **Strict Protocol Negotiation**: Injects `X-CGC-Protocol-Version: 1` on every call and surfaces clear upgrade guidance on `426 Upgrade Required`.

## Clean Uninstall

```bash
dsh plugin remove @cycliclab/dsh-chrome-group-control
```

Remove the `insert:` entry from `cordis.patch.yml` to leave zero residual state.

## Self-Hosted Control Plane & Fleet Deployment

See the monorepo root [`README.md`](https://github.com/cycliclab/chrome-group-control#readme) for Headscale `v0.29.9`, Go 1.24 Control Plane, Outbound Node Agent, and Selkies `v2.3.1` deployment guides.
