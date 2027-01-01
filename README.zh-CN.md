# dsh-chrome-fleet

面向多节点 Linux Chrome 集群编排的无状态 **DeepSeek Harness（`dsh 0.3.0-rc.5`）** 插件，后端由独立 Go `1.24` 控制面、Headscale `v0.29.9` 零信任组网与纯出站 Node Agent（回环 Selkies `v2.3.1`）组成。

[English](./README.md) | 简体中文

## 兼容性

| 组件 | 版本要求 |
| --- | --- |
| DeepSeek Harness | `0.3.0-rc.5`（精确锁定，暂不面向 `0.4.x`） |
| Node.js | `^24.22.3 \|\| >=26.13.1` |
| Peer 依赖 | `@deepseek-ai/cordis ^4.2.0`、`react ^19.0.0` |
| 控制面协议 | `X-CGC-Protocol-Version: 1` |
| 许可证 | MIT |

## 安装与加载

`packages/dsh-plugin` 为私有工作区包，直接从源码构建加载（不发布至 npm）：

```bash
git clone https://github.com/cycliclab/dsh-chrome-fleet.git
cd dsh-chrome-fleet
npm --prefix packages/dsh-plugin install
npm --prefix packages/dsh-plugin run build
dsh plugin --profile web add ./packages/dsh-plugin
```

验证插件配置加载：

```bash
dsh web --dump-config
```

## 配置

在 `cordis.patch.yml`（或 DSH `Settings -> Plugins`）中仅配置控制面地址与 Operator Token：

```yaml
- insert:
    - id: chrome-group-control
      name: '@cycliclab/dsh-chrome-group-control'
      config:
        controlPlaneUrl: 'https://control-plane.tailnet.ts.net:8443'
        apiToken: '${CGC_API_TOKEN}'
        requireBroadcastApproval: true
```

## 核心特性

- **无状态瘦客户端**：本地不存储节点清单、租约、任务队列或 SSH/Tailscale 密钥；`dsh web` 重启不中断云端在途任务。
- **静态 WebP 群控墙**：在 `sidebar.panellist` 挂载 `GroupControlWall`，仅拉取按需静态 WebP `<img>`（支持 `ETag`/`304`），无实时视频流。
- **广播二次审批门禁**：多节点批量下发强制显式确认（`403 APPROVAL_REQUIRED`）。
- **墙内配置面板**：在群控墙内直接读写全局 `FleetSettings` 与单节点 `chrome_profile_dir` / `chrome_download_dir`，兼容非回环 Tailnet 浏览器来源（#9103）。
- **产物下载代理**：通过 `GET /api/plugins/chrome-group-control/tasks/:id/artifacts/:filename` 安全下载经校验的任务产物。

## 自托管后端部署

1. **零信任组网（`deploy/headscale/`、`deploy/derper/`）**：Headscale `v0.29.9` + Litestream `0.5.17`、fail-closed 独立 `derper` 中继与 4 标签 HuJSON `grants` 隔离策略（`tag:controller`、`tag:chrome-node`、`tag:operator`、`tag:ops`）。
2. **独立控制面（`services/control-plane/`、`deploy/control-plane/`）**：Go `1.24` 守护进程 + PostgreSQL 16（`CGC_DATABASE_URL`、`FOR UPDATE SKIP LOCKED`、`fence_token BIGINT`）、`role=worker` mTLS RBAC、Prometheus `GET /metrics`、Canary 灰度 REST API、产物下载接口与独立 Streamable HTTP MCP（`/mcp`）。
3. **纯出站 Node Agent（`services/node-agent/`、`deploy/selkies/`、`deploy/node-agent/`）**：零入站端口，Selkies `v2.3.1` 仅绑定 `127.0.0.1`，任务级纯净 `google-chrome-stable`（零 CDP 参数）、2 至 5 秒修饰键看门狗与本地 `CompletionSpec` 验收。
4. **灰度升级与可选运维包（`deploy/node-installer/ansible/`、`deploy/optional-ops/`）**：Ed25519 + SHA-256 签名 `Ring 0 -> 1 -> 2` 灰度发布与 `/opt/cgc/releases/{slot-a,slot-b}` 原子回滚。可选 AWX + Receptor 与 Teleport `tag:ops` 位于 `deploy/optional-ops/`。

## 无残留卸载

```bash
dsh plugin --profile web remove @cycliclab/dsh-chrome-group-control
```

同时移除 `cordis.patch.yml` 中对应的 `insert:` 配置项即可。

## 校验与测试

```bash
npm run typecheck && npm run build && npm test
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 scripts/lint-headscale-policy.py deploy/headscale/policy.hujson
python3 scripts/security-audit.py
python3 scripts/verify-hygiene.py --require-dist
```

## 许可证

MIT，详见 [`LICENSE`](./LICENSE)。
