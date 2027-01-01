# Chrome Group Control（v2 生产级控制面架构）

面向多节点 Linux Chrome 集群的生产级编排方案：由 **Headscale `v0.29.9` 零信任组网**、**独立 Go `1.24` 控制面 + PostgreSQL 16**、**纯出站 Node Agent + 回环 Selkies `v2.3.1`** 以及 **100% 无状态 DeepSeek Harness（`dsh 0.3.0-rc.4`）瘦客户端插件**（`packages/dsh-plugin`）组成。

[English Documentation](./README.md)

## 第一部分 — 本地源码加载 DSH 瘦客户端插件

在任意运行 Node `^24.22.3 || >=26.13.1` 的 `@deepseek-ai/dsh@0.3.0-rc.4` Headless 实例上直接从仓库构建并加载插件：

```bash
npm --prefix packages/dsh-plugin install
npm --prefix packages/dsh-plugin run build
dsh plugin add ./packages/dsh-plugin
```

在 `cordis.patch.yml`（或 DSH `Settings -> Plugins`）中仅填写云端控制面地址与 Operator Bearer Token：

```yaml
- insert:
    - id: chrome-group-control
      name: '@cycliclab/dsh-chrome-group-control'
      config:
        controlPlaneUrl: 'https://control-plane.tailnet.ts.net:8443'
        apiToken: '${CGC_API_TOKEN}'
        requireBroadcastApproval: true
```

验证配置并通过侧边栏 `sidebar.panellist` 打开 `GroupControlWall`：

```bash
dsh web --dump-config
```

- **零本地集群状态**：`dsh web` 通过 `deploy/dsh-web/rss-watchdog.sh` 优雅重启时，零中断云端在途任务。
- **零视频流静态 WebP 群控墙**：仅拉取按需静态 WebP `<img>`（支持 `ETag` / `304`），多节点广播强制二次确认（`403 APPROVAL_REQUIRED`）。
- **墙内集群与节点配置面板**：在 `GroupControlWall` 内直接配置全局 `FleetSettings` 及单节点 `chrome_profile_dir` / `chrome_download_dir`，在非回环 Tailnet 浏览器来源下完整可用（#9103）。

## 第二部分 — 自托管控制面与节点集群部署

1. **零信任组网与中继（`deploy/headscale/`、`deploy/derper/`）**
   - 锁定 Headscale `v0.29.9` + Litestream `0.5.17` 持续备份；fail-closed 独立 `derper`（`-verify-client-url-fail-open=false`）与 4 标签 HuJSON `grants` 策略，禁止 `chrome-node` 横向互通及 `operator -> chrome-node` 直连绕过。
2. **独立云端控制面（`services/control-plane/`、`deploy/control-plane/`）**
   - Go `1.24` 标准库守护进程 + PostgreSQL 16（`SELECT ... FOR UPDATE SKIP LOCKED`、`fence_token BIGINT`、有界背压 `gateway.Hub`、单向 `role=worker` mTLS RBAC、HMAC-SHA256 产物上传授权与操作员产物下载、Prometheus `/metrics`、Canary 灰度 REST API、静态 WebP 帧缓存、独立 Streamable HTTP MCP `/mcp`、`X-CGC-Protocol-Version: 1`）。
3. **纯出站 Node Agent 与纯净 Chrome 运行时（`services/node-agent/`、`deploy/selkies/`、`deploy/node-agent/`）**
   - 零入站监听端口（`deploy/selkies/verify-loopback.sh`），Selkies `v2.3.1` 强制绑定 `127.0.0.1`，任务级纯净 `google-chrome-stable` 生命周期（空闲 0 Chrome 进程、零 CDP 参数）、2–5 秒修饰键看门狗与本地声明式 `CompletionSpec` 验收。
4. **签名灰度与可选企业运维包（`deploy/node-installer/ansible/`、`deploy/optional-ops/`）**
   - Ed25519 + SHA-256 签名 `Ring 0 -> Ring 1 -> Ring 2` 灰度发布与 `/opt/cgc/releases/{slot-a,slot-b}` 原子自动回滚（绝不触碰 Chrome 用户目录）。
   - 10–100 节点直接使用轻量无状态 Ansible CLI；100–500+ 节点或强合规场景可按需启用 `deploy/optional-ops/`（Ansible AWX + Receptor 与 Teleport `tag:ops`）。

## 安全审计与验证门禁

```bash
python3 scripts/lint-headscale-policy.py deploy/headscale/policy.hujson
python3 scripts/security-audit.py
python3 scripts/verify-hygiene.py --require-dist
```

## 许可证

MIT — 详见 [`LICENSE`](./LICENSE)。
