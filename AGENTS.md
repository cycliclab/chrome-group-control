# AGENTS.md — chrome-group-control 工程协作与架构红线

采用 Monorepo 管理私有无状态 DSH 插件（`packages/dsh-plugin/`）与独立后端底座。已归档的 OpenSpec 2.0 设计位于 `openspec/changes/archive/2027-01-01-v2-production-control-plane/`。

## 工程原则

不以 MVP 捷径牺牲生产稳定性，也不将重型三方运维平台强绑进轻量化 DSH 插件。保持「插件极轻可插拔、必选核心精简稳定、企业运维按需外挂」分层。

## 规则与强校验对照表

| 规则 | 强校验入口 |
| --- | --- |
| DSH 精确锁定 `0.3.0-rc.5`（禁升 `0.4.x`），禁用 Workspace Changes，`NO_PROXY` 不含 `[::1]` | `scripts/security-audit.py`、`tests/test_wave4_dsh_plugin.py` |
| `packages/dsh-plugin` 保持私有源码包（不发 npm、`private: true`、无 `publishConfig`） | `tests/test_wave4_dsh_plugin.py`、`tests/test_wave7_npm_release.py` |
| 零视频流（仅静态 WebP `<img>`），禁用 `Ntarasiuk/glass` 与 `ansible-flow-mcp` | `tests/test_wave4_dsh_plugin.py`、`scripts/security-audit.py` |
| Headscale `v0.29.9` + 4 标签 HuJSON `grants`（禁 `chrome-node` 横向互通与 `operator` 直连绕过） | `scripts/lint-headscale-policy.py`、`tests/test_wave1_mesh.py` |
| 控制面 `role=worker` mTLS 单向 RBAC、路径隔离、`audit_logs` 只追加、Selkies 回环绑定 `127.0.0.1` | `scripts/security-audit.py`、`tests/test_wave2_control_plane.py`、`tests/test_wave3_node_agent.py` |
| 仓库卫生与凭据防泄漏（禁提交 PAT、Key、密码、私网地址） | `scripts/verify-hygiene.py --require-dist` |

## 无法由代码完全自动化的判断准则

- **控制面状态独立于 DSH**：节点注册、租约、`fence_token` 与任务队列只托管于 `services/control-plane/`（Go 1.24 + PostgreSQL 16），不得移入 DSH 内存或本地 YAML。
- **零 CDP / 零 DOM 合成**：受控 Chrome（`google-chrome-stable`）使用独立持久化 `--user-data-dir`，不传 `--remote-debugging-port` 或 `--enable-automation`；交互走虚拟 HID / Selkies Computer Use API。
- **可选重型运维**：AWX + Receptor 与 Teleport 仅放在 `deploy/optional-ops/` 按需接入，不进入核心控制面依赖。
- **发版渠道**：仅通过 `backend-v*` 标签由 `.github/workflows/release-backend.yml` 发布控制面镜像与 Node Agent 二进制。
