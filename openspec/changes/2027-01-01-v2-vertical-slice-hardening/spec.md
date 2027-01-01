# Specification: `cycliclab/dsh-chrome-fleet` v2 垂直切片加固与全量功能重构规格书 (v1.1)

- **Status**: `Confirmed` (`v1.1` — 已合入 `md-review` 全部 P0/P1/P2 修复)
- **Baseline Commit**: `main` @ `8dd4e19`
- **Mode / Steps Run**: `swarm` (`in-your-own-words` -> `sharpen` + `reframe` -> `arena` -> `interrogate` -> `Universal SOP Spec` -> `md-review` 6 维复审与修订)
- **Slicing**: `9 Independent Execution Slices` (`S0`–`S6`, `S7a`, `S7b`)

## 1. Goal, Scope, and Non-Goals

- **Problem**：`cycliclab/dsh-chrome-fleet` 已完成 Wave 1–9 基础骨架与 PG16 集成测试，但全量审查与实码红队验证暴露出 9 项 P0 级安全/分布式状态机/实机部署阻塞缺陷（Worker 提权、`fence_token` 伪造覆盖、Dead-Man's Timer 空转、同步任务阻塞租约续期、路径沙箱符号链接逃逸、`CompletionSpec` 脏文件与符号链接越狱、Canary A/B 未接线、Docker/Systemd X11 实机无法启动、死代码 `gateway.Hub`）及 6 项 P1 级契约与 DSH UI 缺口。本规格书在不破坏架构红线的前提下，将全部修复与能力补齐重组为 9 个按依赖排序、可独立验收的垂直功能切片。
- **Goals**：
  1. 彻底闭环全部 7 项已确认架构决策（见 Section 2 决策基线表）、9 项 P0 阻塞项与 6 项 P1 缺口。
  2. 将实码对抗验证（14 项复现问题）与 `md-review` 逻辑复审（3 项 P0 规格漏洞）全部固化为不可变约束与自动化回归门禁。
  3. 交付 9 个垂直切片（`S0`–`S6`, `S7a`, `S7b`），每个切片自带接口契约、代码范围与客观验证命令。
- **Non-Goals**：
  - 不发布任何公共或私有 npm 包（保持 `"private": true` 与本地源码挂载 `dsh plugin --profile web add ./packages/dsh-plugin`）。
  - 不引入 CDP / WebDriver / 页面 DOM 注入，不回退到 Wayland / `labwc` 或 distroless 容器运行 `node-agent`。
  - 不修改上游 `DeepSeek Harness (0.3.0-rc.5)`、`Headscale` 或 `Selkies (v2.3.1)` 源码。
  - 不在 DSH Host 单进程中代理 WebRTC/QUIC 视频流或引入有状态帧缓存。
- **Hard Constraints & Coding Hygiene**：
  - **版本锁定**：DSH 精确锁定 `0.3.0-rc.5`，Cordis 锁定 `~4.2.1`，Go 工具链锁定 `1.24.x`（`github.com/jackc/pgx/v5@v5.8.0`），PostgreSQL 锁定 `16`，Selkies 锁定 `v2.3.1`。
  - **Fail-Closed**：`CGC_ALLOW_DEV_AUTH_HEADERS != "true"` 时，空 `CGC_DATABASE_URL` 或同时缺少 `CGC_OPERATOR_TOKEN` 与 `CGC_TLS_CLIENT_CA_FILE` 必须非零退出。
  - **协议头强制**：全部 REST 与 `/mcp` 路由（仅 `/healthz`、`/metrics` 豁免；若未来开启 CORS 须先放行 `OPTIONS`）强制要求 `X-CGC-Protocol-Version: 1`（缺失返回 `400`，不匹配返回 `426`）。
  - **编码与零 CDP 卫生**：Go 代码全部通过 `go vet` 与 `go test -race ./...`；TypeScript 保持 `strict: true`；运行时源码严禁直接书写 `--remote-debugging-port`、`--enable-automation`、`puppeteer`、`playwright` 等明文字面量（防御性校验规则需使用分段拼接避免触发静态扫描误报）。
  - **统一错误体与日志**：Control Plane 所有非 2xx JSON 响应统一为 `{"error":"<UPPER_SNAKE_CODE>","message":"<human_readable>"}`（版本冲突附加 `"supported_version":"1"`）；结构化日志统一携带 `request_id`、`node_id`、`task_id`、`fence_token` 字段，禁止打印明文 Token/Secret/PAT。
  - **性能与资源基线**：单 Control Plane 实例目标承载 50–100 个在线节点；静态帧 `304 Not Modified` 代理 P95 延迟 `< 50ms`；单帧上限 `4 MiB`，单任务产物上限 `64 MiB`（流式落盘），Canary 更新包上限 `128 MiB`，租约 TTL `45s`，任务默认超时 `120s`（允许范围 `[5, 3600]`），Dead-Man's Timer 范围 `[2s, 5s]`（默认 `3s`）。

## 2. Architecture Overview, Roles, and Confirmed Decisions

### 2.1 End-to-End Topology & Role Ownership

```text
[Operator Browser: DSH GroupControlWall (S7a/S7b)]
   │  HTTP JSON + If-None-Match (Browser-side ETag/Blob cache)
   ▼
[DSH Host Thin Proxy (Stateless, X-CGC-Protocol-Version: 1)]
   │  HTTPS :8443 (Bearer Operator Token / mTLS)
   ▼
[Control Plane (Go 1.24) + PostgreSQL 16 (0001..0003)]
   ▲  Outbound-Only HTTPS :8443 over Headscale WireGuard Mesh (mTLS Worker)
   │  POST /api/v1/worker/nodes/{id}/lease (Heartbeat + Task Pull + Config + Canary)
[Node Agent (Go 1.24, systemd cgc-agent:cgc-display)]
   ├── Loopback HTTP (127.0.0.1) ──▶ [Selkies v2.3.1 + Xvfb :99 (cgc-selkies:cgc-display)]
   └── Task-Scoped Process (-pgid) ─▶ [google-chrome-stable (Zero-CDP, Jailed Profile/Download)]
```

| Actor / Component | Primary Responsibility | Trust Boundary |
|---|---|---|
| **Operator (DSH Web UI / MCP)** | 查看节点与静态帧、下发任务/动作、查询持久化任务与审计日志、操作 Canary 灰度发布与回滚 | 持有 Operator Token 或客户端证书；不得直接连接 Worker 节点控制端口 |
| **DSH Thin Proxy (`packages/dsh-plugin`)** | 无状态转发控制面 API 与 `If-None-Match`/`304`；挂载 `sidebar.panellist` 单入口 | 零视频流代理、零有状态帧缓存、`"private": true` |
| **Control Plane (`services/control-plane`)** | 唯一事实源（PG16）、租约与双表 Fencing 仲裁、任务派发、审计日志不可变留存、Canary 租约健康判定 | 仅监听 `:8443`，生产 Fail-Closed，严禁接受 Worker 提权 |
| **Node Agent (`services/node-agent`)** | 独立心跳续期、异步执行零 CDP 浏览器任务、Dead-Man 释放、路径沙箱与产物上传、A/B 自升级 | 仅出站拉取；信任收窄（拒绝服务端扩大本地路径白名单） |
| **CI Gatekeeper (`.github/workflows/ci.yml`)** | 运行 Go `-race`、PG16 集成测试、DSH Vitest、`docker compose config`、`lint-headscale-policy.py` 与含负向自测的 `security-audit.py` | 阻断任何 CDP 注入、协议头缺失或部署配置漂移合入 `main` |

### 2.2 Confirmed Decisions & Core Concepts

| Decision / Term | Locked Rule |
|---|---|
| **D1 · DSH 锁定与分发** | 精确锁定 `DSH 0.3.0-rc.5`、`Cordis ~4.2.1`、`"private": true`、本地源码安装，零 npm 发布 |
| **D2 · 唯一传输模型** | 正式 v1 传输为出站心跳拉取（`POST /api/v1/worker/nodes/{id}/lease` -> `ClaimQueuedTasks`）；彻底移除死代码 `gateway.Hub` |
| **D3 · Fail-Closed 与协议头** | 禁用 dev auth 时空 DB 或无认证源必须非零退出；所有非豁免路由强制 `X-CGC-Protocol-Version: 1` |
| **D4 · 宿主机原生 X11 隔离** | 宿主机 systemd 运行 `google-chrome-stable` + `Xvfb`/Selkies `v2.3.1` + `cgc-node-agent`，共享 `cgc-display` 组与 `/run/cgc-selkies/x11` 绑定 `/tmp/.X11-unix`；删除 distroless Dockerfile 与 `labwc`/Wayland 脚本 |
| **D5 · 动态配置与 `CompletionSpec`** | Control Plane 经 `LeaseResponse.node_config` 下发目录配置；双端符号链接安全 `ValidateJailedPath`（拒绝 `"/"`）；下载按 `<download_dir>/<task_id>/` 隔离并对齐 `polling` 契约 |
| **D6 · Canary A/B 自升级** | `abslot.go` 接入 `node-agent`；`canary_rollouts` 持久化 32 字节 `public_key`；Ring `0->1->2` 健康由 PG16 `node_leases` 推导，失联自动回滚 |
| **D7 · DSH UI 完整度** | 拆分为核心交互墙（`S7a`：自动轮询 + 浏览器 `ETag`/`304`、持久化任务列表、键盘/滚轮/导航/`CompletionSpec`）与运维面板（`S7b`：审计日志 + Canary 面板） |

## 3. Selected Design and Trade-Offs

- **Chosen Architecture / Approach**：经 3 路独立方案评审（Arena 交叉评分 `23/25` vs `21/25` vs `19/25`）与 3 路实码对抗验证，确定以 **统一单迁移文件 + 领域内聚 9 切片** 为架构主干：
  1. **单迁移 `0003_slice_hardening.sql`**：使用 `CHECK (...) NOT VALID` 兼容历史不可变审计表触发器 `trg_audit_logs_immutable`，同文件补齐 `canary_rollouts.public_key BYTEA`（32 字节约束）与 `idx_fleet_tasks_list` 索引。
  2. **双表严格等值 Fencing + 背压 + 409 短路**：`TransitionTask`、`handleWorkerArtifactGrant`、`handleWorkerArtifactUpload` 均锁定 `fleet_tasks FOR UPDATE` 并强制 `req.fence_token == nodes.fence_token == fleet_tasks.fence_token`；`LeaseRequest` 携带 `max_claim` 防止本地 `taskCh` 满队丢任务；`reportResultWithRetry` 遇 `409` 立即终止重试。
  3. **宿主机原生 X11 持久挂载**：保留 `PrivateTmp=true` 加固，通过 `/etc/tmpfiles.d/cgc-selkies.conf` 预创建 `/run/cgc-selkies/x11`（`0770 cgc-selkies cgc-display`），配合 `RuntimeDirectoryPreserve=yes` 与 `BindPaths=/run/cgc-selkies/x11:/tmp/.X11-unix` 彻底消除重启竞态。
  4. **Canary 幂等状态机**：通过 `LeaseResponse.desired_release` 与 `LeaseRequest` 升级遥测形成闭环，版本/槽位一致时 no-op 杜绝重启死循环。
  5. **无状态 DSH 代理 + 前端 DAG 解耦**：Host 代理仅透传 `If-None-Match`/`304`，`ETag` 与 `Blob` 缓存留在浏览器端；`S7a` 不受 `S6` 阻塞。
- **Rejected Alternatives**：
  - *自定义 `CGC_X11_SOCKET_DIR` 或借用 `XDG_RUNTIME_DIR` 共享 X11*：标准 X11 客户端连接 `DISPLAY=:99` 固定访问 `/tmp/.X11-unix/X99`，未绑定 `/tmp/.X11-unix` 在实机失效。
  - *仅用 `RuntimeDirectory=cgc-selkies` 而不配 `tmpfiles.d`*：systemd 挂载 `BindPaths` 早于 `ExecStartPre`，重启后缺少 `/run/cgc-selkies/x11` 会直接 `ENOENT` 启动失败。
  - *在 DSH Host 单例 `ControlPlaneClient` 内缓存帧*：违背无状态原则且会引发多会话串帧。
  - *将 `default_task_timeout_sec` 上限放到 `86400`*：24 小时超时会拖垮租约回收，维持 `[5, 3600]` 上限。

## 4. New & Modified API Contracts (Quick Reference)

| Endpoint / Wire Struct | Request / Query | Response / Wire Payload | Error Codes & Invariants |
|---|---|---|---|
| `GET /api/v1/tasks` (`S1`/`S7a`) | `?node_id=<id>&state=<state>&limit=<1..200,default 50>&before=<cursor>` | `200`: `{"tasks":[Task...],"next_cursor":"<opaque_or_empty>"}`（排序 `created_at DESC, id DESC`） | `400 INVALID_QUERY`、`401`/`403`、`426`；使用 `idx_fleet_tasks_list` |
| `POST /api/v1/worker/nodes/{id}/lease` (`S1`/`S2`/`S6`) | 新增可选字段：`max_claim` (`int >= 0`, 默认 `1`, 忙时 `0`)、`agent_version`、`active_slot` (`"slot-a"\|"slot-b"\|""`)、`upgrade_state` (`"idle"\|"staged"\|"succeeded"\|"failed"\|"rolled_back"`)、`upgrade_error` | `200` `LeaseResponse` 新增：`node_config: {chrome_profile_dir, chrome_download_dir, allowed_root_prefixes[]}`、`desired_release?: {rollout_id, version, action: "upgrade"\|"rollback", artifact_url, sha256, signature_b64, public_key_b64}` | Worker 发送非空且非 `"worker"` 的 `role` 返回 `403 PERMISSION_DENIED` + `DENIED` 审计；`max_claim==0` 时仅续租不派发任务 |
| `GET /api/v1/canary/rollouts` (`S6`/`S7b`) | `?status=<pending\|active\|completed\|rolled_back>&limit=<1..100,default 20>` | `200`: `{"rollouts":[CanaryRollout...]}`（含 `current_ring`, `ring_health`, `status`, `version`） | `400`/`401`/`403`/`426` |
| `POST /api/v1/canary/rollouts/{id}/advance` & `/rollback` (`S6`/`S7b`) | `advance`: `{}`；`rollback`: `{"reason":"<string>"}` | `200`: 更新后的 `CanaryRollout` 对象 | `404 NOT_FOUND`、`409 INVALID_STATE`（如租约不健康禁止推进，已终态禁止重复推进） |

## 5. Verified Risks and Boundary Handling

以下 14 项实码复现风险与 3 项逻辑复审 P0 均已映射到对应垂直切片（详细实现步骤见 Section 6）：

| Risk / Failure Mode | Proof / Trigger Condition | Target Slice |
|---|---|---|
| Worker 提权 + `MemoryStore` 清空节点目录 | 实码复现：`POST /lease` 带 `role="controller-local"` 返回 `200` 并改写角色，且 `memory.go` 清空 `chrome_profile_dir`/`chrome_download_dir` | `S1` |
| 伪造高 `fence_token` 覆盖任务租约 | 实码复现：`TransitionTask(fence+999)` 返回 `<nil>` 并覆写 `fleet_tasks.fence_token` | `S1` |
| 产物授权/上传绕过 Fencing 且未校验 `taskID` | 实码复现：过期后 `artifact-grant(fence+100)` 与 `taskID="..evil"` 均返回 `200`，无 `fence` 上传返回 `201` | `S1`, `S4` |
| `MemoryStore` 8 处小写审计值违背 DB 约束 | 实码扫描：`memory.go` 8 处写入 `"allow"`/`"deny"`，与 `chk_audit_logs_decision_v2` 冲突 | `S0` |
| 缺失 `X-CGC-Protocol-Version` 未拦截 | 实码探测：`GET /api/v1/nodes` 与 `POST /mcp` 缺头均返回 `200` | `S0` |
| 双端 `ValidateJailedPath` 根目录与符号链接逃逸 | 实码复现：Control Plane 放行 `prefixes=["/"]`；`node-agent` 放行指向 `/etc` 的符号链接及不存在子路径 | `S2` |
| `deadman.Watchdog` 静默丢弃 `"Control_L"` | 实码复现：`PressModifier("Control_L")` 后 `held_mods=[]`，超时未释放修饰键 | `S3` |
| `chrome.LifecycleManager` 停机泄露子进程 | 实码复现：阻塞进程超时无 `SIGKILL`，且 `ActiveCount()` 误归零 | `S3` |
| `CompletionSpec` 脏文件误判与符号链接逃逸 | 实码复现：`VerifyCompletion` 返回任务前旧文件，且 `os.Stat` 跟踪沙箱外符号链接并上传 | `S4` |
| 跨源 `UploadArtifactFile` 泄露控制面凭证 | 实码复现：向外部预签名 URL 上传时泄露 `X-CGC-Role` 与 `X-CGC-Actor-ID` | `S4` |
| `abslot.go` 符号链接绕过隔离 + 首装失败残留断链 | 实码复现：符号链接绕过 `NewSlotManager` 重叠检查；`prevSlot==""` 失败后 `current` 仍指向失败槽位 | `S6` |
| Docker Compose 9/9 环境变量失效 + 漏挂载迁移 | 实码比对：9 个非 PG 变量全无 `CGC_` 前缀（含 `SIGNING_SECRET`/`TLS_CA_FILE` 漂移），漏挂 `0002_canary_rollouts.sql` | `S5` |
| Systemd X11 隔离冲突 + 重启挂载竞态 + 用户错配 | 实码核查：`PrivateTmp=true` 与分立用户阻断 X11；`BindPaths` 子目录需 `tmpfiles.d`；`bootstrap-node.yml` 用 `cgc:cgc`；`setup-node.sh` 调不存在脚本；`--accept-dns=false` | `S5` |
| `security-audit.py` 对运行时 CDP 注入漏报 | 实码复现：向 `launcher.go` 注入 `--remote-debugging-port=9222` 后仍返回 `EXIT_CODE: 0` | `S5` |
| `taskCh` 满队丢任务与无限重试 / Canary 升级死循环 | `md-review` 逻辑复审定位：需 `max_claim` 背压、重试退避上限与 `desired_release` 同版本 no-op 保护 | `S1`, `S6` |

## 6. Objective Acceptance Criteria

- [ ] **契约与 Fail-Closed**：`CGC_ALLOW_DEV_AUTH_HEADERS=false` 下空 DB 或无认证源均非零退出；所有非豁免 REST/`/mcp` 路由缺 `X-CGC-Protocol-Version: 1` 返回 `400`、错版本返回 `426`；`0003_slice_hardening.sql` 在 PG16 干净执行且集成测试全绿。
- [ ] **零提权、强 Fencing 与背压**：Worker 提权返回 `403` + `DENIED` 审计；`TransitionTask`/`artifact-grant`/`artifact-upload` 在 `fence_token` 不等（`<` 或 `>`）时一律 `409`；长任务期间心跳零超时，忙时 `max_claim=0`，遇 `409` 立即停止重试。
- [ ] **沙箱、零 CDP 与跨源安全**：`ValidateJailedPath` 阻断 `"/"` 与符号链接逃逸；`deadman` 支持 X11 keysym 并在 2–5s 自动释放；`StopForTask` 在 5s 后 `-pgid` `SIGKILL` 回收；`CompletionSpec` 过滤脏文件与符号链接；同源上传保留协议头，跨源上传剥离全部凭证与协议头。
- [ ] **实机可部署与安全门禁**：`tmpfiles.d` + `RuntimeDirectoryPreserve=yes` + `BindPaths` 配置完整；`docker compose config`、`bash -n`、`lint-headscale-policy.py` 与含负向注入自测的 `scripts/security-audit.py` 在 CI 全绿。
- [ ] **Canary A/B 与 DSH UI 闭环**：`desired_release` 同版本/同槽位幂等跳过，验签失败/超 `128 MiB`/租约失联自动回滚；`GroupControlWall` 实现浏览器侧 `ETag`/`304` 轮询、分页持久化任务列表、全动作表单、审计日志与 Canary 灰度面板，保持 DSH `0.3.0-rc.5` 与 `"private": true`。

## 7. Execution SOP (9 Independent Vertical Slices)

依赖拓扑：
- 主干顺序：`S0` -> `S1` -> `S2` -> `S3` -> `S4`
- 并行分支：`S5`（依赖 `S0`）、`S6`（依赖 `S1`, `S2`, `S5`）、`S7a`（依赖 `S1`–`S4`，不阻塞于 `S6`）、`S7b`（依赖 `S6`, `S7a`）

### Slice S0: 契约对齐、Fail-Closed 启动、死代码清除与统一迁移

- **Prerequisites**: `none`（基于 `main` @ `8dd4e19`）
- **Scope**: `services/control-plane/cmd/control-plane/main.go`, `services/control-plane/internal/api/{server,operator_handlers}.go`, `services/control-plane/internal/gateway/`（删除）, `services/control-plane/internal/store/{postgres,memory}.go`, `services/control-plane/migrations/0003_slice_hardening.sql`, `contracts/protocol/v1/schema.json`, `openspec/specs/dsh-thin-client/spec.md`
- **SOP Steps**:
  1. 在 `main.go` 加入 Fail-Closed 校验：当 `CGC_ALLOW_DEV_AUTH_HEADERS != "true"` 且（`CGC_DATABASE_URL == ""` 或 `CGC_OPERATOR_TOKEN == "" && CGC_TLS_CLIENT_CA_FILE == ""`）时，输出明确错误并 `os.Exit(1)`。
  2. 在 `server.go` 协议中间件强制校验 `X-CGC-Protocol-Version: 1`（仅豁免 `/healthz`、`/metrics`）：缺失返回 `400 PROTOCOL_VERSION_MISSING`，不匹配返回 `426 PROTOCOL_VERSION_MISMATCH`；统一非 2xx JSON 错误体为 `{"error","message"}`。
  3. 删除死代码 `internal/gateway/hub.go` 及 `operator_handlers.go` 中的 `hub.Enqueue` 调用。
  4. 新增 `0003_slice_hardening.sql`：添加 `audit_logs` `chk_audit_logs_decision_v2 CHECK (decision IN ('ALLOWED', 'DENIED')) NOT VALID`、`canary_rollouts.public_key BYTEA`（32 字节约束）与 `idx_fleet_tasks_list` 索引；将 `postgres.go`（2 处）与 `memory.go`（8 处）全部审计写入统一为 `'ALLOWED'`/`'DENIED'`。
  5. 为 `UpdateSettings` 增加范围校验（`default_task_timeout_sec` 限制 `[5, 3600]`，禁止 `allowed_root_prefixes` 含 `"/"`）；同步 `contracts/protocol/v1/schema.json` 与 `openspec/specs/dsh-thin-client/spec.md`（锁定 `0.3.0-rc.5`、`"private": true`、无 `publishConfig`）。
- **Slice Verification**: `go test -race ./...` + PG16 执行 `0001`–`0003` 迁移与 `PostgresStore` 集成测试全绿。

### Slice S1: 身份防提权、双表严格 Fencing、任务列表 API 与异步租约心跳

- **Prerequisites**: `S0`
- **Scope**: `services/control-plane/internal/api/{worker_handlers,operator_handlers,mcp_handlers}.go`, `services/control-plane/internal/store/{postgres,memory}.go`, `services/node-agent/cmd/node-agent/main.go`, `services/node-agent/internal/client/control_plane.go`
- **SOP Steps**:
  1. 在 `POST /api/v1/worker/nodes/{id}/lease` 拦截提权：Worker 提交非空且非 `"worker"` 的 `role` 返回 `403 PERMISSION_DENIED` + `DENIED` 审计；删除 `postgres.go` `role = EXCLUDED.role`；修复 `memory.go` `UpsertNode` 保留既有 `role`、`chrome_profile_dir`、`chrome_download_dir`。
  2. 将 `TransitionTask`、`handleWorkerArtifactGrant` 升级为双表严格等值校验：锁定 `fleet_tasks FOR UPDATE`，要求 `req.fence_token == nodes.fence_token == fleet_tasks.fence_token`，不等返回 `409 STALE_FENCE_TOKEN`，删除 `fence_token = $3` 覆写并追加 SQL `WHERE id = $1 AND fence_token = $5`。
  3. 为 MCP `fleet_update_node_config` 补齐 `recordAudit`；实现 `GET /api/v1/tasks`（严格遵循 Section 4 契约：`node_id`/`state`/`limit` `[1..200]` 默认 `50`/`before` 游标、`created_at DESC, id DESC`、`{"tasks","next_cursor"}`）。
  4. 重构 `node-agent` 主循环：独立 `leaseLoop` goroutine 续租，有界 `taskCh`（默认容量 `1`，可配 `1..4`）驱动 `taskWorker`；`LeaseRequest` 携带 `max_claim = cap(taskCh) - len(taskCh)`（忙时传 `0`）；`reportResultWithRetry` 覆盖 `"failed"` 上报，采用 5 次指数退避（总计 `<= 30s`），遇 `409` 立即终止重试。
- **Slice Verification**: `go test -race ./...` 验证 Worker 提权 `403`、伪造高/低 `fence_token` `409`、`MemoryStore` 目录保留、`GET /api/v1/tasks` 游标分页、60s 长任务期间 `RenewLease` 零超时与 `max_claim=0` 不超额认领。

### Slice S2: 动态节点配置下发与双端符号链接安全路径沙箱

- **Prerequisites**: `S1`
- **Scope**: `services/control-plane/internal/model/types.go`, `services/control-plane/internal/api/worker_handlers.go`, `services/node-agent/internal/chrome/launcher.go`, `services/node-agent/cmd/node-agent/main.go`
- **SOP Steps**:
  1. 扩展 `LeaseResponse` 下发 `node_config`（`chrome_profile_dir`、`chrome_download_dir`、`allowed_root_prefixes`）。
  2. 双端 `ValidateJailedPath` 均拒绝 `"/"` 前缀；`node-agent` 侧解析最近存在祖先的 `filepath.EvalSymlinks` 并拼接剩余段，同样解析允许前缀的真实路径，拒绝任何越界或命中 `/etc`、`/root`、`/proc`、`/sys`、`/dev`、`.ssh` 的路径。
  3. `node-agent` 热加载 `node_config` 实行信任收窄：仅当服务端 `allowed_root_prefixes` 为本地 `CGC_ALLOWED_ROOT_PREFIXES` 的严格子集时才采纳；任务执行前统一校验 `profile_dir`、`download_dir` 与 `completion_spec.watch_dir`。
- **Slice Verification**: `go test -race ./...` 覆盖 `"/"` 拒绝、指向 `/etc` 的符号链接及不存在子路径拒绝、越界 `watch_dir` 拒绝、远端扩大前缀被拒。

### Slice S3: 零 CDP 交互闭环、Dead-Man's Timer 接线、进程组强杀与 4 MiB 帧上限

- **Prerequisites**: `S2`
- **Scope**: `services/node-agent/internal/deadman/watchdog.go`, `services/node-agent/internal/chrome/launcher.go`, `services/node-agent/internal/selkies/client.go`, `services/node-agent/cmd/node-agent/main.go`
- **SOP Steps**:
  1. 在 `deadman/watchdog.go` 增加 X11 修饰键 keysym 规范化映射（`Control_L`/`Control_R` -> `Control`、`Alt_L`/`Alt_R` -> `Alt`、`Shift_L`/`Shift_R` -> `Shift`、`Super_L`/`Meta_L` -> `Meta`），并将 `Watchdog` 接入 `node-agent` 全部键鼠动作流（`PressModifier`/`PressButton`/`Touch` + `defer ReleaseAll`），超时经 Selkies loopback 释放。
  2. `chrome/launcher.go` 启动 Chrome 设置 `SysProcAttr{Setpgid: true}` 并注入 `DISPLAY` 与 `XAUTHORITY`；`StopForTask` 执行 `SIGTERM` (`-pgid`) -> 5s 宽限 -> `SIGKILL` (`-pgid`) 并等待 `<-entry.done` 后再递减 `ActiveCount()`。
  3. 将 `selkies/client.go` 的 `maxFrameBytes` 统一为 `4 << 20`（4 MiB），双端 `default_task_timeout_sec` 默认值统一为 `120`。
- **Slice Verification**: `go test -race ./...` 覆盖 `PressModifier("Control_L") + PressButton("left")` 超时自动释放、忽略 `SIGTERM` 的进程组 5s 后 `SIGKILL` 彻底回收且 `ActiveCount()==0`、超 4 MiB 帧被拒。

### Slice S4: 隔离 `CompletionSpec`、流式产物上传与同/跨源协议头分流

- **Prerequisites**: `S3`
- **Scope**: `services/node-agent/internal/verify/completion.go`, `services/node-agent/internal/client/control_plane.go`, `services/control-plane/internal/api/worker_handlers.go`, `contracts/protocol/v1/schema.json`
- **SOP Steps**:
  1. `node-agent` 执行含 `CompletionSpec` 任务时默认将 Chrome 下载目录隔离至 `<download_dir>/<task_id>/`；显式指定共享 `watch_dir` 时先采任务前基线快照，忽略基线中未变更的旧文件。
  2. `verify/completion.go` 改用 `os.Lstat` + 符号链接安全校验拒绝越狱文件，并将 `schema.json` 文案统一为 `polling`。
  3. `handleWorkerArtifactUpload` 校验 `sanitizeFilename(taskID)` 与 HMAC 绑定的 `fence`（双表等值校验），改用 `io.LimitReader(r.Body, 64<<20+1)` 流式写入 `os.CreateTemp` + `Sync` + 原子 `Rename` 并边写边算 SHA-256。
  4. `node-agent` `UploadArtifactFile` 比对 `grant.UploadURL` 与 `c.baseURL` 的 `Host`：**同源**（内置上传接口）保留 `X-CGC-Protocol-Version: 1` 与 Worker 认证头；**跨源**（外部预签名存储）剥离 `Authorization`、`X-CGC-Role`、`X-CGC-Actor-ID` 与 `X-CGC-Protocol-Version`。
- **Slice Verification**: `go test -race ./...` 覆盖脏文件过滤、符号链接文件拒绝、同源上传保留协议头 `201`、跨源上传零凭证泄露、64 MiB 流式边界与 `taskID="..evil"` 返回 `400`。

### Slice S5: 宿主机原生 Systemd/X11 部署修复与全量安全审计门禁

- **Prerequisites**: `S0`
- **Scope**: `deploy/control-plane/docker-compose.yml`, `deploy/selkies/{selkies.service,.env.example,cgc-selkies.tmpfiles.conf}`, `deploy/node-agent/cgc-node-agent.service`, `deploy/node-agent/Dockerfile`（删除）, `deploy/linux-node/setup-node.sh`, `deploy/node-installer/enroll-tailscaled.sh`, `deploy/node-installer/ansible/bootstrap-node.yml`, `deploy/ansible/playbooks/bootstrap-chrome-node.yml`, `scripts/security-audit.py`, `.github/workflows/ci.yml`
- **SOP Steps**:
  1. 修复 `deploy/control-plane/docker-compose.yml`：端口改为 `8443`，9 个环境变量全部对齐 `main.go`（含 `CGC_ARTIFACT_SIGNING_SECRET`、`CGC_TLS_CLIENT_CA_FILE`），只读挂载整个 `migrations/` 目录，健康检查协议对齐 TLS/HTTP 配置。
  2. 修复宿主机原生 X11 服务隔离：新增 `deploy/selkies/cgc-selkies.tmpfiles.conf`（安装至 `/etc/tmpfiles.d/cgc-selkies.conf`，内容 `d /run/cgc-selkies/x11 0770 cgc-selkies cgc-display -`）；保持 `PrivateTmp=true` 与 `SELKIES_DISPLAY_BACKEND=xvfb`；在 `selkies.service` 与 `cgc-node-agent.service` 配置共享组 `cgc-display`、`RuntimeDirectory=cgc-selkies`、`RuntimeDirectoryPreserve=yes`、`RequiresMountsFor=/run/cgc-selkies/x11`、`BindPaths=/run/cgc-selkies/x11:/tmp/.X11-unix`、`XAUTHORITY=/run/cgc-selkies/Xauthority`；在 `cgc-node-agent.service` 放开 `ReadWritePaths=/var/lib/cgc /opt/cgc/releases`。
  3. 同步更新 `deploy/node-installer/ansible/bootstrap-node.yml` 用户/组（`cgc-agent`、`cgc-selkies`、`cgc-display`）并安装 `tmpfiles.d` 配置；删除 `deploy/node-agent/Dockerfile`；将 `bootstrap-chrome-node.yml` 迁回 X11/Xvfb；修复 `setup-node.sh` 调用 `enroll-tailscaled.sh` 并将 `enroll-tailscaled.sh` 改为 `--accept-dns=true`。
  4. 升级 `scripts/security-audit.py`：全量扫描 `services/` 与 `packages/dsh-plugin/src/` 的 CDP 标志、死 `gateway.Hub`、协议头强制、DSH 私有锁定与部署配置一致性；在 CI 增加负向注入自测（向临时拷贝注入 `--remote-debugging-port=9222` 必须返回非零退出码）。
- **Slice Verification**: `python3 scripts/security-audit.py`（正/负向双测）、`python3 scripts/lint-headscale-policy.py deploy/headscale/policy.hujson`、`bash -n deploy/linux-node/setup-node.sh deploy/node-installer/enroll-tailscaled.sh`、`docker compose -f deploy/control-plane/docker-compose.yml config` 全绿。

### Slice S6: Canary A/B 自升级闭环与租约健康自动回滚

- **Prerequisites**: `S1`, `S2`, `S5`
- **Scope**: `services/control-plane/internal/store/{postgres,memory}.go`, `services/control-plane/internal/api/{operator_handlers,worker_handlers}.go`, `services/node-agent/internal/updater/abslot.go`, `services/node-agent/cmd/node-agent/main.go`
- **SOP Steps**:
  1. Control Plane：`CreateCanaryRollout` 持久化 32 字节 Ed25519 `public_key`；实现 `GET /api/v1/canary/rollouts` 及 `advance`/`rollback` 端点（遵循 Section 4 契约）；Ring `0 -> 1 -> 2` 健康判定实时查询 `node_leases` 与节点上报的 `upgrade_state`，任一节点租约过期或上报 `failed` 时自动置为 `rolled_back` 并下发 `desired_release(action="rollback")`。
  2. `node-agent` `abslot.go`：`NewSlotManager` 先执行 `EvalSymlinks` 再校验与 `chrome_profile_dir` 零重叠；首次安装（`prevSlot == ""`）健康检查失败时清理 `current` 断链；下载更新包通过 `io.LimitReader` 限制 `<= 128 MiB`，严格校验 SHA-256 与 Ed25519 签名后原子切换符号链接。
  3. 将 `updaterLoop` 接入 `node-agent/main.go`：若 `desired_release.version == current_version`（或 `rollback` 目标槽位已激活）则直接 no-op 并在 `LeaseRequest` 上报 `upgrade_state="succeeded"`（或 `"rolled_back"`）防止无限重启；执行切换自检后触发受控重启。
- **Slice Verification**: `go test -race ./...`（含 PG16 集成测试）验证验签失败拒绝、超 128 MiB 拒绝、符号链接重叠拒绝、同版本幂等不重启、首次安装失败清理 `current`、租约失联自动回滚。

### Slice S7a: DSH `GroupControlWall` 核心交互墙（不阻塞于 Canary）

- **Prerequisites**: `S1`, `S2`, `S3`, `S4`
- **Scope**: `packages/dsh-plugin/src/host/{control-plane-client,index}.ts`, `packages/dsh-plugin/src/client/GroupControlWall.tsx`, `packages/dsh-plugin/src/shared/types.ts`, `packages/dsh-plugin/tests/host-and-client.test.ts`
- **SOP Steps**:
  1. 保持 DSH Host 代理无状态（复用已有 `If-None-Match` / `304` 透传）；浏览器端 `GroupControlWall.tsx` 移除帧 URL 的 `?v=` 参数，按 `framePollIntervalMs` 自动轮询（`document.hidden` 时暂停），在浏览器内存维护每节点 `ETag`、`Blob` URL 与 `captured_at` 新鲜度徽章，同步更新 `tests/host-and-client.test.ts`。
  2. Host 代理补充 `GET /tasks`（映射 `GET /api/v1/tasks`），`GroupControlWall.tsx` 加载并分页展示持久化任务历史。
  3. 补齐键盘输入、快捷键、滚轮、URL 导航与 `CompletionSpec` 可视化表单，接入 `POST /tasks` 下发与产物下载展示。
- **Slice Verification**: `cd packages/dsh-plugin && npm run typecheck && npm test && npm run build` + `python3 tests/test_wave4_dsh_plugin.py` 全绿。

### Slice S7b: DSH 运维控制台（审计日志 + Canary 灰度面板）

- **Prerequisites**: `S6`, `S7a`
- **Scope**: `packages/dsh-plugin/src/host/{control-plane-client,index}.ts`, `packages/dsh-plugin/src/client/GroupControlWall.tsx`, `packages/dsh-plugin/src/shared/types.ts`, `packages/dsh-plugin/tests/host-and-client.test.ts`
- **SOP Steps**:
  1. 在 `ControlPlaneClient` 与 `host/index.ts` 新增 Canary 代理路由（`GET /canary/rollouts`、`POST /canary/rollouts`、`POST /canary/rollouts/:id/advance`、`POST /canary/rollouts/:id/rollback`），透传 `X-CGC-Protocol-Version: 1`。
  2. 在 `GroupControlWall.tsx` 新增「审计日志」Tab（对接 `GET /audit`，展示操作者、动作、`ALLOWED`/`DENIED` 判定与时间过滤）与「Canary 灰度」Tab（创建发布、查看 Ring `0/1/2` 健康状态、推进与一键回滚）。
- **Slice Verification**: `cd packages/dsh-plugin && npm run typecheck && npm test && npm run build` 全绿。

## 8. Open Decisions

None（全部 7 项架构决策、6 项推荐默认值及 `md-review` 全部 P0/P1 修复均已落定）。

```text
SDG-SPEC-SUMMARY
Topic: cycliclab/dsh-chrome-fleet v2 垂直切片加固与全量功能重构 (v1.1) | Preset/Steps: full + md-review fix | Slices: 9 (S0-S6, S7a, S7b) | Verified Risks Mitigated: 17 | Open Decisions: 0 | Generated: 2027-01-01T13:15:00-07:00
```
