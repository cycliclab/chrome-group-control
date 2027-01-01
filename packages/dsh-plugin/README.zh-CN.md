# `@cycliclab/dsh-chrome-group-control`

面向 **Chrome Group Control v2** 的无状态 DeepSeek Harness（`@deepseek-ai/dsh@0.3.0-rc.4`）瘦客户端插件（私有仓库包，从源码本地构建加载）。

## 本地构建与加载

```bash
npm --prefix packages/dsh-plugin install
npm --prefix packages/dsh-plugin run build
dsh plugin add ./packages/dsh-plugin
```

在 `cordis.patch.yml`（或 DSH `Settings -> Plugins`）中仅配置两个连接字段：

```yaml
- insert:
    - id: chrome-group-control
      name: '@cycliclab/dsh-chrome-group-control'
      config:
        controlPlaneUrl: 'https://control-plane.tailnet.ts.net:8443'
        apiToken: '${CGC_API_TOKEN}'
        requireBroadcastApproval: true
```

验证配置加载：

```bash
dsh web --dump-config
```

## 核心特性

- **100% 无状态瘦客户端**：不在 DSH 内存或 `~/.dsh/settings.yaml` 中保存节点清单、租约、任务队列或 SSH/Tailscale 凭据，`dsh web` 重启零中断在途任务。
- **零视频流静态 WebP 群控墙**：仅通过按需静态 WebP `<img>` 展示节点画面（支持 `ETag` / `304 Not Modified`），多节点广播强制二次确认（`403 APPROVAL_REQUIRED`）。
- **墙内集群与节点配置面板**：在 `GroupControlWall` 内直接查看与修改全局 `FleetSettings` 及单节点 `chrome_profile_dir` / `chrome_download_dir`，在非回环 Tailnet 浏览器来源下完整可用（#9103）。
- **协议版本协商**：所有请求注入 `X-CGC-Protocol-Version: 1`，遇到 `426 Upgrade Required` 时在界面显式提示升级。

## 无残留卸载

```bash
dsh plugin remove @cycliclab/dsh-chrome-group-control
```

移除 `cordis.patch.yml` 中对应的 `insert:` 片段即可清理全部本地引用。
