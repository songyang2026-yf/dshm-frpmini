# dshm-frpmini

[English](README.en.md) | 中文

纯 JS 的 frp 客户端（DSH 宿主侧插件）。在 HarmonyOS 上为 [DSH 控制台（dsh-console-hm）](https://www.npmjs.com/package/dsh-console-hm) 提供**公网隧道**，不依赖任何原生二进制。

> 一句话：鸿蒙跑不了 frpc，这个插件用 Node 在宿主进程里把 frp 客户端协议重新实现了一遍。

---

## 为什么需要它

DSH 控制台的「公网访问 / 异地配对」依赖 `frpc` 可执行文件。但在 HarmonyOS 端侧：

1. `frpc-bootstrap` 的平台表里没有 `openharmony-arm64`，自动下载直接判 `unsupported`；
2. 即使手动放入 `linux-arm64` 的 frpc，鸿蒙沙箱也会因**代码签名**拒绝执行未签名的第三方 ELF；
3. 因此控制台的隧道永远起不来，手机只能在局域网内连接。

本插件绕开了「执行原生二进制」这一层：直接跑在 DSH 宿主的 Node 进程里，用纯 JS 实现 frp 客户端协议，把 `frps` 的流量转发到本机 `127.0.0.1:8899`（控制台的 LAN 服务）。

## 原理

```
手机(公网) → frps:7000 → [本插件] → 127.0.0.1:8899 → DSH 控制台
```

实现要点（对应 `lib/index.js`）：

- **传输**：TCP + TLS（默认自签/过期证书很常见，因此用 TOFU 指纹固定）
- **多路复用**：yamux 客户端（frp 默认 `tcpMux=true`，控制流与工作流都是 yamux 上的 stream）
- **控制流**：明文 Login → `LoginResp` 之后切换 AES-128-CFB 加密（密钥 `PBKDF2(token, "frp", 64, 16, sha1)`）
- **工作流**：每收到 `ReqWorkConn` 开一条 stream，发 `NewWorkConn`、读 `StartWorkConn`，然后双向转发裸字节
- **保活**：每 25s 发 `Ping`；控制连接 90s 无消息视为超时重连；每 60s 自检公网路由，404 自动重连刷新

## 前置条件

- DSH / DSHM 宿主（实测 `0.2.3-alpha.2+dshm.1`）
- 已安装并启用 `dsh-console-hm`（它负责生成 `~/.dsh/dsh-console-tunnel.auto.json`）
- 云端已为该节点下发隧道配置（`serverAddr` / `authToken` / `customDomains` / `locations`）

## 安装

本插件未发布到 npm，手动放进 profile 即可：

```bash
PROFILE=~/.dsh/home/profiles/ondevice      # 按你的实际 profile 路径调整
mkdir -p "$PROFILE/node_modules/dshm-frpmini"
cp -r lib cordis.patch.yml package.json "$PROFILE/node_modules/dshm-frpmini/"
```

编辑 `$PROFILE/package.json`：

```json
{
  "dependencies": {
    "dsh-console-hm": "^0.8.2",
    "dshm-frpmini": "0.1.0"
  },
  "dsh": {
    "profile": {
      "bundles": [
        "@deepseek-ai/dsh-base",
        "@deepseek-ai/dsh-web-app",
        "dsh-console-hm",
        "dshm-frpmini"
      ]
    }
  }
}
```

> `dshm-frpmini` 必须排在 `dsh-console-hm` 之后——控制台的 LAN 服务要先起来。
> 改完 **重启 DSHM** 生效。

## 配置

只读一个文件：`~/.dsh/dsh-console-tunnel.auto.json`（由 `dsh-console-hm` 从云端刷新，每次连接时重新读取，token 轮换无需重启）。

无配置或字段不合法时插件静默待机，不影响宿主启动。

## 安全设计

| 机制 | 说明 |
|---|---|
| **证书固定（TOFU）** | 首次连接把 frps 证书的 SHA-256 写入 `~/.dsh/dshm-frpmini-pin.json`（0600）；之后指纹不一致立即断开并停止重连，日志提示疑似中间人。确认服务端换证后，删除该文件重启即可重新固定 |
| **缓冲区上限** | DATA 帧 ≤1MB、消息体 ≤64KB、待发队列 ≤8MB，超限断链 |
| **连接上限** | 并发工作连接 ≤32，超限拒绝并记录 |
| **空闲回收** | 工作连接 5 分钟空闲回收；控制连接 90 秒无消息重连 |
| **配置校验** | `serverAddr`/端口/`publicUrl` 校验，`publicUrl` 必须 https 且 host 属于 `customDomains` |
| **日志权限** | `~/.dsh/dshm-frpmini.log` 强制 0600，不记录 authToken |

### 已知限制

- **frp 的 token 认证可重放**（协议本身没有时间窗校验）：证书固定能挡住传输层劫持，但若 token 泄露仍可被重放。建议定期在控制台面板重新绑定以轮换 token。
- **TOFU 的首次信任**：首次连接若已被劫持，固定下来的就是攻击者的指纹。对安全要求高时，可人工核对指纹。
- 依赖云端 frps 与 `dsh-console-hm` 的隧道配置格式；云端协议变更时需要同步调整。

## 日志

```bash
tail -f ~/.dsh/dshm-frpmini.log
```

正常启动会看到：

```
启动（配置: .../dsh-console-tunnel.auto.json）
已登录 frps，run_id=...
隧道已注册: https://a1.gaoshou25.cn/dsh-console/...
```

## 兼容性

- frp 协议版本：`0.62.1`（yamux `v0.1.1`）
- 实测环境：HarmonyOS PC / DSHM `0.2.3-alpha.2+dshm.1` / Node `v26.13.0`
- 控制流加密的 PBKDF2 salt 实测为 `frp`（与部分 golib 版本的默认值不同，按实测为准）

## 许可证

MIT
