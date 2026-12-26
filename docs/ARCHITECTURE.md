# WGX 架构与协议设计规范

---

## 1. 背景与重构目标

### 1.1 传统拼接方案的结构性痛点

传统的 WireGuard + 动态端口伪装拼接方案通常由 **WPF 服务端 GUI (`WS4W`) + Caddy 反代 + 魔改 `wireguard-windows` + 魔改 `wireguard-android`** 组成，在生产环境中存在 6 类结构性缺陷：

| # | 问题 | 根因（代码/运行层面） | 后果 |
|---|---|---|---|
| 1 | **端口重启即回退死端口** | 轮换端口时仅改写运行时 `.conf`，未同步持久化配置，重启进程后用旧配置覆写 | 重启服务端后退回历史端口，自动轮换名存实亡 |
| 2 | **无健康门控导致轮换风暴** | 收到任一 peer 上报 `state=down` 即无条件触发全局轮换；断网端未先只读取号即上报 | 短时间内连续触发数十甚至上百次全局轮换，将健康客户端一并踢下线 |
| 3 | **服务端进程脆弱** | 443 会合点寄生在桌面 GUI 进程或外部 Caddy 反代生命周期内，靠定时计划任务续命 | 退出 GUI 或异常崩溃即失联；改配置往往需要重启进程 |
| 4 | **多进程与配置目录冲突** | 运行态文件写入配置监听目录触发官方 `WireGuardManager` 自动销毁隧道；部署依赖 `.conf` + `.rendezvous.json` 双文件 | 隧道易意外断开，人工部署容易漏文件 |
| 5 | **静态 `/32` 路由在切网后失效** | 仅在隧道启动瞬间查找一次网关添加 `/32` 路由 | 从有线/Wi-Fi 切换手机热点或更换网关后，`/32` 例外路由指向旧网关导致 443 取号失败 |
| 6 | **全流量直连无预检，易“全网断开”** | 未确认握手通畅即接管默认路由与 DNS | 一旦 UDP 端口被封或路由异常，整机立即完全断网 |

### 1.2 WGX 的核心设计原则

1. **自包含单组件**：服务端为原生 Windows Service `wgx-server.exe`（内置 TLS 443 + WireGuardNT 控制 + NetNat + 本地 Web 管理台）；Windows 客户端由 `wgx-client.exe` 服务与纯 GUI `wgx-tray.exe` 伴侣组成，完全不依赖官方 `wireguard.exe`。
2. **内核态满速数据面**：Windows 服务端与客户端在进程内直接加载微软签名 WireGuardNT（`wireguard.dll`），保留内核态加解密与零拷贝吞吐；Android 端复用支持毫秒级热更新 `wgSetConfig` 的预编译 `libwg-go.so`。
3. **统一 `wgx://v1/` 一键配对**：单个字符串/二维码同步导入密钥、443 会合地址、SPKI 指纹与默认分流策略。
4. **防轮换风暴 + 防自锁**：服务端具备 4 重防风暴保护；客户端具备建连前只读取号、动态 `/32` 网关追踪与 5 秒 **Safe Connect** 握手预检。

---

## 2. 总体架构与源码边界

### 2.1 三端总体架构

```mermaid
flowchart LR
    subgraph Srv["服务端 wgx-server.exe (Windows Service)"]
        S_Web["本地 Web 管理台 (127.0.0.1:19090)"]
        S_TLS["原生 TLS 443 服务 (自签 / 导入 / ACME)"]
        S_RV["会合点状态机 (防风暴门控 + 24h 黑名单)"]
        S_State["单一状态源 state.json (原子写盘)"]
        S_WG["WireGuardNT 驱动 (wireguard.dll) + NetNat"]
        S_Web --> S_TLS
        S_Web --> S_RV
        S_TLS --> S_RV
        S_RV --> S_State
        S_RV -->|"SetConfiguration 进程内热改端口"| S_WG
    end

    subgraph Win["Windows 客户端 wgx-client.exe + wgx-tray.exe"]
        W_UI["纯 GUI 四色托盘 + 本地 Web 台 (127.0.0.1:19091)"]
        W_Svc["Windows Service (Safe Connect + WFP 豁免)"]
        W_Route["分流引擎 (动态 /32 + CIDR 差集 + 本地 DNS)"]
        W_WG["WireGuardNT 驱动 (wireguard.dll)"]
        W_UI --> W_Svc
        W_Svc --> W_Route
        W_Svc --> W_WG
    end

    subgraph And["Android 客户端 (dev.wgx.android)"]
        A_UI["极简 Compose 单页 App (扫码 / 粘贴导入)"]
        A_RV["RendezvousClient (启动前取号 + Pinning 校验)"]
        A_Go["VpnService + libwg-go (wgSetConfig 热切)"]
        A_UI --> A_RV
        A_RV --> A_Go
    end

    Win <-->|"HTTPS 443 (SNI/Pinning 校验 + 取号/上报)"| S_TLS
    And <-->|"HTTPS 443 (SNI/Pinning 校验 + 取号/上报)"| S_TLS
    Win <-->|"WireGuard UDP (当前活跃端口)"| S_WG
    And <-->|"WireGuard UDP (当前活跃端口)"| S_WG
```

### 2.2 模块职责划分

```text
wgx/
├── go.mod                          # Go 1.26+ 独立模块
├── third_party/wireguard-windows/  # 精简保留的 WireGuardNT driver / winipcfg / firewall Go 绑定 (MIT)
├── pkg/
│   ├── proto/                      # 统一协议：wgx://v1/ 配对码编解码、X25519+HMAC 会合点鉴权、伪装 HTML 模板
│   ├── obfs/                       # WGX-OBFS-v1 抗 DPI 混淆编解码、双模 UDP 兼容中继与客户端本地代理
│   ├── tlsbridge/                  # 复用 :443 HTTPS 的零特征 RFC 6455 WebSocket/TLS 兜底隧道桥接
│   ├── chainnat/                   # 二跳/多跳级联进程内 L3 状态化 NAT 路由器 (TCP/UDP/ICMP + MSS 钳制)
│   ├── wgnt/                       # 内嵌微软签名 wireguard_amd64.dll 释放与 WireGuardNT UAPI 封装
│   ├── route/                      # 分流引擎：CIDR 差集、动态 /32 网关监控、本地 DNS 分流器、混合 SOCKS5/HTTP
│   └── tlsmanager/                 # 三模式 TLS 管理器：self_signed / imported / acme + GetCertificate 原子热切换
├── internal/
│   ├── server/                     # 状态持久化、防风暴会合状态机、Windows NetNat 管理、服务端 Web API
│   ├── client/                     # Safe Connect 控制器、双阶段路由升级与回滚、客户端 Web API
│   └── tray/                       # 4×超采样四色盾牌渲染、PE .syso 生成器、Win32 托盘消息循环
├── cmd/
│   ├── wgx-server/                 # 服务端 Windows Service 与 CLI
│   ├── wgx-client/                 # Windows 客户端 Windows Service 与 CLI
│   └── wgx-tray/                   # 纯 GUI (-H=windowsgui) 系统托盘伴侣
├── web/                            # go:embed 内嵌服务端与客户端静态 Web 前端
├── deploy/                         # PowerShell 旁路安装、切 443、只读探测与清理脚本
└── android/                        # 独立 Kotlin + Jetpack Compose Android 工程 (dev.wgx.android)
```

---

## 3. 统一配对协议（`wgx://v1/` 单串与二维码）

彻底废除双配置文件的做法。服务端创建设备时，直接生成唯一配对串与二维码：

```text
wgx://v1/<base64url_no_padding(json)>
```

- **体积控制**：精简字段名的 JSON 约 380–460 字节，Base64URL 编码后约 520–620 字符，对应 **QR Code Version 15–18**，手机相机可在毫秒级识别，PC 端直接复制粘贴导入。

### 字段规范

| JSON 键 | 类型 | 必填 | 示例 | 说明 |
|---|---|---|---|---|
| `v` | int | 是 | `1` | 协议版本号 |
| `n` | string | 是 | `"phone-1"` | 设备名称（客户端显示名） |
| `ep` | string | 是 | `"203.0.113.10"` | 服务端公网 IP 或主机名（UDP 与 443 直连目标） |
| `p` | int | 是 | `22345` | 导出瞬间的当前 UDP 端口（客户端启动前仍会先向 443 对齐） |
| `spub` | string | 是 | `"base64(32B)"` | 服务端 WireGuard 公钥 |
| `cpriv` | string | 是 | `"base64(32B)"` | 该设备 WireGuard 私钥 |
| `psk` | string | 否 | `"base64(32B)"` | 可选 PresharedKey（同时参与 WG 会话与会合点 HMAC 密钥派生） |
| `ip` | string | 是 | `"10.254.0.2/32"` | 分配给该设备的隧道内网地址 |
| `dns` | []string | 否 | `["1.1.1.1","8.8.8.8"]` | 隧道启用后的上游 DNS |
| `rv` | string | 是 | `"https://203.0.113.10:443/"` | 会合点 HTTPS URL |
| `sni` | string | 否 | `"vpn.example.com"` | 若 `rv` 写 IP 或需要指定 TLS SNI/Host 头时使用 |
| `pins` | []string | 否 | `["sha256/AbCd...="]` | 服务器叶子证书 SPKI SHA-256 指纹列表（自签模式必填） |
| `rt` | string | 否 | `"exclude_lan"` | 默认分流模式：`global` / `exclude_lan` / `custom` |
| `ok` | string | 否 | `"base64(32B)"` | v1.3.0 可选：32 字节 UDP 混淆密钥（老客户端自动忽略此字段并走原始 UDP 兼容访问） |
| `oj` | int | 否 | `3` | v1.3.0 可选：握手前随机垃圾包数量 `Jc`（`0..16`） |
| `op` | int | 否 | `64` | v1.3.0 可选：最大随机尾部填充字节数 `MaxPad`（`0..256`） |
| `tr` | string | 否 | `"auto"` | v1.3.0 可选：默认传输模式 `auto` / `obfs_udp` / `tls443` / `raw_udp` |

> **安全边界**：配对码内含设备私钥 `cpriv` 和 `psk`。服务端管理台支持「隐藏私钥 / 吊销重建」，避免截屏长期留存泄漏风险。

---

## 4. 三模式 TLS 证书体系（锁无关热切换）

服务端通过 `tlsmanager.Manager` 管理 443 端口的 TLS 证书，在 `tls.Config.GetCertificate` 回调中从 `atomic.Pointer[managedState]` 读取当前证书状态，实现**后台更换证书毫秒级热生效，既不重启服务也不中断 UDP 隧道**。

### 4.1 三种模式对比

| 模式 | 适用场景 | 服务端行为 | 客户端校验方式 | 权衡说明 |
|---|---|---|---|---|
| **A. 自签证书 (`self_signed`)** | **纯 IP 部署、无域名、开箱即用** | 自动生成 ECDSA P-256 自签证书（SAN 自动写入公网 IP 与自定义域名），导出 SPKI SHA-256 指纹写入 `pins` | **Pinning 校验**：只信任配对码内 `pins` 匹配的证书；**手机/电脑免装根证书** | 抗端口探测完全够用；普通浏览器直接访问会有自签告警 |
| **B. 导入已有证书 (`imported`)** | 自有域名证书（`.crt`/`.pem` + `.key` 或 `.pfx`） | 校验私钥匹配性与有效期并热载入；页面展示到期倒计时告警 | 若带 `pins` 则匹配指纹，否则走系统标准 CA 信任链 | 到期前需手动替换证书文件 |
| **C. 自动 ACME (`acme`)** | 有域名解析到服务端 IP | 原生集成 `autocert`，支持 HTTP-01（监听 80）或 **TLS-ALPN-01（共用 443，按 `acme-tls/1` 分流，无需 80 端口）**，自动申请与续期 | 走系统标准 CA 校验 + SNI 严格校验（可不依赖 `pins`） | 依赖域名正确解析到服务端公网 IP |

### 4.2 客户端证书校验逻辑

- **当配对码 `pins` 非空**：
  - Windows Go 客户端配置 `InsecureSkipVerify: true` + 自定义 `VerifyConnection`，在握手时校验证书有效期并检查叶子证书公钥的 `SubjectPublicKeyInfo` SHA-256 是否命中 `pins`。
  - Android 客户端在 `PinnedHttpsClient` 自定义 `X509TrustManager` 中常量时间比对 SPKI SHA-256，绕过 Android 7+ 对用户根证书的限制。
- **当 `pins` 为空**：使用操作系统默认可信 CA 根证书库与 `ServerName`（SNI）校验。

---

## 5. 会合点协议与防轮换风暴状态机

### 5.1 伪装页面与认证协议

- `GET /`：返回极简静态状态页（`Title: Node status`，`Service available.`），HTML 中 `data-node=""`、`data-epoch="0"`、`data-retry="0"`，页面不含任何 `wireguard` / `vpn` 字样。
- `POST /`（`application/x-www-form-urlencoded`）：
  - 表单字段：`pubkey`、`ts`、`nonce`、`token`、可选 `state=down`。
  - 认证方式：`K = X25519(priv, peerPub)` → 若存在 PSK 则 `K = HMAC-SHA256(PSK, K)` → `token = base64url(HMAC-SHA256(K, "pubkey|ts|nonce")[:16])`。
  - **防 Oracle 设计**：无论鉴权通过、时间戳过期、重放还是冷却期内，均返回完全一致的 HTTP 200 HTML 骨架；仅合法鉴权响应填充真实的 `data-node`、`data-epoch`、`data-retry`。

### 5.2 服务端 4 重防风暴保护机制

1. **活跃 Peer 健康门控（核心防风暴）**：
   - 当服务端收到某设备 `POST state=down` 请求换端口时，实时通过 `WireGuardNT` 驱动读取所有其他已启用 peer 的 `LastHandshake`。
   - **判定规则**：只要存在**至少 1 个其他 peer** 在最近 **60 秒内**（可配置）有过有效握手，说明当前公网 UDP 端口畅通，断连仅为请求端自身网络异常 → **拒绝轮换**，直接返回当前端口且不消耗全局冷却。
2. **双级冷却锁**：全局轮换冷却（默认 `300s`）+ 单 peer 上报冷却（默认 `30s`）。
3. **失效端口 24 小时黑名单**：
   - 被判定失效并换出的旧端口写入内存及 `state.json` 黑名单，**24 小时内禁止重新抽中**（除非池内端口全满时重置最旧记录）；并支持管理员手动配置永久禁用端口列表。
4. **单一真相源与进程内热改**：
   - 全部状态持久化在单一文件 `C:\ProgramData\wgx-server\state.json`（临时文件写入 + 原子重命名）。
   - 轮换端口时直接更新内存驱动的 `ListenPort`，零子进程调用开销、零旧配置覆盖回退。

### 5.3 客户端同构状态机（Windows 与 Android 一致）

```mermaid
stateDiagram-v2
    [*] --> PreFlight: 点击连接
    PreFlight --> SafeStart: 建隧道前只读取号 state 为空，超时 4 秒
    SafeStart --> Running: 使用最新端口或缓存 lastPort 启动
    Running --> Running: 每 10 秒检查握手正常，每 5 分钟刷新一次
    Running --> ReadCheck: 握手超时 60 秒以上或启动 20 秒无握手
    ReadCheck --> HotApply: 先只读取号且返回端口变化
    ReadCheck --> ReportDown: 端口未变，确认服务端仍用旧端口
    ReportDown --> HotApply: 上报 state=down 并获得新端口
    ReportDown --> Backoff: 冷却拒绝或失败，退避 30 到 300 秒
    Backoff --> ReadCheck: 退避结束重试
    HotApply --> Running: 热更新 Endpoint 并脉冲立即握手
```

---

## 6. 分流引擎与防自锁设计

Windows 与 Android 数据面均运行在原生内核/TUN 通道（Windows `WireGuardNT` / Android `libwg-go.so`），不经过用户态 TCP/IP 协议栈二次转发。

### 6.1 三种分流模式与 CIDR 差集

- **`global`**：接管 `0.0.0.0/0`；仅动态豁免服务端公网 IP 的 `/32` 物理路由。
- **`exclude_lan`（默认）**：通过 CIDR 前缀差集引擎从 `0.0.0.0/0` 自动扣除以下保留地址段，同时**显式保留服务端内部子网（`10.254.0.0/24`）进入隧道**：
  - `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`（私有网段）
  - `100.64.0.0/10`（CGNAT）、`169.254.0.0/16`（链路本地）、`224.0.0.0/4`（组播）、`255.255.255.255/32`（广播）、`127.0.0.0/8`（回环）
- **`custom`**：支持 **白名单直连 (`bypass`)** 与 **黑名单仅代理 (`only`)** 两种语义。Windows 支持 IP/CIDR + 本机 DNS 域名分流（`127.0.0.53:53`）；Android 支持 IP/CIDR + `VpnService` 原生分应用黑/白名单。

### 6.2 动态 `/32` 路由跟踪与 Safe Connect 双阶段升级

1. **动态 `/32` 物理网关监控**：通过 `winipcfg.RegisterRouteChangeCallback` 与 `RegisterInterfaceChangeCallback` 监听默认路由与网卡切换，在 Wi-Fi、有线网卡、手机热点之间切换时毫秒级原子迁移服务端公网 IP 的 `/32` 豁免路由与 DNS `/32` 动态路由。
2. **Safe Connect 握手预检**：
   - Windows 客户端始终对 WireGuardNT 驱动下发 `AllowedIPs = 0.0.0.0/0`（保证底层 Cryptokey 路由允许全网），实际分流完全由 Windows 路由表与本地 DNS 精准控制。
   - **Phase 1**：拉起 `wgx0` 时仅向系统下发 `10.254.0.0/24` 内网路由（此时整机普通上网完全不动）并发送握手脉冲。
   - **Phase 2**：在 5 秒内确认收到服务端有效握手后，再通过 `replaceInterfaceIPv4Routes` 一次性原子下发完整分流路由与虚拟网卡 DNS；若超时未通，则保持物理网络畅通并在 `safe_protected` 状态下后台自愈取号。

---

## 7. L3 级联二跳 / 多跳架构（单跳、二跳与任意 N 跳链式串联）

WGX 服务端原生支持 **单跳直连落地（`direct`）** 与 **级联中转（`chained`）** 双模式热切换：每台 `wgx-server` 对下游暴露标准 `wgx://v1/...`、对上游消费标准 `wgx://v1/...`，因此可自由组成 **单跳、二跳或任意 N 跳无环链（`A → B → C ...`）**，且对现有 Windows / Android 客户端与最终落地机保持 **零改动兼容**。

### 7.1 为什么 Windows 一跳不能直接堆叠双 WireGuardNT 网卡？

Windows IPv4 协议栈缺少 Linux `ip rule` 式源地址策略路由，且单台主机仅允许一条精确匹配子网的 `Windows NetNat`。若在一跳直接添加指向第二跳的 `0.0.0.0/0` 系统默认路由，会导致一跳的 RDP、客户端 `443` HTTPS 响应与客户端 WireGuard UDP 回包全部发生非对称路由黑洞，且多子网无法经由二跳 `WinNAT` 正常出网。

### 7.2 进程内双 WireGuard + 状态化 L3 NAT 桥接设计

启用二跳级联后，一跳 `wgx-server` 在进程内启动 `ChainedTunnelBackend`（[chain.go](file:///root/workspace/wgx/wgx/internal/server/chain.go) + [router.go](file:///root/workspace/wgx/wgx/pkg/chainnat/router.go)）：

```mermaid
flowchart LR
    Cli["Windows / Android 客户端<br/>(零改动 · 标准 wgx://v1)"]
    subgraph Hop1["一跳中转机 wgx-server (chained 模式)"]
        H1_RV["一跳 HTTPS :443 会合点<br/>(独立 TLS + 4 层防风暴)"]
        H1_Down["Downstream WG<br/>(独立动态 UDP 端口池)"]
        H1_NAT["进程内状态化 L3 NAT 路由<br/>(TCP/UDP/ICMP + MSS 钳制 + PMTUD)"]
        H1_Up["Upstream WG + 443 自愈监控<br/>(导入二跳 wgx://v1)"]
        H1_RV -.->|"热改 ListenPort"| H1_Down
        H1_Down <-->|"零系统调用内存 TUN"| H1_NAT
        H1_NAT <-->|"零系统调用内存 TUN"| H1_Up
    end
    subgraph Hop2["二跳落地机 wgx-server (标准直连模式)"]
        H2_RV["二跳 HTTPS :443 会合点"]
        H2_WG["WireGuardNT + Windows NetNat"]
        H2_RV -.-> H2_WG
    end
    Net["Internet"]

    Cli <-->|"HTTPS :443 + WG UDP (一跳)"| H1_Down
    Cli <-->|"HTTPS :443"| H1_RV
    H1_Up <-->|"经一跳物理网卡直连二跳 443 + WG UDP"| H2_WG
    H1_Up <-->|"HTTPS :443 自愈取号"| H2_RV
    H2_WG <--> Net
```

核心工程保障：
1. **零主机路由表修改**：一跳所有出站（二跳 443 会合、二跳 UDP）与入站（客户端 443/UDP、管理 RDP）均沿用 Windows 原本的物理路由表，绝不断网。
2. **完整状态化 IPv4 SNAT/DNAT（[pkg/chainnat](file:///root/workspace/wgx/wgx/pkg/chainnat/router.go)）**：
   - 将所有一跳客户端源 IP 统一映射为二跳分配给一跳的单播 IP，天然兼容二跳 `AllowedIPs = /32` 与 Windows `NetNat` 精确子网要求，且**一跳与二跳使用相同 `10.254.0.0/24` 网段也无冲突**。
   - 完整实现 RFC 1624 增量校验和（TCP/UDP/ICMP + UDP 零校验和保留）、TCP SYN/SYN-ACK 自动 MSS 钳制（兼容偶/奇对齐选项）、超长 DF 包主动回发 ICMP Type 3 Code 4（Frag Needed）、回程 ICMP 差错内嵌头双向翻译（端到端 PMTUD / `tracert` 可用）以及虚拟网关 `10.254.0.1` ICMP Echo 应答。
3. **两跳完全解耦自愈**：一跳通过 `SwitchableTunnelBackend` 保留完整的 4 层防风暴门控；同时内置与客户端同构的 `upstreamRendezvousClient` 对二跳 `443` 持续巡检，二跳换端口时一跳毫秒级热切换出口，客户端全程无感。
