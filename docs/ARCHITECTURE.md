# WGX 全栈傻瓜化重构设计方案 v1.0

> 状态：设计定稿（待确认后分阶段实施）  
> 基准日期：2026-11-23  
> 约束前提：在全新独立目录 `wgx/` 下从零构建，**完全不动现网正在运行的 `12000` 服务端、Caddy 及官方 WireGuard 隧道**，确保调试与迁移全过程零断联。

---

## 1. 背景与重构目标

### 1.1 旧方案的结构性问题复盘

此前方案是在 **WS4W（WPF 服务端管理器） + Caddy（443 反代） + 官方 `wireguard-windows` + 魔改 `wireguard-android`** 四个独立组件上打补丁拼接而成。实测暴露出 6 个深层结构性问题：

| # | 问题 | 根因（代码/运行层面） | 后果 |
|---|---|---|---|
| 1 | **端口重启即回退死端口** | `WgTunnelPortController` 轮换端口时仅修改 `server_wg\wg_server.conf`，未同步 `server_data\wg_server.conf`；WS4W 重启时会用后者覆写前者 | 重启服务端后退回 `11180`，被迫将端口池锁死在 `12000-12000`，自动轮换名存实亡 |
| 2 | **无健康门控导致轮换风暴** | `RendezvousServer` 收到任一 peer 上报 `state=down` 即无条件触发全局轮换；Windows 端 `rendezvous.go` 不健康时未先做只读取号就直接上报 `down` | 3 天内触发 111 次全局端口轮换（`data-epoch=111`），单端断网把所有在线客户端踢下线 |
| 3 | **服务端进程脆弱** | 443 会合点寄生在 WPF 桌面程序 `WS4W` 生命周期内（`App.xaml.cs`），Caddy 独立运行且曾静默退出，靠每 5 分钟计划任务看门狗续命 | 退出 GUI 或 RDP 会话异常即失联；改设置不重启进程不生效 |
| 4 | **sidecar 与配置目录互相打架** | Windows 端曾将运行状态写入 `Data\Configurations`，触发官方 `WireGuardManager` 的文件监控停掉隧道；部署依赖 `.conf` + `.rendezvous.json` 两份文件 | 隧道活不过 1–2 分钟；人工部署极易漏文件或踩 UTF-8 BOM 坑 |
| 5 | **静态 `/32` 路由在切网后失效** | `rendezvous_route.go` 仅在隧道启动瞬间查找一次网关添加 `/32` 路由，且残留废弃的 `IP_UNICAST_IF` 多网卡尝试循环 | 从家用 Wi-Fi 切换手机热点或更换网关后，`/32` 例外路由仍指向旧网关，443 取号失效 |
| 6 | **全流量直连无预检，调试易“全网炸死”** | 只要启用 `0.0.0.0/0`（或拆分的 `0.0.0.0/1, 128.0.0.0/1`），未握手上即接管全部默认路由和 DNS | 一旦端口不通或路由异常，整机完全断网，连排查对话链路一起断开 |

### 1.2 新套件 `wgx` 的设计原则

1. **自包含单组件**：服务端为一个原生 Windows Service（内置 TLS 443 + WireGuardNT 控制 + NetNat + 本地 Web 管理台），彻底消灭 WS4W、Caddy 与计划任务；Windows 客户端为一个独立托盘/服务程序，彻底脱离官方 `wireguard.exe` 与 `WireGuardManager`。
2. **路线 1 内核态满速**：Windows 服务端与客户端均在进程内直接加载微软签名的 WireGuardNT（`wireguard.dll`），保留内核态加解密与零拷贝吞吐；Android 端复用已验证毫秒级热更新 `wgSetConfig` 的 `libwg-go`。
3. **傻瓜化一键配对**：服务端生成一个 `wgx://` 配对码（及对应二维码），一键导入密钥、443 会合地址、证书指纹与默认分流策略。
4. **防轮换风暴 + 防断联**：服务端具备活跃 peer 门控与端口黑名单；客户端具备启动前取号、动态 `/32` 路由跟踪、握手预检（Safe Connect）和更新失败自动回滚。
5. **旁路平行演进**：新套件使用独立的目录、服务名、虚拟网卡名、网段和端口池，验证全部通过前绝不干扰现有 `12000` 连接。

---

## 2. 总体架构与目录规划

### 2.1 三端总体架构

```mermaid
flowchart LR
    subgraph Srv["服务端 wgx-server (Windows Service)"]
        S_Web["本地 Web 管理台 (127.0.0.1:19090)"]
        S_TLS["原生 TLS 443 服务 (自签 / 导入 / ACME)"]
        S_RV["会合点状态机 (防风暴门控 + 24h 黑名单)"]
        S_State["单一状态源 state.json (原子写盘)"]
        S_WG["WireGuardNT 驱动 (wireguard.dll) + NetNat"]
        S_Web --> S_TLS
        S_Web --> S_RV
        S_TLS --> S_RV
        S_RV --> S_State
        S_RV -->|"SetConfiguration 微秒热改端口"| S_WG
    end

    subgraph Win["Windows 客户端 wgx-client"]
        W_UI["托盘图标 + 本地 Web 台 (127.0.0.1:19091)"]
        W_Svc["Windows Service (WFP 豁免)"]
        W_Route["路由与分流引擎 (动态 /32 + CIDR 差集 + 本地 DNS)"]
        W_WG["WireGuardNT 驱动 (wireguard.dll)"]
        W_UI --> W_Svc
        W_Svc --> W_Route
        W_Svc --> W_WG
    end

    subgraph And["Android 客户端 wgx-android"]
        A_UI["极简 Compose 单页 App (扫码导入 / 分流开关)"]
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

### 2.2 复用与重写边界

| 层级 | 策略 | 具体来源与说明 |
|---|---|---|
| **Windows 内核数据面** | **直接复用** | 复用已下载校验过的微软签名二进制 `wireguard-windows\.deps\wireguard-nt\bin\amd64\wireguard.dll`（内嵌进 `wgx-server.exe` 与 `wgx-client.exe` 或同目录加载，无需用户另装官方 WireGuard） |
| **Windows 驱动/网卡/WFP 封装** | **精简复用** | 从 `wireguard-windows` 提取并精简 `driver/`、`tunnel/winipcfg/`、`tunnel/firewall/`、`tunnel/mtumonitor.go` 到 `wgx/pkg/wgnt`，去掉 `WireGuardManager`、`conf.dpapi` 监控和旧 UI |
| **Android 数据面** | **直接复用** | 复用本工作区已完成 `wgSetConfig` UAPI 热更新改造和真机验证的 `wireguard-android/tunnel`（含 `libwg-go.so`、`GoBackend` 核心能力） |
| **服务端核心与 Web 管理台** | **完全重写** | Go 1.27 单二进制，替代 WS4W + Caddy + 计划任务 |
| **Windows 客户端核心与 UI** | **完全重写** | Go 1.27 单二进制（Service + 系统托盘 + 内嵌 Web UI），替代魔改 `wireguard-windows` |
| **Android UI 与配对/分流层** | **完全重写** | 极简 Kotlin + Jetpack Compose 单页 App，取代官方复杂列表/编辑器 |

### 2.3 全新独立目录结构

所有新代码放在工作区根目录下的 `wgx/` 目录中，现有仓库（`wireguard-windows/`、`wireguard-android/`、`WgServerforWindows/`）保持只读参考：

```text
./wgx/
├── go.mod                          # Go 1.27 workspace/module（纯 Go + winipcfg/driver，零外部 C 工具依赖）
├── pkg\
│   ├── proto\                      # 统一协议：wgx:// 配对码编解码、X25519+HMAC 会合点鉴权、Pinning 校验
│   ├── wgnt\                       # WireGuardNT 驱动封装、winipcfg、WFP 极简防火墙、MTU 监控、NetNat 辅助
│   ├── route\                      # 分流引擎：CIDR 差集计算、动态默认路由跟踪、本地轻量 DNS 分流代理、Safe Connect
│   └── tlsmanager\                 # 三模式 TLS 管理器：self_signed / imported / acme + GetCertificate 原子热切换
├── cmd\
│   ├── wgx-server\                 # 服务端入口：Windows Service 安装/运行、443 会合点与伪装页、内嵌 Web 管理台
│   └── wgx-client\                 # Windows 客户端入口：Windows Service + 托盘 + 内嵌 Web 台 + 可选本地 SOCKS5/HTTP
├── web\                            # 内嵌前端静态资源（go:embed 打包进 exe，单文件零依赖）
│   ├── server\                     # 服务端管理页（概览、设备与二维码、证书切换、端口池与日志）
│   └── client\                     # 客户端控制页（连接开关、分流规则编辑、本地代理设置、实时握手状态）
└── android\                        # 新极简 Android 工程（复用 ../wireguard-android/tunnel 模块或产出的 AAR/JNI）
```

---

## 3. 统一配对协议（`wgx://` 单串与二维码）

彻底废除「`.conf` + `.rendezvous.json` 两份文件 + 客户端硬编码 URL」的做法。服务端创建设备时，直接生成唯一配对串与二维码。

### 3.1 编码格式

```text
wgx://v1/<base64url_no_padding(json)>
```

- 体积估算：精简字段名的 JSON 约 380–460 字节，Base64URL 编码后约 520–620 字符，对应 **QR Code Version 15–18（纠错等级 L/M）**，手机相机 0.2 秒内即可稳定识别；PC 端直接复制粘贴字符串即可导入。

### 3.2 字段规范

| JSON 键 | 类型 | 必填 | 示例 | 说明 |
|---|---|---|---|---|
| `v` | int | 是 | `1` | 协议版本号 |
| `n` | string | 是 | `"phone-1"` | 设备名称（客户端显示名） |
| `ep` | string | 是 | `"203.0.113.10"` | 服务端公网 IP 或主机名（UDP 与 443 直连目标） |
| `p` | int | 是 | `22345` | 导出瞬间的当前 UDP 端口（客户端首次启动仍会先向 443 对齐） |
| `spub` | string | 是 | `"base64(32B)"` | 服务端 WireGuard 公钥 |
| `cpriv` | string | 是 | `"base64(32B)"` | 该设备 WireGuard 私钥 |
| `psk` | string | 否 | `"base64(32B)"` | 可选 PresharedKey（同时参与 WG 会话与会合点 HMAC 密钥派生） |
| `ip` | string | 是 | `"10.254.0.2/32"` | 分配给该设备的隧道内网地址 |
| `dns` | []string | 否 | `["1.1.1.1","8.8.8.8"]` | 隧道启用后的上游 DNS |
| `rv` | string | 是 | `"https://203.0.113.10:443/"` 或 `"https://vpn.example.com/"` | 会合点 443 URL |
| `sni` | string | 否 | `"vpn.example.com"` | 若 `rv` 写 IP 或需要指定 TLS SNI/Host 头时使用 |
| `pins` | []string | 否 | `["sha256/AbCd...="]` | 允许的服务器叶子证书 SPKI SHA-256 指纹列表（**自签模式必填**，支持多指纹平滑轮换） |
| `rt` | string | 否 | `"exclude_lan"` | 默认分流模式：`global` / `exclude_lan` / `custom` |

> **安全边界**：配对码内含设备私钥 `cpriv` 和 `psk`，相当于全套凭证。服务端管理页支持**“扫码一次即隐藏私钥 / 重新生成轮换密钥”**，避免截屏长期留存泄漏风险。

---

## 4. 三模式 TLS 证书体系（自签 / 导入 / 自动 ACME）

服务端通过统一接口 `tlsmanager.Manager` 管理 443 端口的 TLS 证书，在 `tls.Config.GetCertificate` 回调中从 `atomic.Pointer[tls.Certificate]` 读取当前证书，实现**后台更换证书时毫秒级热生效，既不重启服务也不中断 UDP 隧道**。

### 4.1 三种模式对比

| 模式 | 适用场景 | 服务端行为 | 客户端校验方式 | 权衡说明 |
|---|---|---|---|---|
| **A. 一键自签证书 (`self_signed`)** | **无域名、纯 IP 部署、最傻瓜开箱即用** | 首次启动自动生成 ECDSA P-256 自签证书（10 年有效期，SAN 自动写入公网 IP 与自定义域名），导出 SPKI SHA-256 指纹写入配对码 `pins` | **Pinning 校验**：自定义 TLS 校验逻辑，只信任配对码内 `pins` 匹配的证书；**无需用户在系统/手机里手动安装根证书** | 抗端口封锁完全够用；但外人用普通浏览器访问 443 会看到证书不安全提示，网站伪装逼真度不如真证书 |
| **B. 导入已有证书 (`imported`)** | 用户自己已有域名证书（`.crt`/`.pem` + `.key`，或 `.pfx`） | Web 页上传或指定路径，校验私钥匹配性与过期时间；自动解析证书链路并计算 SPKI 指纹 | 若配对码带 `pins` 则匹配指纹（或同时接受系统信任的公信 CA 链），换证时可提前把新旧指纹同时放进 `pins` | 到期前需要在 Web 页手动更新证书文件（Web 页展示到期倒计时告警） |
| **C. 自动 ACME 真证书 (`acme`)** | 有域名解析到服务端 IP（如 `vpn.example.com`），追求真站级伪装 | Go 原生集成 ACME 客户端，绑定 HTTP-01（监听 80）或 TLS-ALPN-01（共用 443，按 ALPN `acme-tls/1` 分流），自动申请与到期前 30 天无感续期 | 默认走系统标准 CA 校验（域名 + 有效链）；也可开启“仅信特定 CA / Pinning”增强防中间人 | 依赖公网域名解析指向本机，且需临时开放 TCP 80 或共用 443 完成验证 |

### 4.2 客户端证书校验逻辑（双保险，杜绝手机端信任锚踩坑）

- **当配对码 `pins` 非空（自签模式必走此路径）**：
  - Windows Go 客户端：配置 `tls.Config{InsecureSkipVerify: true, VerifyConnection: verifyPins}`，在 `VerifyConnection` 中检查对端叶子证书公钥的 `SubjectPublicKeyInfo` SHA-256 是否命中 `pins` 集合（同时校验证书未过期）。
  - Android 客户端：在 `SSLSocket` / 自定义 `X509TrustManager` 中直接计算对端证书 SPKI SHA-256 并与 `pins` 常量时间比对，彻底绕过 Android 7+ 限制用户证书且免去手工安装步骤。
- **当 `pins` 为空（导入公信证书 / ACME 真证书）**：走操作系统标准信任链 + `ServerName`（SNI）严格校验。
- **换证平滑过渡**：服务端如果从自签切换为新证书（或重新签发），只要保留 `pins` 白名单或提前更新配对码，客户端即可无感知过渡；旧设备也可通过重新扫描配对码一键同步新指纹。

---

## 5. 会合点协议与防轮换风暴状态机

### 5.1 伪装页面与认证协议（延续已验证方案）

- `GET /`：返回伪装的普通静态网页（例如个人状态/技术博客落地页），HTML 内 `data-node=""` 永远为空，页面不含任何 `wireguard` / `vpn` 字样。
- `POST /`（`application/x-www-form-urlencoded`）：
  - 表单字段：`pubkey`、`ts`、`nonce`、`token`、可选 `state=down`。
  - 认证方式：`K = X25519(priv, peerPub)` → 有 PSK 则 `K = HMAC-SHA256(PSK, K)` → `token = base64url(HMAC-SHA256(K, "pubkey|ts|nonce")[:16])`。
  - 统一返回 HTTP 200 及完全一致的 HTML 骨架（通过 `data-node`、`data-epoch`、`data-retry` 属性承载端口与重试建议），未认证、重放、冷却期内均返回 `data-node=""`，不暴露任何错误 oracle。

### 5.2 服务端 4 重防风暴保护机制

彻底消灭此前「3 天轮换 111 次」的故障：

1. **活跃 Peer 健康门控（核心新增）**：
   - 当服务端收到某设备 `POST state=down` 请求轮换时，先通过 `driver.Adapter.Configuration()` 直接在内存中读取所有其他已登记 peer 的 `LastHandshake`。
   - **判定规则**：只要存在**至少 1 个其他 peer**在最近 **60 秒内**有过有效握手（且不是请求者自己），说明当前 UDP 端口在公网是通的，断连只是请求者本地网络问题 → **拒绝轮换**，直接返回当前端口（不扣全球冷却，记审计日志 `ignored: peer X healthy`）。
2. **双级冷却锁**：全局轮换冷却（默认 `300s`）+ 单 peer 上报冷却（默认 `30s`），由互斥锁与单一时间源保护。
3. **失效端口 24 小时黑名单**：
   - 凡是被成功判定失效并换出的旧端口，写入服务端内存及 `state.json` 黑名单，**24 小时内禁止被再次抽中**（除非池内所有可用端口都被拉黑才重置最老条目）。
   - 如果已知某端口（如 `11180`）在运营商链路被丢包，也可在 Web 管理页手动加入永久禁用端口列表。
4. **单一真相源与进程内微秒级热改**：
   - 取消 `server_wg` 与 `server_data` 双文件体系，全部配置与当前端口、黑名单持久化在单一文件 `C:\ProgramData\wgx-server\state.json`（临时文件写 + `MoveFileEx` 原子替换）。
   - 换端口时直接调用 `driver.Adapter.SetConfiguration(...)` 修改内存中驱动的 `ListenPort`，**零 `wg.exe` 子进程开销、零配置覆盖回退**。

### 5.3 客户端同构状态机（Windows 与 Android 行为完全一致）

```mermaid
stateDiagram-v2
    [*] --> PreFlight: 点击连接
    PreFlight --> SafeStart: 建隧道前只读取号 state 为空，超时 3 到 4 秒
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

关键收敛点：
- **启动前先对齐**：Windows 与 Android 都在拉起 VPN 隧道**之前**先走物理网络发只读取号 `POST ""`，连上即拿最新端口，建连耗时压在 1 秒以内。
- **脉冲立即握手**：每次启动或热切换端口后，均立即触发一次 keepalive/握手包（Android 侧通过刚验证过的 `wgSetConfig` 脉冲，Windows 侧直接置临时 `PersistentKeepalive=1` 后恢复）。
- **只读优先于上报**：连接期间一旦失联，先只读确认服务端是否已由其他设备切走端口，绝不盲目触发服务端轮换。

---

## 6. 分流引擎与防断联设计（路线 1：内核态满速）

遵循选定的**路线 1**：全部数据报文走 WireGuard 内核态（Windows `WireGuardNT`）/ 原生 TUN（Android `libwg-go`），不引入用户态 TCP/IP 协议栈代理转发开销。

### 6.1 三种分流模式定义

| 模式 | 路由表与系统配置策略 | 适用场景 |
|---|---|---|
| **`global`（全代理，含局域网）** | Windows/Android 均接管 `0.0.0.0/0`（可选 `::/0`）；仅豁免服务端公网 IP 的动态 `/32` 路由 | 公共不信任 Wi-Fi 下的严格全局隧道；外出访问需要完全走服务端出口 |
| **`exclude_lan`（排除局域网，默认推荐）** | 通过 CIDR 前缀树差集算法，从 `0.0.0.0/0` 自动扣除所有私有/保留地址段（见下表），同时**显式保留服务端内部子网**（如 `10.254.0.0/24`）进隧道 | **日常默认使用**：正常访问路由器管理页、局域网共享、打印机、ADB 无线调试，同时外网流量全走隧道 |
| **`custom`（自定义规则）** | 支持**「黑名单（仅规则走代理）」**和**「白名单（仅规则直连，其余走代理）」**两种语义，规则支持 IP/CIDR + 域名 + Android 分应用 | 精确控制指定公司网段、国内/AI 常用域名或特定 App 的流向 |

`exclude_lan` 默认自动扣减的网段清单：
- `10.0.0.0/8`（扣除后通过更具体的 `/24` 路由把 VPN 内网段 `10.254.0.0/24` 加回隧道）
- `172.16.0.0/12`、`192.168.0.0/16`（局域网私有段）
- `100.64.0.0/10`（运营商级 CGNAT）、`169.254.0.0/16`（链路本地）、`224.0.0.0/4`（组播）、`255.255.255.255/32`（广播）

### 6.2 自定义域名分流与可选本地代理实现（路线 1 落地细节）

1. **Windows 端轻量本地 DNS 分流器（`pkg/route/dnsproxy`）**：
   - 客户端开启自定义域名分流时，将虚拟网卡 DNS 指向本地回环监听地址（例如 `127.0.0.1:15353`，或绑定隧道内独立本地地址避免抢占系统 53 端口）。
   - 收到 DNS 查询后，按配置匹配域名规则（支持精确匹配、通配子域名 `*.example.com`）：
     - **直连域名**：通过**物理默认网卡接口**向上游物理 DNS 解析（绕过隧道），并将返回的所有 IPv4/IPv6 地址作为 `/32`（`/128`）路由动态写入物理网关，带 TTL 过期自动续期/清理；
     - **代理域名**：通过**隧道接口**向远端加密 DNS（如 `1.1.1.1`）解析，若当前处于“仅规则走代理（黑名单）”模式，则将返回的 `/32` IP 动态加入隧道路由表（带 TTL）。
2. **Android 端分流实现**：
   - `global` / `exclude_lan` / 自定义 IP-CIDR：通过 `VpnService.Builder.addRoute` 与 CIDR 差集直接实现，与 Windows 算法完全一致。
   - 替代域名/进程分流：直接利用 Android 原生能力 `VpnService.Builder.addDisallowedApplication`（排除直连 App，如微信/本地网盘/视频 App）与 `addAllowedApplication`（仅指定 App 走代理），稳定性远超劫持手机全局 DNS。
3. **可选的本地 SOCKS5/HTTP 兜底口（Windows 客户端）**：
   - 为极少数需要“浏览器某插件/单个 CLI 工具按端口或按域名走代理或直连”的场景，Windows 客户端内置一个可选开关的轻量本地混合代理（如 `127.0.0.1:10808`），按出口选择直连物理网卡或通过隧道发起连接。平时关闭，零资源占用。

### 6.3 动态 `/32` 路由与「Safe Connect 握手预检防断网」

1. **动态 `/32` 网关跟踪（修复切网断联）**：
   - 在 Windows 客户端与服务中注册 `winipcfg.RegisterRouteChangeCallback`（复用 `mtumonitor.go` 已验证模式）。
   - 每当系统默认路由发生变化（Wi-Fi 切换手机热点、插拔网线、休眠唤醒），自动对比当前物理最优默认网关：若网关变化，原子删除旧物理接口上的 `服务端IP/32` 路由，并在新物理接口上重建 `服务端IP/32`，全程耗时毫秒级。
   - **保留完整 Kill-Switch 而不拆 `/1`**：因为 `wgx-client` 服务自身进程在 `tunnel/firewall/rules.go` 的 WFP 子层拥有最高权重 `permitWireGuardService` 豁免，配合正确的动态 `/32` 路由，服务发往 443 的取号请求无需再靠拆 `0.0.0.0/1 + 128.0.0.0/1` 来绕防火墙，可以保留完整的防泄漏能力。
2. **Safe Connect 握手预检（彻底杜绝“一开隧道全网炸死”）**：
   - 当客户端启用包含默认路由（`global` / `exclude_lan` / 白名单）的模式启动时，支持开启**安全连接模式（默认开启）**：
     1. **第一阶段（仅内网预检）**：创建 WireGuardNT 网卡并先**只下发服务端内网子网路由（如 `10.254.0.0/24`）**，此时你电脑的普通上网和与 AI 的对话链路**完全不走隧道**；
     2. **第二阶段（握手验证）**：立即脉冲发送握手包，等待最多 5 秒检测 `LastHandshake` 是否刷新（必要时同时探测隧道内网关可达性）；
     3. **第三阶段（原子切换或安全回退）**：
        - 若 5 秒内握手成功 → 立刻通过 `SetRoutesForFamily` 下发完整分流路由并切换 DNS，整个连接无缝完成；
        - 若超时仍未握手 → 不接管默认路由（若为自愈中则继续在后台保持取号重试，或明确提示用户“当前端口不可达，已保护本地网络不断开”），**绝不把整机直接搞断网**。

---

## 7. 本地 Web 管理界面设计

前后端通过单二进制 `go:embed` 内嵌，无需单独安装浏览器插件或 Node/IIS 环境。

### 7.1 安全边界

- **服务端 Web 页**：默认仅监听 `127.0.0.1:19090`（可通过服务器本地浏览器、或已连上 WireGuard 内网的管理员通过可选配置访问）。首次启动生成随机访问密码（或一次性引导设置密码），所有写操作带 CSRF 防护和随机 Session Cookie。
- **Windows 客户端 Web 页**：默认仅监听 `127.0.0.1:19091`，点击系统托盘图标「打开控制台」自动带一次性本地 Token 唤醒浏览器；也提供托盘右键菜单直达「连接 / 断开 / 切换分流模式」。

### 7.2 页面与功能清单

| 端 | 页面 / 面板 | 核心操作与展示内容 |
|---|---|---|
| **服务端** (`wgx-server`) | **1. 运行概览** | 443 会合点状态、WireGuardNT 驱动状态、当前监听 UDP 端口、`epoch` 次数、一键强制轮换按钮、NetNat 状态检测 |
| **服务端** (`wgx-server`) | **2. 设备管理** | 一键新建设备（自动分配内网 IP + 密钥）；查看每个设备的在线状态、`LastHandshake`、累计收发流量；点击生成 **`wgx://` 配对码与二维码**；一键吊销/禁用设备 |
| **服务端** (`wgx-server`) | **3. 证书中心** | 单选切换 **`self_signed` / `imported` / `acme`**；展示当前证书主题、SAN、有效期倒计时、SPKI SHA-256 指纹；上传 `.crt/.key` 或 `.pfx`；填写 ACME 域名并查看签发日志（热切换不断流） |
| **服务端** (`wgx-server`) | **4. 端口与安全** | 设置端口池范围（如 `22000-22999`）、永久禁用端口列表（如屏蔽 `11180`）、冷却时间、活跃门控开关、伪装落地页 HTML 模板自定义、实时运行日志流 |
| **Windows 客户端** (`wgx-client`) | **1. 连接主控** | 粘贴 `wgx://` 配对码一键导入；大按钮开关（连接 / 断开）；实时显示当前协商端口、最近握手时间、上/下行速率、Safe Connect 状态开关 |
| **Windows 客户端** (`wgx-client`) | **2. 分流规则** | 三选一模式切换（`全代理` / `排除局域网` / `自定义`）；自定义黑/白名单文本编辑器（支持 IP/CIDR + 域名，预置常用快捷模板）；可选本地 SOCKS5/HTTP 端口开关 |
| **Windows 客户端** (`wgx-client`) | **3. 诊断工具** | 一键导出脱敏诊断包（含路由表、`/32` 网关、最近 100 行日志、443 取号耗时），支持连接异常时一键撤销所有路由恢复物理网络 |
| **Android 客户端** (`wgx-android`) | **极简单页 App** | 顶部：扫码 / 粘贴 `wgx://` 配对码；中部：隧道大开关 + 当前端口与握手延迟指示；底部：分流模式选择（全代理 / 排除局域网 / 自定义 IP / 排除指定 App 选择器） |

---

## 8. 零断联并行迁移与分阶段开发计划（M1–M5）

### 8.1 并行隔离参数（确保现网 `12000` 零受影响）

开发和旁路验证期间，新旧两套系统完全平行共存、互不干涉：

| 参数项 | 现网老系统（保持绝对不动） | 新套件 `wgx` 旁路验证期参数 |
|---|---|---|
| **服务端程序** | `WS4W` + `Caddy`（`12000` + `443`） | `wgx-server`（独立服务名 `WgxServer`） |
| **服务端隧道网卡 & 网段** | `wg_server`（`10.253.0.0/24`） | `wgx_server`（`10.254.0.0/24`） |
| **UDP 端口池** | 现网锁定 `12000` | 全新独立池 `22000–22999` |
| **HTTPS 会合点端口** | Caddy 占用 `443` | 旁路测试期监听 `8443`（支持自定义端口），切换当天再接管 `443` |
| **Windows 客户端** | 官方 `wireguard.exe`（`wg_legacy`） | `wgx-client`（独立网卡 `wgx0`，独立路由与服务 `WgxClient`） |
| **Android 客户端** | `com.wireguard.android.debug` | 新包名 `dev.wgx.android`（可与官方/debug 版同机共存） |

### 8.2 分阶段开发与验证里程碑

- **M1：公共协议与基础包 (`pkg/proto`、`pkg/tlsmanager`、`pkg/wgnt`)**
  - 完成 `wgx://v1/...` 配对码编解码与单元测试；
  - 完成三模式证书管理器（自签生成、导入校验、ACME 集成、SPKI Pinning 校验与热切换单测）；
  - 完成 X25519+HMAC 认证与伪装页模板引擎，并与现有 C#/Java 实现做测试向量交叉比对；
  - 从 `wireguard-windows` 提取并验证 `wgnt`（`wireguard.dll` 嵌入加载、`winipcfg`、WFP 规则）可在本机 Go 1.27 独立编译。
- **M2：全新服务端 (`cmd/wgx-server` + `web/server`)**
  - 实现 Windows Service 生命周期、单一 `state.json` 原子持久化、活跃 peer 门控 + 24h 黑名单、NetNat 自动配置；
  - 实现本地 Web 管理台（设备增删、配对码/二维码生成、证书三模式切换与热更新、实时状态与日志）；
  - **验收**：在旁路端口（HTTPS `8443` + UDP `22000-22999`）部署运行，不影响现网 `12000`/`443`。
- **M3：全新 Windows 客户端 (`cmd/wgx-client` + `pkg/route` + `web/client`)**
  - 实现 Windows Service + 托盘程序 + 本地 Web 控制台；
  - 实现 CIDR 差集分流（全代理 / 排除局域网 / 自定义 IP+域名）、轻量本地 DNS 分流器、动态 `/32` 路由监听、Safe Connect 握手预检、可选本地 SOCKS5/HTTP；
  - **验收**：在本机旁路测试（导入测试配对码、验证切网不断连、验证握手失败时 Safe Connect 自动保护物理网络不炸网、验证三模式分流路由精确度）。
- **M4：全新 Android 客户端 (`wgx/android`)**
  - 基于 Kotlin + Compose 构建极简单页 App（扫码导入 `wgx://`、分流模式 + App 排除选择器）；
  - 集成并改造 `RendezvousClient`（支持 SPKI Pinning 与域名/自签双兼容）和已验证的 `libwg-go` 热切引擎；
  - **验收**：通过 `adb` 安装到你的测试手机，实测扫码导入、1 秒内取号建连、三种分流模式与服务端热轮换无感跟随。
- **M5：平滑切换与旧环境清理**
  - 确认新套件旁路连续稳定后，在服务器停掉旧 Caddy 与 WS4W 的 `wg_server`、`wgx-server` 接管标准 TCP `443`（可启用真证书或保留自签指纹模式）；
  - 本机与手机切换到新客户端；
  - 清理旧遗留物（卸载旧计划任务、备份后下线 WS4W/Caddy、删除本机 `C:\wgnew` / `C:\wgwork` / `C:\wg*.txt` / `C:\wgc.etl` 等临时排查文件）。

---

## 9. 待你最终确认的细节

在正式启动 **M1** 编码前，请确认以下 3 个默认选择是否符合你的预期：

1. **服务端与客户端的新工程位置**：放在工作区 `wgx\` 目录，模块名使用 `wgx`；新网段 `10.254.0.0/24`、旁路端口池 `22000-22999`、旁路测试 HTTPS 端口 `8443`（正式上线切换回 `443`）。
2. **Safe Connect（握手预检防断网）默认开启**：每次拉起全流量/排局域网隧道前先在 5 秒内验证握手，确认通畅再切默认路由（若失败保持普通上网不中断，后台继续取号自愈）。
3. **默认分流模式**：新设备导入后默认使用 **`exclude_lan`（排除局域网）**，支持在控制台一键切换到 `global`（含局域网）或 `custom`（IP/CIDR + 域名/应用）。
