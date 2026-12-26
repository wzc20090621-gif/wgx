# WGX — 全栈自愈 WireGuard 套件

[简体中文](README.md) | [English](README_EN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8.svg)](wgx/go.mod)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20Android-4c1.svg)](https://github.com/wzc20090621-gif/wgx/releases)

**WGX** 是一套围绕 **「零外部依赖一键安装 + 内核态 WireGuardNT + HTTPS 443 伪装页会合端口轮换 + 防自锁 Safe Connect」** 构建的个人与小团队专用自愈 WireGuard 全栈方案。它用原生 Go 服务与图形化安装包取代传统的 `WS4W` + `Caddy` + 计划任务 + 魔改官方客户端拼接架构，在保留内核态满速转发的同时彻底解决端口轮换风暴、切网失联与客户端配置繁琐问题。

---

## 为什么选择 WGX？（方案对比）

| 能力维度 | 官方 WireGuard | 传统 WS4W + Caddy 补丁方案 | **WGX 全栈方案** |
|---|---|---|---|
| **服务端部署** | 需手动维护 `.conf` | WS4W GUI + Caddy + 多条计划任务 | **一键安装包 / 自包含 `wgx-server.exe`**（内置 TLS + WireGuardNT + NetNat + Web UI） |
| **UDP 端口抗封锁** | 固定单端口，丢包即失联 | 无健康门控，单端波动引发全局轮换风暴 | **4 层防风暴端口轮换（210s 活跃门控 + 流量校验）** + **双模 UDP 混淆（兼容老客户端）** + **`:443` TLS/WSS 自动兜底** |
| **TLS 与域名伪装** | 无 | 强依赖外部 Caddy，无域名难配置 | **三模式锁无关热切换**：`self_signed`（免装证书 SPKI Pinning）/ `imported` / `acme`（支持 443 TLS-ALPN-01） |
| **设备配对导入** | 分发多行 `.conf` 易出错 | `.conf` + `.rendezvous.json` 双文件 | **单一 `wgx://v1/...` 配对串 & 二维码**（1 秒导入密钥/指纹/策略） |
| **防断开 / 防炸网** | 无预检，连不上即全网断网 | 静态 `/32` 路由，切 Wi-Fi/热点即失效 | **Safe Connect 5s 握手预检** + **动态 `/32` 物理网关追踪** |
| **分流与代理** | 仅粗粒度 AllowedIPs | 仅基础路由 | **`exclude_lan` / `global` / `custom`（CIDR + 域名 DNS 分流）** + 可选 SOCKS5/HTTP + Android 分应用 |
| **Windows 桌面体验** | 官方托盘 | 需反复提权、同步状态易打架 | **`WgxClient` 开机仅待机（不改路由）** + **纯 GUI 四色托盘 `wgx-tray.exe`**（无黑框、免 UAC 操作） |

---

## 核心特性

- **服务端（`wgx-server.exe`）**
  - 内嵌微软签名 `wireguard.dll`（WireGuardNT 内核态数据面）与本地 Web 管理台（`http://127.0.0.1:19090`）。
  - 原生 HTTPS `:443` 会合点：未鉴权 `GET /` 返回纯静态伪装状态页（`data-node=""`），`POST /` 使用 X25519 + 可选 PSK + HMAC-SHA256 验证客户端并下发当前 UDP 端口与纪元（`epoch`）。
  - 单一原子持久化 `state.json` + 进程内热修改 `ListenPort` + 自动维护 Windows `NetNat` 与防火墙规则。
  - **抗 DPI 双模 UDP 混淆 + `:443` TLS 兜底（v1.3.0 新增）**：内置 `WGX-OBFS-v1`（AES-256-CTR + 随机长度填充 + 4B HMAC + 握手前垃圾包），同一公网 UDP 端口自动识别并**同时服务新混淆客户端与无混淆老客户端（v1.0–v1.2 零改动兼容）**；同时在 `:443` HTTPS 端口复用零特征 WebSocket/TLS 隧道兜底（未鉴权访客仍看到静态伪装页）。
  - **单跳 / 二跳 / 多跳级联模式（v1.2.0）**：同一份 `wgx-server.exe` 既可作单跳落地机，也可在「5. 二跳级联」粘贴下一跳的 `wgx://v1/...` 配对码一键热切换为中转机，支持 **二跳及任意 N 跳链式串联**（`A → B → C ...`）。进程内双 WireGuard + 状态化 L3 NAT（支持 TCP/UDP/ICMP、自动 MSS 钳制与 PMTUD），**客户端零改动、每跳独立 443 防封换端口、MTU 不随跳数缩水、不改 Windows 路由表不断 RDP**。

- **Windows 客户端与纯 GUI 托盘（`wgx-client.exe` + `wgx-tray.exe`）**
  - `WgxClient` Windows 服务开机以**待机（未连接）**状态驻留，零后台流量且绝不修改路由；通过系统托盘或浏览器即可免 UAC 一键开关。
  - **抗 DPI 传输与自动兜底（v1.3.0）**：支持 `auto`（优先 UDP 混淆，遇 DPI 握手后断流自动无缝切至 `:443` TLS 隧道）/ `obfs_udp` / `tls443` / `raw_udp` 四种模式；会合点直连预解析物理 IPv4（避免隧道死锁时域名 DNS 超时），健康窗口升级为 180s + `RxBytes` 流量监测。
  - **Safe Connect 握手预检**：先仅下发 VPN 内网子网路由并脉冲握手，5 秒内确认联通后再切换全流量/分流路由与 DNS，连不上时自动保护物理网络不中断。
  - **纯 GUI 四色托盘图标**：绿（已连接带状态点）/ 灰（待机）/ 琥珀黄（连接中）/ 红（后台服务未运行），支持 `TaskbarCreated` 自动恢复与单实例防重。

- **Android 客户端（`wgx/android`，包名 `dev.wgx.android`）**
  - 极简 Kotlin + Jetpack Compose Material 3 单页应用，支持摄像头扫码与剪贴板一键导入 `wgx://v1/...`。
  - 原生 SPKI 指纹校验（Android 7+ 免安装系统用户根证书），同时兼容公信 CA / Let's Encrypt 证书。
  - 复用四架构预编译 `libwg-go.so`（`arm64-v8a`、`armeabi-v7a`、`x86`、`x86_64`），端口切换通过 `wgSetConfig` 毫秒级热更新不断流，内置 `WGX-OBFS-v1` UDP 混淆、`:443` TLS/WebSocket 兜底隧道与 `auto` 自动切换，支持全代理 / 排除局域网 / 自定义 CIDR / 分应用黑白名单。

---

## 系统架构

```mermaid
flowchart LR
    subgraph Srv["服务端: wgx-server.exe (Windows Service)"]
        S_Web["本地 Web 管理台 (127.0.0.1:19090)"]
        S_TLS["原生 TLS :443 (self_signed / imported / acme)"]
        S_RV["防风暴会合状态机 (活跃门控 + 24h 黑名单)"]
        S_WG["WireGuardNT (wireguard.dll) + NetNat"]
        S_Web --> S_TLS --> S_RV --> S_WG
    end

    subgraph Win["Windows 客户端: wgx-client.exe + wgx-tray.exe"]
        W_Tray["纯 GUI 四色托盘 + 本地 Web 台 (127.0.0.1:19091)"]
        W_Svc["WgxClient 服务 (Safe Connect + 动态 /32 网关追踪)"]
        W_WG["WireGuardNT + 本地 DNS 分流器"]
        W_Tray --> W_Svc --> W_WG
    end

    subgraph And["Android 客户端: dev.wgx.android"]
        A_UI["Compose 单页 App (扫码 / 粘贴 wgx://v1/)"]
        A_RV["SPKI Pinning / CA 会合客户端"]
        A_Go["VpnService + libwg-go (wgSetConfig 热切)"]
        A_UI --> A_RV --> A_Go
    end

    Win <-->|"HTTPS :443 (取号 / 自愈)"| S_TLS
    And <-->|"HTTPS :443 (取号 / 自愈)"| S_TLS
    Win <-->|"WireGuard UDP (动态端口池)"| S_WG
    And <-->|"WireGuard UDP (动态端口池)"| S_WG
```

---

## 运行环境与端口清单

| 项目 | 要求 / 默认端口 | 说明 |
|---|---|---|
| **服务端系统** | Windows Server 2019+ / Windows 10/11（`amd64`，管理员权限） | 支持 `New-NetNat`（无 ICS `SharedAccess` 冲突） |
| **Windows 客户端** | Windows 10 / 11（`amd64`，安装服务需管理员，日常使用免 UAC） | 无需提前安装官方 WireGuard |
| **Android 客户端** | Android 7.0+（API 24+，编译目标 API 35/36） | 支持 `arm64-v8a`、`armeabi-v7a`、`x86`、`x86_64` |
| **公网放行端口** | **TCP `443`** + **UDP `22000–22999`**（可自定义） | 若使用 ACME HTTP-01 模式可另放行 TCP `80`（也可用 443 TLS-ALPN-01 免开 80） |
| **本机回环端口** | `127.0.0.1:19090`（服务端 UI）、`127.0.0.1:19091`（客户端 UI） | 仅限本地回环访问 + Token/CSRF 校验，不对外暴露 |
| **客户端本地代理** | `127.0.0.53:53`（本地 DNS 分流器）、`127.0.0.1:10808`（可选混合代理） | DNS 分流器仅在开启域名规则时启用；混合代理默认关闭 |

---

## 5 分钟快速上手（使用 Release 安装包）

前往 [GitHub Releases](https://github.com/wzc20090621-gif/wgx/releases) 下载对应安装包，并对照 `SHA256SUMS.txt` 校验文件指纹：
- **Windows 客户端（推荐）**：`WGX-Client-Setup-v1.3.0-amd64.exe`（双击图形安装，无需 PowerShell 命令，支持控制面板标准卸载）
- **Windows 服务端（推荐）**：`WGX-Server-Setup-v1.3.0-amd64.exe`（双击图形安装，向导页直接填写公网 IP/域名与端口）
- **Android 客户端**：`wgx-android-debug.apk`
- 便携压缩包与独立可执行文件（高级/旁路迁移用）：`wgx-windows-bundle-amd64.zip`

> 如果服务器和电脑上**正在运行旧版 `WS4W + Caddy + WireGuard` 现网且希望零断联平滑替换**，请改用旁路测试流程：[docs/MIGRATION.md](docs/MIGRATION.md)。

### 1. 部署服务端（推荐双击安装包，全新安装直接监听 `:443`）

确保云服务器安全组已放行 **TCP `443`** 与 **UDP `22000–22999`**：

- **方式 A（推荐，图形安装包）**：双击运行 **`WGX-Server-Setup-v1.3.0-amd64.exe`**，在向导页填写公网 IP/域名与端口（默认 `443`；旁路共存可填 `8443`）即可自动完成服务注册、防火墙/NetNat 配置与启动；完成后自动弹出 `Admin Token` 并打开管理台。（静默部署支持：`/S /ENDPOINT=203.0.113.10 /PORT=443`）
- **方式 B（便携包 PowerShell 脚本）**：解压 `wgx-windows-bundle-amd64.zip` 后以**管理员身份**运行 PowerShell：

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\deploy\server-phase1-sidebyside.ps1 -PublicEndpoint "203.0.113.10" -RendezvousPort 443
```

1. 安装完成后打开本机管理台 `http://127.0.0.1:19090` 并输入 **`Admin Token`**（可随时从开始菜单「查看服务端状态与 Admin Token」或运行 `wgx-server.exe status` 找回）。
2. 在服务器浏览器登录管理台 → 切到 **「2. 设备管理」** → 新建设备（建议保持勾选 PSK）→ 点击 **「配对二维码」** 或复制 `wgx://v1/...` 配对码。
3. **（可选）启用域名真证书**：若已有域名解析到服务器 IP，在 **「3. 证书中心」** 选 `ACME`，填入域名后**将 HTTP-01 端口留空**即可直接走 `443`（TLS-ALPN-01）自动签发 Let's Encrypt 证书，无需占用 80 端口。

### 2. 安装 Windows 客户端（待机服务 + 开机自动四色托盘）

- **方式 A（推荐，图形安装包）**：双击运行 **`WGX-Client-Setup-v1.3.0-amd64.exe`**，按向导完成即可（全用户开机自启托盘、免 PowerShell、支持「应用和功能」一键卸载；静默部署支持 `/S`、`/NOAUTOSTART`）。
- **方式 B（便携包 PowerShell 脚本）**：解压 `wgx-windows-bundle-amd64.zip` 后以**管理员身份**打开 PowerShell 运行：

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\deploy\client-install.ps1
```

安装完成后，右下角系统托盘会立即出现 WGX 盾牌图标，并且已自动配置随用户登录自启（如不希望托盘开机自启可加 `-NoAutoStartTray`）：

| 托盘颜色 | 状态含义 | 交互操作 |
|---|---|---|
| **灰色盾牌** | 后台服务已待机，VPN 未连接（零路由修改） | **左键**：打开 Web 控制台 (`127.0.0.1:19091`) |
| **琥珀黄盾牌** | 正在 443 取号或 Safe Connect 握手预检 | **右键**：查看实时状态、一键连接/断开 |
| **绿色盾牌 + 绿点** | 隧道已建立且保护生效 | **右键**：快速切换 `排除局域网` / `全代理` / `自定义` |
| **红色盾牌** | 后台 `WgxClient` 服务未运行 | **右键**：「一键恢复物理网络」或「退出托盘」 |

> 左键打开控制台 → 粘贴服务端导出的 `wgx://v1/...` 配对码保存 → 点击 **「一键连接」** 即可完成全部配置。

### 3. 安装 Android 客户端

在手机或平板安装 `wgx-android-debug.apk`（包名 `dev.wgx.android`）→ 打开 **WGX VPN** → 点击 **「扫码导入」**（或粘贴 `wgx://v1/...`）→ 授予 VPN 权限 → 点击 **「一键连接 VPN」**。

### 4. （可选）30 秒搭建二跳 / 多跳级联链路

同一份 `WGX-Server-Setup-v1.3.0-amd64.exe` 天然支持 **单跳 / 二跳 / 三跳及任意 N 跳链式串联**（`客户端 ↔ 一跳 ↔ 二跳 [↔ 三跳...] ↔ 公网`），**无需修改或重装任何 Windows / Android 客户端**：

1. **最后一台落地机（Exit）**：保持默认单跳直连模式，在管理台「2. 设备管理」新建一台设备（如 `hop1-relay`），复制其 `wgx://v1/...` 配对码。
2. **前序中转机（Hop 1 / Hop 2...）**：安装同款 `wgx-server`，打开 `http://127.0.0.1:19090` → 进入 **「5. 二跳级联」** → 粘贴下一跳的 `wgx://v1/...` 配对码并点击 **「导入二跳配对码并热生效」**（也可命令行执行 `wgx-server.exe upstream-import -uri "wgx://v1/..." -enable`）。
3. **客户端接入**：电脑与手机只导入 **第一跳** 导出的标准 `wgx://v1/...` 配对码即可；后续在服务端热切换落地机或增减跳数，客户端完全无感且无需重扫。

**链路隔离与隐蔽性要点：**
- **客户端绝不访问二跳**：客户端的 `443` 取号与 UDP 流量只发往一跳，二跳 `443` 取号由一跳服务端自身发起，客户端 ↔ 一跳链路上的中间人无法发现后续节点存在。
- **同网段零冲突 & MTU 不缩水**：所有节点即便都使用 `10.254.0.0/24` 也不会冲突；每跳为 L3 解密后重加密（非套娃嵌套），多跳下 MTU 依然稳定保持 `1380`。
- **加固建议**：落地机可仅向中转机公网 IP 放行安全组（TCP `443` + UDP `22000–22999`）；各跳若使用域名证书，建议独立域名与独立证书避免 CT 日志关联；多跳串联请保持单向无环（如 `A → B → C`）。

---

## 常用命令行速查

```powershell
# 服务端 CLI
wgx-server.exe status                                      # 查看状态、运行模式、当前 UDP 端口与 Admin Token
wgx-server.exe reset-token                                 # 随机重置管理员登录 Token
wgx-server.exe upstream-import -uri "wgx://v1/..." -enable # 导入下一跳配对码并启用级联模式
wgx-server.exe run -no-tunnel -rv-listen 127.0.0.1:18443   # 无驱动调试模式运行

# 客户端 & 托盘 CLI
wgx-client.exe status                                      # 查看当前配置、直连带 Token URL
wgx-client.exe import -uri "wgx://v1/..."                  # 命令行导入配对码
wgx-client.exe run -tray                                   # 前台命令行启动（调试用）
wgx-tray.exe -data "C:\ProgramData\wgx-client"             # 单独拉起纯 GUI 托盘伴侣
```

---

## 从源码编译

### Windows 端（Go 1.26+）

```powershell
cd wgx
go vet ./...
go test -count=1 ./...

go build -trimpath -ldflags "-s -w" -o ..\dist\wgx-server.exe ./cmd/wgx-server
go build -trimpath -ldflags "-s -w" -o ..\dist\wgx-client.exe ./cmd/wgx-client
go build -trimpath -ldflags "-s -w -H=windowsgui" -o ..\dist\wgx-tray.exe ./cmd/wgx-tray
```

### Android 端（JDK 21 + Android SDK 36）

```bash
cd wgx/android
# 确保 local.properties 内 sdk.dir 指向你的 Android SDK 路径
./gradlew testDebugUnitTest assembleDebug --no-daemon
```

---

## 仓库结构

```text
.
├── LICENSE
├── README.md
├── README_EN.md
├── SECURITY.md
├── CONTRIBUTING.md
├── docs/
│   ├── USER_GUIDE.md                 # 详细配置手册、Web UI 功能拆解、卸载与排错 FAQ
│   ├── ARCHITECTURE.md               # 全栈架构、wgx:// 协议、4 层防风暴与安全设计
│   └── MIGRATION.md                  # 零断联旁路部署、6 项验收与 443 切换指南
├── installer/                        # NSIS Windows 客户端与服务端图形安装包构建脚本
└── wgx/
    ├── go.mod
    ├── cmd/                          # wgx-server / wgx-client / wgx-tray 入口与 COFF .syso 图标
    ├── pkg/                          # proto / tlsmanager / route / wgnt 核心公共库
    ├── internal/                     # server / client / tray 业务逻辑与单测
    ├── web/                          # 内嵌服务端与客户端 Web 管理台静态资源
    ├── deploy/                       # PowerShell 安装、切 443、探测与清理脚本
    ├── third_party/wireguard-windows/# 精简内置 WireGuardNT / winipcfg / firewall Go 绑定 (MIT)
    └── android/                      # 独立 Gradle / Jetpack Compose Android 工程
```

---

## 文档导航与合规声明

- **用户配置与排错大全**：[docs/USER_GUIDE.md](docs/USER_GUIDE.md)
- **架构与协议规范**：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **零断联迁移指南**：[docs/MIGRATION.md](docs/MIGRATION.md)
- **安全模型与漏洞报告**：[SECURITY.md](SECURITY.md)
- **参与贡献**：[CONTRIBUTING.md](CONTRIBUTING.md)
- **开源协议**：基于 [MIT License](LICENSE) 发布（内含 WireGuardNT / `wireguard-windows` / `wireguard-go` 第三方声明）。

> **合规与使用声明**：本项目用于自建内网穿透、远程运维及受保护的网络通信实验，请遵守所在国家/地区法律法规与云服务商使用条款。
