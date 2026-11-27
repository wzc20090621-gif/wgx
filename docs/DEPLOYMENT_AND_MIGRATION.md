# M5 旁路联调与平滑迁移手册（零断联上线指南）

> **核心原则**：在 `wgx` 新套件在旁路端口（HTTPS `8443` + UDP `22000–22999`）彻底验证通过前，**绝对不停止、不修改**服务器与本机当前维持通信的 `12000`/`443` 现网（`WS4W` + `Caddy` + `WireGuardTunnel$wg_legacy`）。

---

## 1. 需要拷贝和安装的交付物（全部位于 `dist\`）

先确认本机文件指纹校验清单：[SHA256SUMS.txt](../dist/SHA256SUMS.txt)

| 目标机器 | 文件清单（从 `dist\` 复制） | 用途 |
|---|---|---|
| **Windows 服务器（`203.0.113.10`）** | `dist\wgx-server.exe` + `dist\deploy\server-phase1-sidebyside.ps1` + `dist\deploy\server-phase2-cutover-443.ps1` | 服务端单文件 + 旁路部署/切 443 脚本 |
| **你的 Windows 电脑** | `dist\wgx-client.exe` + `dist\wgx-tray.exe` + `dist\wgx.ico` + `dist\deploy\client-install.ps1` + `dist\deploy\verify-sidebyside.ps1` + `dist\deploy\client-cleanup-legacy.ps1` | 新客户端、纯 GUI 系统托盘、探测脚本与后期清理脚本 |
| **手机 / 平板（Android）** | `dist\wgx-android-debug.apk` | 包名 `dev.wgx.android`，与旧 Debug 版完全共存 |

> 说明：`wgx-server.exe` 与 `wgx-client.exe` 均内嵌微软签名 `wireguard.dll` 与本地 Web 前端静态资源，目标机无需提前安装官方 WireGuard 或 Node.js。

---

## 2. 第一阶段（Phase A）：旁路并存部署（零影响现网 `12000`/`443`）

### 2.1 在服务端旁路启动 `WgxServer`

1. 把 `wgx-server.exe`、`server-phase1-sidebyside.ps1`、`server-phase2-cutover-443.ps1` 放到服务器同一目录（例如 `C:\wgx-stage\`）。
2. 如果服务器有云厂商/外部安全组防火墙，先临时放行旁路测试端口：
   - **TCP `8443`**（旁路 HTTPS 会合点）
   - **UDP `22000–22999`**（全新独立 UDP 端口池）
3. 以**管理员身份**运行 PowerShell：

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\server-phase1-sidebyside.ps1 -PublicEndpoint "203.0.113.10" -RendezvousPort 8443
```

脚本会自动完成：
- 只读检查现有 `Caddy`、`WireGuardTunnel$*` 与 `NetNat`（绝不修改旧服务）；
- 安装 `wgx-server.exe` 到 `C:\Program Files\WGX-Server\` 并注册 Windows 服务 `WgxServer`（自动启动 + 5s/10s/30s 故障自启）；
- 配置监听 `:8443`、UDP 池 `22000–22999`、`defaultRouteMode = exclude_lan`，并将 `203.0.113.10` 写入自签证书 SAN；
- 在控制台输出本机 Web UI 地址 `http://127.0.0.1:19090` 与 `Admin Token`。

> **关于旁路期 NetNat 共存说明**：Windows 主机同一时间只允许存在一条 `NetNat` 规则，且 WinNAT 要求前缀与虚拟网卡子网**精确匹配**（例如 `10.254.0.0/24`，不能用 `/22` 超网同时兜两段——超网会让两边都无法做 NAT 转换）。因此如果旁路期先保留老 `10.253.0.0/24`，新隧道可验证 **WireGuard 握手、服务端内网 `10.254.0.1` 连通、端口轮换自愈、Safe Connect 与 TLS 证书热切换**；要测试新网段公网出口，在 Phase B（`server-phase2-cutover-443.ps1`）切换为 `10.254.0.0/24` 即可生效。

### 2.2 在服务端生成新设备配对码

1. 在服务器浏览器打开 `http://127.0.0.1:19090`，粘贴命令行打印的 `Admin Token` 登录。
2. 切到 **「2. 设备管理」**：
   - 添加设备 `my-pc`（勾选 PSK），复制其 `wgx://v1/...` 配对码（或点击「配对二维码」）。
   - 添加设备 `my-tablet` / `my-phone`，弹出二维码准备给平板或手机扫码。

### 2.3 在你电脑先做只读探测（不断网）

在本机普通 PowerShell 运行（不碰任何本地路由或 `wg_legacy` 网卡）：

```powershell
.\dist\deploy\verify-sidebyside.ps1 -ServerHost 203.0.113.10 -Port 8443
```

确认输出 `HTTP 200 : True` 与 `Decoy Node : True`（外部 GET 返回伪装页，证明 `8443` 与证书正常对外服务）。

---

## 3. 第二阶段：旁路 6 项验收清单（逐项勾通再切 443）

在你的测试手机/平板和本机分别安装新客户端：
- **平板 / 手机**：直接安装 `dist\wgx-android-debug.apk`（支持与老版共存），打开 **「WGX VPN」→「扫码导入」**，扫取服务器页面上的设备二维码，点「一键连接 VPN」。
- **Windows 电脑**：等用手机验证完服务端通畅后，在电脑管理员 PowerShell 运行 `.\dist\deploy\client-install.ps1` 安装 `WgxClient` 服务与桌面托盘快捷方式；导入 `my-pc` 配对码后，**先临时断开老客户端 `wg_legacy` 再点击新客户端「一键连接」**（若出问题随时关掉新端重新点亮老端 `wg_legacy` 即可秒恢复）。`WgxClient` 采用 **方式 A（开机只待机、VPN 默认关闭）**：开机后不会自动拉起 `wgx0` 网卡或修改路由，仅在 `127.0.0.1:19091` 静默待机，脚本在安装启动前会自动清理并停止之前手工运行的独立 `wgx-client` 控制台进程以免端口冲突；后续直接通过浏览器书签或桌面「WGX 客户端托盘」快捷方式免 UAC 一键开关。

逐项核对以下 6 项表现：

- [ ] **1. 手机/平板 1 秒取号建连**：SPKI 指纹校验通过（无需手机手动安装根证书），取号耗时正常且能收到服务端握手回包（查看服务端 Web 台设备列表显示「在线」）。
- [ ] **2. 平板/电脑防自锁 Safe Connect**：故意在服务端将 `CurrentPort` 阻塞或设成错误端口，点连接后电脑停留在 `safe_protected` 且**与我对话及普通浏览完全不断网**，待服务端/自愈恢复握手后自动切入全代理状态。
- [ ] **3. 三模式分流切换**：切换 `exclude_lan`（可访问家里 `192.168.1.x` 局域网设备与无线 ADB）、`global`、`custom`（自定义 CIDR/域名与 Android 分应用排除）均符合预期。
- [ ] **4. 服务端一键强制轮换 + 防风暴验证**：在服务端概览页点击 **「一键强制轮换 UDP 端口」**，观察电脑/平板端无需重拨、在巡检/只读刷新后通过 `wgSetConfig` / `UpdatePeerEndpoint` 无感切换新端口；同时若一台设备健康在线、另一台假装上报 `state=down`，服务端审计日志显示 **活跃 Peer 门控拦截误轮换**。
- [ ] **5. TLS 三模式热切换不断流**：在服务端「3. 证书中心」热重签一次自签证书（或导入 PEM/PFX），验证正在跑流量的 UDP 隧道**零掉线**。
- [ ] **6. 切网动态 `/32` 路由恢复**：电脑或平板在 Wi-Fi 与手机热点之间切换后，服务端 `/32` 路由自动迁到新物理网关，取号与隧道自动恢复。

---

## 4. 第三阶段（Phase B）：正式切换接管 `443` 与清理

### 4.1 服务端切换到正式 `443`

确认上述 6 项均已稳定后，在服务器先确认域名解析（如启用 ACME）并确保安全组开放 **TCP `443`**（如用 ACME HTTP-01 则同时放行 **TCP `80`**），以**管理员身份**运行：

```powershell
# 选项 1：切换至 443 并继续使用自签 SPKI 指纹或已导入证书
.\server-phase2-cutover-443.ps1

# 选项 2：如 vpn.example.com 已正确解析到服务器 IP，可同时开启自动 Let's Encrypt 真证书
.\server-phase2-cutover-443.ps1 -EnableACME -ACMEDomain "vpn.example.com" -ACMEEmail "你的邮箱"
```

按提示输入 `CUTOVER` 后脚本会自动执行：
1. 备份现有 NetNat、计划任务、服务配置和 `state.json` 到 `C:\ProgramData\wgx-backup-<时间>`；
2. 停用并禁用老 `WireGuardTunnel$wg_server`、`Caddy` 与老旧 `rendezvous`/`caddy` 计划任务（**保留旧文件不删，方便秒回退**）；
3. 清理旧 `10.253.0.0/24` NetNat 并正式为 `10.254.0.0/24` 创建 `WgxNat`；
4. 把 `WgxServer` 会合点热切到 `:443` 并在本机验证返回 `HTTP 200` 伪装页。

> **10 秒回退预案**：万一新架构在 `443` 切换后遇到意外，在服务器只需：
> `Stop-Service WgxServer; Remove-NetNat -Confirm:$false; New-NetNat -Name wg_server_nat -InternalIPInterfaceAddressPrefix 10.253.0.0/24; Set-Service Caddy -StartupType Automatic; Start-Service Caddy; Set-Service 'WireGuardTunnel$wg_server' -StartupType Automatic; Start-Service 'WireGuardTunnel$wg_server'` 即可恢复原老系统。

### 4.2 更新客户端配对码与清理电脑遗留物

1. 切换为 `443`（或更换成 ACME/导入证书）后，在服务端 Web 管理台重新导出新的 `wgx://v1/...`（此时端口指向 `443`，启用真证书后不再强绑自签指纹；老设备如仅改端口也可直接在「设置」里更新或重新扫码一秒导入）。
2. 如电脑端此前是临时命令行启动 `wgx-client.exe run -tray`，现在想正式固化为**方式 A（服务开机仅待机不连 VPN + 纯 GUI 托盘随开机自动常驻右下角，用时免 UAC 一键开关）**，在电脑管理员 PowerShell 运行：

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\dist\deploy\client-install.ps1
```

脚本会自动停掉正在手工运行的控制台 `wgx-client.exe` 避免 `19091` 端口冲突，安装 `WgxClient` 待机服务，部署纯 GUI 无黑框托盘程序 `wgx-tray.exe` 并自动注册到当前用户的「启动」目录且立即拉起（如不希望托盘开机自启可加 `-NoAutoStartTray`）。托盘图标会根据状态自动变色（绿=已连接、灰=待机、黄=连接中、红=后台未运行），左键打开控制台、右键快速开关与切换分流模式。

3. 新端完全接管日常使用后，在你的电脑以管理员身份运行：

```powershell
.\dist\deploy\client-cleanup-legacy.ps1 -DisableOldTunnel
```

输入 `CLEANUP` 即可清理此前排查留下的 `C:\wgnew`、`C:\wgwork`、`C:\wgc.etl`、`C:\wgc.txt`、`C:\wgcap.txt`、`C:\wgdiag.txt`，并将旧 `WireGuardTunnel$wg_legacy` 服务设为手动启动。
