# 零断联旁路部署与平滑迁移指南

> **适用场景**：服务器上当前已有一套正在提供远程连接的旧版 WireGuard 方案（例如 `WS4W` + `Caddy` 占用 `443` + `10.253.0.0/24` + UDP `12000`），希望在不中断现有远程控制链路的前提下，在旁路端口彻底验证通过后再一键切换接管 `443`。
>
> 如果是全新的空白服务器，无需执行旁路切换，直接按 [README.md](../README.md) 的 `-RendezvousPort 443` 一步到位安装即可。

---

## 一、旁路隔离设计（确保旧现网零受影响）

| 组件项 | 现网老系统（Phase A 保持不动） | WGX 旁路验证期（Phase A） |
|---|---|---|
| **服务端服务** | `WS4W` + `Caddy`（`443`） | `WgxServer`（独立进程与目录 `C:\ProgramData\wgx-server`） |
| **虚拟网卡与子网** | `wg_server`（`10.253.0.0/24`） | `wgx_server`（`10.254.0.0/24`） |
| **HTTPS 会合点** | `:443` | 旁路测试端口 **`:8443`**（Phase B 再切 `:443`） |
| **UDP 端口池** | 原端口（如 `12000`） | 全新独立池 **`22000–22999`** |
| **Windows 客户端** | 旧 `WireGuardTunnel$<legacy>` | 独立网卡 `wgx0` + 独立服务 `WgxClient` |
| **Android 客户端** | 旧 WireGuard 包名 | 独立包名 `dev.wgx.android`（可同机共存） |

---

## 二、第一阶段（Phase A）：旁路部署与只读探测

### 2.1 服务端启动 `:8443` 旁路实例

1. 前往 [GitHub Releases](https://github.com/wzc20090621-gif/wgx/releases) 下载 `wgx-windows-bundle-amd64.zip`（并用 `SHA256SUMS.txt` 校验）解压到服务器任意目录（如 `C:\wgx-stage\`）。
2. 云安全组 / 外部防火墙临时放行：**TCP `8443`** 与 **UDP `22000–22999`**。
3. 以**管理员身份**运行 PowerShell：

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\server-phase1-sidebyside.ps1 -PublicEndpoint "203.0.113.10" -RendezvousPort 8443
```

4. 记录终端打印的 `Admin Token`，在服务器浏览器打开 `http://127.0.0.1:19090` 登录，在 **「2. 设备管理」** 新建测试设备并导出配对二维码 / `wgx://v1/...`。

> **关于旁路期 Windows `NetNat` 共存的重要限制**：Windows 主机同一时间只允许存在一条 `NetNat` 规则，且 WinNAT 要求前缀与虚拟网卡子网**精确一致**（例如 `10.254.0.0/24`，不能用 `/22` 超网同时包住新旧两段——超网会导致两边都无法执行 NAT）。因此旁路期若保留老 `10.253.0.0/24` 规则，新隧道在旁路期可完整验证 **443/8443 取号、SPKI 校验、公网 UDP 握手、内网 `10.254.0.1` 连通、端口轮换、Safe Connect 与 TLS 热切换**；完整外网出口 NAT 将在 Phase B 切换时统一接管为 `10.254.0.0/24`。

### 2.2 本机只读连通性探测（不碰路由）

在本地电脑普通 PowerShell 运行：

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\deploy\verify-sidebyside.ps1 -ServerHost 203.0.113.10 -Port 8443
```

确认输出 `HTTP 200 : True` 与 `Decoy Node : True`（外部 `GET /` 正确返回静态伪装页）。

---

## 三、第二阶段：旁路 6 项验收清单

分别在测试手机（`wgx-android-debug.apk`）与本机（先运行 `.\deploy\client-install.ps1` 并暂停旧隧道避免默认路由竞争）逐项验证：

- [ ] **1. 手机/平板秒级取号建连**：扫码导入 `wgx://v1/...`，SPKI 指纹校验通过（免装系统根证书），服务端管理台设备列表显示「在线」。
- [ ] **2. Safe Connect 防自锁**：阻塞新 UDP 端口池后再点击连接，Windows 端停留在 `safe_protected` 且本机原有网络完全不断开；恢复端口后自动切入 Phase 2。
- [ ] **3. 三模式分流验证**：`exclude_lan`（内网设备与局域网直连）、`global`、`custom`（CIDR/域名与 Android 分应用）均符合预期。
- [ ] **4. 服务端强制轮换 + 防风暴门控**：在服务端点击 **「一键强制轮换 UDP 端口」**，验证已连设备自动通过 `wgSetConfig` / `UpdatePeerEndpoint` 无感切换新端口；同时若另一台健康设备在 60s 内握过手，模拟单端上报 `state=down` 应被活跃门控拦截。
- [ ] **5. TLS 证书热切换不断流**：在「3. 证书中心」热重签或切换证书，正在通信的 UDP 隧道零掉线。
- [ ] **6. 切网动态 `/32` 路由自愈**：设备在 Wi-Fi 与手机热点之间切换后，`/32` 路由自动迁移到新物理网关并恢复握手。

---

## 四、第三阶段（Phase B）：正式切换接管 `:443` 与清理

### 4.1 服务端一键切换至 `:443`

确认安全组已放行 **TCP `443`**（若用 ACME HTTP-01 则同时放行 **TCP `80`**；若 80 被占用则先不传 `-EnableACME`，切换后在 Web UI 选择 ACME 且留空 HTTP-01 即自动走 443 TLS-ALPN-01）。在服务器**管理员 PowerShell** 运行：

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\server-phase2-cutover-443.ps1
```

输入 `CUTOVER` 确认后，脚本会自动：
1. 备份现有 NetNat、计划任务、服务状态与 `state.json` 到 `C:\ProgramData\wgx-backup-<时间戳>`；
2. 停用并禁用老 `WireGuardTunnel$wg_server`、`Caddy`、`WgServerforWindowsService` 与相关老计划任务（保留旧文件以便秒级回退）；
3. 清理旧 NetNat 并创建精确匹配的 `WgxNat`（`10.254.0.0/24`）；
4. 将 `WgxServer` 会合点热切到 `:443` 并在本机完成 `HTTP 200` 伪装页自检。

> **10 秒回退预案**：如需回退至旧方案，在服务器管理员 PowerShell 执行：
> `Stop-Service WgxServer; Remove-NetNat -Confirm:$false; New-NetNat -Name wg_server_nat -InternalIPInterfaceAddressPrefix 10.253.0.0/24; Set-Service Caddy -StartupType Automatic; Start-Service Caddy; Set-Service 'WireGuardTunnel$wg_server' -StartupType Automatic; Start-Service 'WireGuardTunnel$wg_server'`

### 4.2 更新 `:443` 配对码并收尾

1. 在服务端 `http://127.0.0.1:19090` 重新导出指向 `:443` 的设备配对码/二维码（若已改用 ACME 真证书，配对码会自动去掉自签指纹 `pins`），并在电脑与手机重新导入。
2. 确认稳定后可关闭安全组中不再使用的 `8443` 端口。
3. 若本机此前留有旧版排障残留目录或需要把老 `WireGuardTunnel$wg_legacy` 服务改成手动启动，在本机**管理员 PowerShell** 运行：

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\deploy\client-cleanup-legacy.ps1 -DisableOldTunnel -LegacyTunnelName "你的旧隧道名"
```

按提示输入 `CLEANUP` 即可完成最终清理。
