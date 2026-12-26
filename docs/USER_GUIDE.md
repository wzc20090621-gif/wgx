# WGX 用户配置、运维与排错手册

本文档面向最终使用者与运维人员，详细说明服务端控制台、Windows 客户端控制台与系统托盘、Android 客户端的全部功能、文件路径、命令行参数、干净卸载方法及常见问题排查。

---

## 一、服务端控制台详解（`http://127.0.0.1:19090`）

`wgx-server.exe` 安装后以系统服务 `WgxServer` 后台运行，仅在本机回环地址 `127.0.0.1:19090` 暴露管理界面。

### 登录令牌

- 首次安装后，控制台自动打印 `Admin Token`。
- 随时在服务器 PowerShell 运行以下命令查看或重置：

```powershell
# 查看状态、当前监听 UDP 端口与 Admin Token
& "C:\Program Files\WGX-Server\wgx-server.exe" status

# 随机重置新的管理员 Token
& "C:\Program Files\WGX-Server\wgx-server.exe" reset-token
```

### 1. 运行概览
- 显示当前 **HTTPS 会合点状态**（监听端口、TLS 模式）、**WireGuardNT 驱动状态**（接口 `wgx_server`、`10.254.0.1/24`）、当前 UDP 端口、`epoch` 轮换次数以及 **NetNat 状态**。
- 提供 **「一键强制轮换 UDP 端口」** 按钮（`manual-web-ui`）：立即从端口池挑选未入黑名单的新端口并热更新 WireGuardNT，无需重启服务。

### 2. 设备管理
- **新建设备**：输入设备名称（如 `laptop-1`、`phone-1`），建议保持勾选 **启用 PSK（预共享密钥）**。系统自动分配 `10.254.0.x/32` 内网 IP 与独立密钥对。
- **配对导入**：点击 **「配对二维码」** 供手机/平板扫码，或复制 **`wgx://v1/...`** 字符串粘贴到电脑客户端。
- **密钥隐藏与轮换**：若配对码含客户端私钥，建议扫描/导入完成后使用「隐藏私钥」或吊销重签功能降低截图留存风险；禁用或删除设备会即时下发更新至 WireGuardNT。

### 3. 证书中心（三模式锁无关热切换）
切换证书不会中断正在转发的 UDP 隧道：

| 模式 | 适用场景 | 客户端验证方式 | 操作要点 |
|---|---|---|---|
| **自签证书 (`self_signed`)** | 纯 IP 部署、无域名、最省心 | **SPKI Pinning**（配对码自带 `pins`，手机/电脑免装根证书） | 重签后 SPKI 指纹会更新，需要重新导出并导入一次配对码 |
| **导入证书 (`imported`)** | 自有域名证书（`.crt`/`.pem`+`.key` 或 `.pfx`/`.p12`） | 系统 CA 校验（无 `pins`）或指纹校验 | 页面展示到期倒计时提醒 |
| **自动 ACME (`acme`)** | 公网域名已解析到服务器 IP | 操作系统标准 CA 信任链（无 `pins`） | 填写域名（如 `vpn.example.com`）与邮箱；**若 80 端口已被 IIS/其他服务占用，将 HTTP-01 地址留空，系统自动使用 `:443` 的 TLS-ALPN-01 完成签发与续期** |

### 4. 端口与安全设置
- **公网 Endpoint**：填服务器公网 IP 或域名（生成 `wgx://v1/...` 必填）。
- **会合点 URL / 监听地址 / SNI**：默认正式部署监听 `:443`；若 `rv` 填 IP 但证书签在域名上，可填 `SNI`。
- **端口池与永久禁用端口**：默认 UDP `22000–22999`，可在框内手动屏蔽已知运营商丢包端口。
- **防风暴参数**：全局冷却（默认 `300s`）、单设备冷却（默认 `30s`）、失效端口黑名单有效期（默认 `86400s` / 24 小时）、活跃 Peer 健康门控时间窗（默认 `210s`，高于 WireGuard 120s 密钥重协商周期，并校验 `RxBytes` 真实下行流量以防 DPI 假握手死锁）。
- **抗 DPI 传输与老客户端兼容（v1.3.0）**：
  - **开启 UDP 流量混淆（`WGX-OBFS-v1`）**：默认开启；通过 AES-256-CTR + 随机长度填充 + 4B HMAC + 握手前垃圾包消除 WireGuard 固定包头与 148B/92B/32B 包长特征。
  - **保留无混淆老客户端访问（双模同端口兼容）**：默认开启；同一公网 UDP 端口自动按包识别，已部署的 v1.0–v1.2 老客户端无需升级或重新扫码即可继续直连。
  - **开启 `:443` TLS/WebSocket 兜底隧道**：默认开启；复用现有 `:443` HTTPS 端口，在强封锁 UDP 环境下供客户端无缝回退穿透。
- **伪装页模板**：支持自定义未鉴权 `GET /` 展示的静态 HTML 模板（自动保留 `data-node`、`data-epoch`、`data-retry` 占位）。

### 5. 二跳 / 多跳级联中转（单跳、二跳与任意 N 跳链式串联，客户端零改动）
同一份 `wgx-server.exe` 同时支持 **单跳直连落地**、**二跳中转落地** 以及 **三跳及以上多跳链式串联**（`客户端 ↔ 节点 A ↔ 节点 B [↔ 节点 C ...] ↔ 公网`）：

1. **配置最后一台落地机（Exit）**：保持默认单跳直连模式（`WireGuardNT + NetNat`），在「2. 设备管理」新建一台设备（例如 `hop1-relay`），复制其 **`wgx://v1/...`** 配对字符串。
2. **配置前序中转机（Hop 1 / Hop 2...）**：打开中转机的 Web 管理台 `http://127.0.0.1:19090` → 切到 **「5. 二跳级联」** → 粘贴下一跳导出的 `wgx://v1/...` 配对码 → 保持勾选「导入后立即启用二跳级联模式」并提交（或在命令行运行 `wgx-server.exe upstream-import -uri "wgx://v1/..." -enable`）。如需三跳（`A → B → C`），只需让 B 导入 C 的配对码、A 导入 B 的配对码即可。
3. **连接客户端**：所有 Windows / Android 客户端直接导入 **第一跳** 导出的标准 `wgx://v1/...` 配对码，**无需升级或修改任何客户端**。
   - **链路完全隔离、客户端绝不访问二跳**：客户端的 `443` 取号和 WireGuard UDP 只连第一跳，客户端甚至不知道二跳/后续跳的存在；后续每一跳的 `443` 取号均由上一跳服务端自身发起，因此客户端 ↔ 一跳链路上的中间人无法发现后续节点。
   - **独立防封换端口**：每段相邻链路各自使用独立的 `443` 会合与动态 UDP 端口池，任一节点轮换端口均由本段自动自愈，互不干扰。
   - **不改 Windows 路由表**：中转机在进程内通过状态化 L3 NAT（支持 TCP/UDP/ICMP、自动 TCP MSS 钳制与 PMTUD）直连下一跳 WGX 隧道，**绝不接管本机默认路由，不会断开 RDP 或本地网络，也不与 NetNat 冲突**。
   - **允许全节点同网段 & 多跳 MTU 不缩水**：即便所有节点都保持默认 `10.254.0.0/24` 子网也完全不冲突；每跳为 L3 解密后重加密（非嵌套封包），串联 2 跳、3 跳时 MTU 始终保持 `1380` 不缩水。
   - **安全与避坑建议**：
     - 落地机可在云服务器安全组里将 TCP `443` 与 UDP `22000–22999` 设为**仅放行上一跳中转机的公网 IP**，实现公网隐藏；
     - 各跳如使用域名证书，建议独立域名与独立证书，避免共用 SAN 证书被 CT 日志关联；
     - 多跳串联请保持单向无环（例如 `A → B → C`），切勿连成 `A → B → A` 环路（`A → A` 自环会被程序自动拒绝）；每多一跳会叠加相应物理线路延迟，日常 2 跳最具性价比。

---

## 二、Windows 客户端与纯 GUI 托盘（`wgx-client.exe` + `wgx-tray.exe`）

### 日常控制方式
安装服务 `WgxClient` 后，**开机默认处于待机（未连接）状态**——不会创建 `wgx0` 网卡或改动系统路由。日常无需管理员权限（无 UAC 弹窗）：
- **系统托盘 (`wgx-tray.exe`)**：随登录自动启动，纯 GUI 无命令行黑框。
  - **灰色盾牌**：服务待机，未连接 VPN
  - **琥珀黄盾牌**：正在 443 取号或 Safe Connect 5 秒握手预检中
  - **绿色盾牌 + 绿点**：已连接且分流保护生效
  - **红色盾牌**：`WgxClient` 后台服务未运行
  - **左键单击**：直接打开免密带 Token 的本地控制台（防抖 800ms）
  - **右键菜单**：顶部显示实时连接状态与隧道 IP，可直接点击 **一键连接 / 断开**、切换三种分流模式、**一键恢复物理网络** 或 **退出托盘**。
- **Web 控制台（`http://127.0.0.1:19091`）**：可把 `wgx-client.exe status` 输出的 `Direct Login` 地址存为浏览器书签。

### 分流规则与规则语法详解（「2. 分流规则」）

| 模式 | 行为说明 | 适用场景 |
|---|---|---|
| **排除局域网 (`exclude_lan`，默认)** | 自动从 `0.0.0.0/0` 扣除 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`、`169.254.0.0/16`、`224.0.0.0/4` 等私有与保留段，同时保留 VPN 内网 `10.254.0.0/24` | 日常首选：外网走隧道，家用 NAS、路由器、局域网共享与无线 ADB 全直连 |
| **全局全代理 (`global`)** | 接管全部 `0.0.0.0/0`（含内网段），仅动态豁免服务端公网 IP 的 `/32` 物理路由 | 公共不信任 Wi-Fi 下的强隔离场景 |
| **自定义规则 (`custom`)** | 支持 `bypass`（仅列表直连，其余走代理）或 `only`（仅列表走代理，其余直连），支持 IP/CIDR + 域名 | 企业内网 / 仅指定 AI 或海外站点分流 |

**自定义规则语法**：
- **IP / CIDR**：每行或逗号分隔，支持 `#` 行内或整行注释，例如 `192.168.50.0/24, 198.51.100.10/32`。
- **域名规则**：
  - 精确匹配：`api.example.com`
  - 通配子域名：`*.example.com`（仅匹配子域，不含根域）
  - 根域及全子域后缀：`.example.com` 或 `.cn`
- **本地 DNS 分流器**：默认监听 `127.0.0.53:53`，直连上游 DNS 默认 `223.5.5.5:53`（可在页面自定义），解析结果自动按 TTL 写入物理网关或隧道的动态 `/32` 路由。
- **可选本地混合代理**：默认关闭；开启后在 `127.0.0.1:10808` 同时提供 SOCKS5 与 HTTP 代理，支持 `auto` / `tunnel` / `direct` 三种出站策略。
- **安全开关**：
  - **Safe Connect**：默认开启（超时 5 秒）。连接时先仅下发 `10.254.0.0/24` 验证握手，失败则自动中止并保护现有网络不中断。
  - **WFP Kill-Switch**：在 `global` 模式下可选开启底层 Windows 防火墙防泄漏规则。

### 网络诊断与应急恢复（「3. 诊断工具」）
- **一键导出脱敏诊断包 (JSON)**：自动剥离私钥、PSK、认证 Token 后导出物理网关、下发路由列表、443 取号耗时与最近日志。
- **一键撤销所有路由恢复物理网络**：当本地路由或 WFP 规则异常时立即重置恢复物理上网。

---

## 三、Android 客户端使用说明（`dev.wgx.android`）

1. 安装 `wgx-android-debug.apk`（应用名 **WGX VPN**）。
2. 点击 **「扫码导入」**（首次需授予相机权限）扫描服务端二维码，或复制 `wgx://v1/...` 后点击 **「从剪贴板导入」**。
3. **抗 DPI 传输模式与分流模式**：支持 `auto`（默认：优先 UDP 混淆，遇 DPI 握手后断流自动切 `:443` TLS 兜底）、`obfs_udp`（强制混淆 UDP）、`tls443`（强制 `:443` TLS 隧道）与 `raw_udp`（原始无混淆直连）；分流支持 `排除局域网 (exclude_lan)`、`全局 (global)` 与 `自定义 (custom)`（支持自定义 CIDR 与**分应用黑/白名单**）。
4. 连接后主页实时展示 `443` 取号延迟（ms）、当前协商 UDP 端口与最近 WireGuard 握手时间；当服务端轮换端口后，客户端会在巡检阶段通过 `wgSetConfig` 无感切换新端口。

---

## 四、默认文件位置与完整命令行参考

### 默认文件位置
- **服务端**：程序位于 `C:\Program Files\WGX-Server\wgx-server.exe`；唯一状态与证书目录位于 `C:\ProgramData\wgx-server\`（`state.json`、`tls\`）。
- **Windows 客户端**：程序位于 `C:\Program Files\WGX-Client\`（`wgx-client.exe`、`wgx-tray.exe`、`wgx.ico`、`wireguard.dll`）；配置位于 `C:\ProgramData\wgx-client\client.json`；开机托盘快捷方式位于当前用户「启动」文件夹 `WGX 客户端托盘.lnk`。

### 命令行参数一览
```text
# 服务端
wgx-server run [-data DIR] [-no-tunnel] [-endpoint HOST] [-rv-listen ADDR] [-web-listen ADDR]
wgx-server service run|install|uninstall [-data DIR]
wgx-server status [-data DIR]
wgx-server reset-token [-data DIR] [-token VALUE]
wgx-server upstream-import -uri "wgx://v1/..." [-data DIR] [-enable] [-mtu 1380] [-p2p]

# 客户端
wgx-client run [-data DIR] [-no-tunnel] [-web-listen ADDR] [-tray]
wgx-client tray [-data DIR] [-web-url URL]
wgx-client service run|install|uninstall [-data DIR]
wgx-client import -uri "wgx://v1/..." [-data DIR]
wgx-client status [-data DIR]

# 纯 GUI 托盘
wgx-tray [-data DIR] [-web-url URL]
```

---

## 五、干净卸载

### 卸载 Windows 客户端
以**管理员身份**运行 PowerShell：
```powershell
Get-Process -Name 'wgx-tray','wgx-client' -ErrorAction SilentlyContinue | Stop-Process -Force
& "C:\Program Files\WGX-Client\wgx-client.exe" service uninstall
Remove-Item -LiteralPath 'C:\Program Files\WGX-Client', 'C:\ProgramData\wgx-client' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('Desktop')) 'WGX 客户端托盘.lnk') -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('Startup')) 'WGX 客户端托盘.lnk') -Force -ErrorAction SilentlyContinue
```

### 卸载服务端
以**管理员身份**运行 PowerShell：
```powershell
& "C:\Program Files\WGX-Server\wgx-server.exe" service uninstall
Remove-NetNat -Name 'WgxNat' -Confirm:$false -ErrorAction SilentlyContinue
netsh advfirewall firewall delete rule name="WGX-Server-UDP" | Out-Null
netsh advfirewall firewall delete rule name="WGX-Server-HTTPS" | Out-Null
netsh advfirewall firewall delete rule name="WGX-Server-HTTP01" | Out-Null
Remove-Item -LiteralPath 'C:\Program Files\WGX-Server', 'C:\ProgramData\wgx-server' -Recurse -Force -ErrorAction SilentlyContinue
```

---

## 六、常见问题排查（FAQ）

1. **客户端连上后能 `ping 10.254.0.1`，但打不开任何外网网页？**
   - 绝大多数原因是服务器 **Windows `NetNat` 未正确覆盖 `10.254.0.0/24`**。Windows 主机同一时间只允许 1 条 `NetNat`，且要求 `InternalIPInterfaceAddressPrefix` **与虚拟网卡子网精确相等（`10.254.0.0/24`）**——用 `/22` 等超网反而会导致 WinNAT 完全不转发。
   - 请在服务器管理员 PowerShell 检查：
     ```powershell
     Get-NetNat
     Get-Service SharedAccess | Select-Object Name, Status   # 应为 Stopped，避免 ICS 与 NetNat 冲突
     ```
     若发现 `InternalIPInterfaceAddressPrefix` 不是 `10.254.0.0/24`，移除旧规则后在管理台概览页点击 **「检测 / 配置 NetNat」** 即可。

2. **启用 ACME 自动证书时报错 `listen tcp :80: bind: An attempt was made to access a socket in a way forbidden by its access permissions`？**
   - 说明服务器 TCP `80` 端口已被 IIS / `http.sys` / Nginx 等占用。**不需要停掉已有 Web 服务**：在「3. 证书中心」切换 ACME 时把 **HTTP-01 监听地址留空**，WGX 会自动通过 `:443` 端口上的 **TLS-ALPN-01** 完成 Let's Encrypt 域名验证。

3. **运行部署 `.ps1` 脚本提示「未对文件进行数字签名，无法运行脚本」？**
   - 在当前 PowerShell 会话先执行一条临时放行策略即可（仅对当前窗口生效）：
     ```powershell
     Set-ExecutionPolicy -Scope Process Bypass
     ```

4. **客户端一直停留在 `safe_protected` 且提示握手超时？**
   - 说明云服务器外部安全组或运营商尚未放行当前 **UDP 端口池（默认 `22000–22999`）**，或者服务端与客户端配对码不一致。`Safe Connect` 已阻止错误路由接管整机，此时你原本的上网连接不会受影响。请在服务端确认安全组策略后点击 **「一键强制轮换 UDP 端口」** 再重试。

5. **忘记了管理台 Admin Token 或客户端 UI Token？**
   - 服务端执行 `& "C:\Program Files\WGX-Server\wgx-server.exe" status`（或 `reset-token`）。
   - 客户端直接左键系统托盘打开控制台，或执行 `& "C:\Program Files\WGX-Client\wgx-client.exe" status` 获取带 Token 的直连 URL。
