# WGX Windows 安装包构建说明（NSIS）

本目录提供纯原生 Win32 图形化安装脚本（基于 NSIS 3.x Unicode + LZMA 压缩），彻底摆脱 PowerShell 执行策略、PowerShell 5.1 UTF-8 编码乱码、跨账号 UAC 快捷方式错位以及缺少标准卸载入口等兼容问题。

## 安装包产物

- **`WGX-Client-Setup-v<版本>-amd64.exe`**：Windows 客户端安装包
  - 自动请求 UAC 管理员权限并校验 64 位 Windows
  - 静默停止旧版托盘与 `WgxClient` 服务，覆盖更新二进制并重新注册服务（支持更换安装目录，保留 `C:\ProgramData\wgx-client` 配置）
  - 通过 `HKLM\...\Run` 为所有用户配置开机自启纯 GUI 托盘，并自动清理旧版 `Startup` 快捷方式防止重复拉起
  - 安装完成后通过 `explorer.exe` 以当前普通用户会话启动 `wgx-tray.exe`（免 UAC）
  - 注册标准「应用和功能 / 控制面板」卸载入口，卸载时可选保留或删除配置目录
  - 支持静默安装参数：`/S`、`/D=C:\Custom\Path`、`/NOAUTOSTART`；静默卸载：`/S`（附加 `/PURGE` 同时清理配置）

- **`WGX-Server-Setup-v<版本>-amd64.exe`**：Windows 服务端安装包
  - 自动请求 UAC 管理员权限并校验 64 位 Windows
  - 全新安装提供图形向导页填写 **公网 IP / 域名（Public Endpoint）** 与 **HTTPS 会合端口（默认 `443`，旁路共存可改 `8443`）**；检测到已有 `state.json` 时自动保护不覆盖
  - 零 PowerShell 依赖初始化 `state.json` 并通过 `wgx-server.exe reset-token` 原子落盘密钥与随机 `Admin Token`
  - 自动注册并启动 `WgxServer` 服务（自动维护 WireGuardNT 驱动、Windows 防火墙与 NetNat）
  - 创建「打开服务端管理台」「查看状态与 Admin Token」「重置 Token」「卸载」快捷方式
  - 卸载时自动停止删除 `WgxServer` 服务并清理 `WGX-Server-*` 防火墙规则，可选保留或删除 `state.json`/证书与 `WgxNat`
  - 支持静默安装参数：`/S`、`/ENDPOINT=203.0.113.10`、`/PORT=443`、`/D=C:\Custom\Path`；静默卸载：`/S`（附加 `/PURGE` 同时清理数据与 `WgxNat`）

## 重新构建方法

将编译好的 `wgx-client.exe`、`wgx-tray.exe`、`wgx-server.exe`、`wgx.ico` 放入 `dist/staging/` 后运行：

```bash
chmod +x installer/build.sh
./installer/build.sh 1.0.0 ./dist/staging ./dist
```
