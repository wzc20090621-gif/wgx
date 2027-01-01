# WGX — Full-Stack Self-Healing WireGuard Suite

[简体中文](README.md) | [English](README_EN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8.svg)](wgx/go.mod)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20Android-4c1.svg)](https://github.com/wzc20090621-gif/wgx/releases)

**WGX** is a self-contained, resilient WireGuard suite built around **one-click Windows installers (zero external dependencies), kernel-mode WireGuardNT throughput, an HTTPS `:443` decoy rendezvous endpoint with 4-layer anti-storm UDP port rotation, Safe Connect anti-lockout verification, and a Jetpack Compose Android client (`dev.wgx.android`)**.

---

## Comparison

| Capability | Stock WireGuard | Legacy WS4W + Caddy Stack | **WGX Suite** |
|---|---|---|---|
| **Server Deployment** | Manual `.conf` files | WS4W WPF app + Caddy + scheduled tasks | **One-click installer / self-contained `wgx-server.exe`** (TLS + WireGuardNT + NetNat + Web UI) |
| **UDP Port Resilience** | Static UDP port | No health gate; single-client hiccup triggers global rotation storm | **4-Layer Anti-Storm Rotation (210s Rx-aware gate)** + **Dual-Mode UDP Obfuscation (legacy compatible)** + **`:443` TLS/WSS Fallback** |
| **TLS & Camouflage** | None | Requires external Caddy + domain | **Lock-Free 3-Mode Hot-Swap**: `self_signed` (SPKI Pinning), `imported` (PEM/PFX), `acme` (HTTP-01 / 443 TLS-ALPN-01) |
| **Client Pairing** | Error-prone `.conf` copy/paste | `.conf` + `.rendezvous.json` sidecar | **Single `wgx://v1/...` URI & QR Code** |
| **Anti-Lockout & Roaming** | Takes over routes immediately | Static `/32` breaks when switching Wi-Fi/hotspot | **Safe Connect 5s Handshake Check** + **Dynamic `/32` Gateway Tracker** |
| **Split Tunneling** | Basic `AllowedIPs` | Basic routes only | **`exclude_lan` / `global` / `custom` (CIDR + DNS domain proxy)** + SOCKS5/HTTP + Android per-app |
| **Windows Desktop UX** | Standard tray app | Frequent UAC prompts & file-watcher conflicts | **Standby-on-boot `WgxClient` service** + **Pure-GUI 4-color tray (`wgx-tray.exe`)** |

---

## Key Features

- **Server (`wgx-server.exe`)**
  - Embeds Microsoft-signed `wireguard.dll` (**WireGuardNT**) and a localhost Web console (`http://127.0.0.1:19090`).
  - Native HTTPS `:443` decoy rendezvous endpoint: unauthenticated `GET /` serves a clean static HTML status page (`data-node=""`), while authenticated `POST /` (X25519 + optional PSK + HMAC-SHA256) returns the active UDP port and rotation `epoch`.
  - Atomic single-file `state.json` persistence, in-memory `ListenPort` hot-swaps, and automatic Windows `NetNat` + firewall provisioning.
  - **Anti-DPI Dual-Mode UDP Obfuscation & `:443` TLS Fallback (New in v1.3.0)**: built-in `WGX-OBFS-v1` (AES-256-CTR + randomized length padding + 4B HMAC + pre-handshake junk burst) running on the same public UDP port while **transparently keeping un-obfuscated v1.0–v1.2 legacy clients working with zero changes**, plus authenticated RFC 6455 WebSocket-over-TLS tunneling multiplexed onto `:443` (unauthenticated visitors still see the static decoy page).
  - **Single-Hop / Two-Hop / Multi-Hop Chaining (v1.2.0)**: the same `wgx-server.exe` runs as a direct exit node or hot-switches into a chained relay by importing the next hop's `wgx://v1/...` URI — supporting **2-hop or arbitrary N-hop chains** (`A → B → C`). Built on in-process dual WireGuard + stateful L3 NAT (TCP/UDP/ICMP, automatic TCP MSS clamping & PMTUD) with **zero client changes, independent 443 port rotation per hop, non-shrinking MTU across hops, and zero host routing table changes**.

- **Windows Client Service & Pure-GUI Tray (`wgx-client.exe` + `wgx-tray.exe`)**
  - `WgxClient` boots in **standby (disconnected)** mode with zero route mutations until you connect; control daily connections from the tray or browser with **no UAC prompts**.
  - **Anti-DPI Transport & Auto-Fallback (v1.3.0)**: supports `auto` (prefers obfuscated UDP, seamlessly falls back to `:443` TLS tunnel on post-handshake UDP DPI blackhole), `obfs_udp`, `tls443`, and `raw_udp`; dials pre-resolved physical IPv4 for domain rendezvous URLs to eliminate tunnel DNS deadlocks, with 180s + `RxBytes` health monitoring.
  - **Safe Connect**: brings up only the VPN internal subnet route, pulses a handshake, and promotes full/split routes only after connectivity succeeds within 5s.
  - **Pure-GUI 4-State System Tray (`-H=windowsgui`)**: Green (Connected), Gray (Standby), Amber (Connecting), Red (Service Stopped), featuring `TaskbarCreated` recovery and single-instance enforcement.

- **Android Client (`wgx/android`, `dev.wgx.android`)**
  - Single-page Kotlin + Jetpack Compose Material 3 app with QR scanning and clipboard `wgx://v1/...` import.
  - Built-in SPKI certificate pinning (no Android 7+ user CA installation required) plus standard CA trust for ACME certificates.
  - Prebuilt `libwg-go.so` across `arm64-v8a`, `armeabi-v7a`, `x86`, and `x86_64` with `wgSetConfig` hot port switching, native `WGX-OBFS-v1` UDP obfuscation, `:443` TLS/WebSocket tunnel fallback (`auto` mode), and `exclude_lan` / `global` / `custom` CIDR + per-app split tunneling.

---

## Architecture

```mermaid
flowchart LR
    subgraph Srv["Server: wgx-server.exe (Windows Service)"]
        S_Web["Local Web UI (127.0.0.1:19090)"]
        S_TLS["Native TLS :443 (self_signed / imported / acme)"]
        S_RV["Anti-Storm Rendezvous (Health Gate + 24h Blacklist)"]
        S_WG["WireGuardNT (wireguard.dll) + NetNat"]
        S_Web --> S_TLS --> S_RV --> S_WG
    end

    subgraph Win["Windows Client: wgx-client.exe + wgx-tray.exe"]
        W_Tray["Pure-GUI Tray + Local Web UI (127.0.0.1:19091)"]
        W_Svc["WgxClient Service (Safe Connect + Dynamic /32)"]
        W_WG["WireGuardNT + Split DNS Proxy"]
        W_Tray --> W_Svc --> W_WG
    end

    subgraph And["Android Client: dev.wgx.android"]
        A_UI["Compose App (QR / Clipboard wgx://v1/)"]
        A_RV["Pinned HTTPS Rendezvous Client"]
        A_Go["VpnService + libwg-go (wgSetConfig)"]
        A_UI --> A_RV --> A_Go
    end

    Win <-->|"HTTPS :443 (Lookup / Self-Heal)"| S_TLS
    And <-->|"HTTPS :443 (Lookup / Self-Heal)"| S_TLS
    Win <-->|"WireGuard UDP (Active Port Pool)"| S_WG
    And <-->|"WireGuard UDP (Active Port Pool)"| S_WG
```

---

## Requirements & Ports

| Item | Requirement / Default | Notes |
|---|---|---|
| **Server OS** | Windows Server 2019+ / Windows 10/11 (`amd64`, Admin) | Supports Windows `New-NetNat` (ensure ICS `SharedAccess` is stopped) |
| **Windows Client** | Windows 10 / 11 (`amd64`) | Admin needed once for service install; daily toggle requires no UAC |
| **Android Client** | Android 7.0+ (API 24+, targetSdk 35) | Includes `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64` |
| **Public Firewall** | **TCP `443`** + **UDP `22000–22999`** (configurable) | Optional TCP `80` for ACME HTTP-01 (or leave blank for TLS-ALPN-01 on `:443`) |
| **Loopback UI Ports** | `127.0.0.1:19090` (Server), `127.0.0.1:19091` (Client) | Loopback-only with Token + CSRF protection |
| **Client Local Proxies** | `127.0.0.53:53` (Split DNS), `127.0.0.1:10808` (Mixed SOCKS5/HTTP) | Mixed proxy disabled by default |

---

## 5-Minute Quickstart (Release Installers)

Download the installers from [GitHub Releases](https://github.com/wzc20090621-gif/wgx/releases) and verify against `SHA256SUMS.txt`:
- **Windows Client (Recommended)**: `WGX-Client-Setup-v1.3.1-amd64.exe` (native GUI setup, no PowerShell required, standard Apps & Features uninstaller)
- **Windows Server (Recommended)**: `WGX-Server-Setup-v1.3.1-amd64.exe` (native GUI setup with Endpoint/Port wizard and standard uninstaller)
- **Android Client**: `wgx-android-debug.apk`
- Portable archive / scripts: `wgx-windows-bundle-amd64.zip`

> Upgrading an active legacy WireGuard deployment without dropping your connection? Follow [docs/MIGRATION.md](docs/MIGRATION.md).

### 1. Server Setup (`WGX-Server-Setup` / `wgx-server.exe`)

Allow **TCP `443`** and **UDP `22000–22999`** in your firewall/security group:

- **Option A (Recommended GUI Installer)**: Run **`WGX-Server-Setup-v1.3.1-amd64.exe`**, enter your Public Endpoint and Rendezvous Port (`443` default, or `8443` for side-by-side), and complete the wizard. Silent deploy: `/S /ENDPOINT=203.0.113.10 /PORT=443`.
- **Option B (Portable PowerShell Script)**: Extract `wgx-windows-bundle-amd64.zip` and run in **Administrator PowerShell**:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\deploy\server-phase1-sidebyside.ps1 -PublicEndpoint "203.0.113.10" -RendezvousPort 443
```

Open `http://127.0.0.1:19090` on the server, sign in with the printed `Admin Token` (or via Start Menu / `wgx-server.exe status`), add devices under **设备管理**, and copy `wgx://v1/...` or show the QR code. To enable automatic Let's Encrypt certificates without port 80, select **ACME** in **证书中心**, enter your domain, and leave HTTP-01 empty (uses TLS-ALPN-01 on `:443`).

### 2. Windows Client & Pure-GUI Tray (`WGX-Client-Setup` / `wgx-client.exe`)

- **Option A (Recommended GUI Installer)**: Run **`WGX-Client-Setup-v1.3.1-amd64.exe`** (no PowerShell needed; supports silent install `/S` and `/NOAUTOSTART`).
- **Option B (Portable PowerShell Script)**: Run in **Administrator PowerShell**:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\deploy\client-install.ps1
```

| Tray Icon | State | Quick Actions |
|---|---|---|
| **Gray Shield** | Standby (service running, VPN disconnected) | **Left-click**: Open Web UI (`127.0.0.1:19091`) |
| **Amber Shield** | Pre-flight lookup / Safe Connect handshake check | **Right-click**: Live status, Connect / Disconnect |
| **Green Shield + Dot** | Connected & protected | **Right-click**: Switch `exclude_lan` / `global` / `custom` |
| **Red Shield** | `WgxClient` service stopped | **Right-click**: Emergency Reset Network / Exit Tray |

Pass `-NoAutoStartTray` to `client-install.ps1` if you do not want the tray shortcut added to Startup.

### 3. Android Client (`wgx-android-debug.apk`)

Install `wgx-android-debug.apk` (`dev.wgx.android`), open **WGX VPN**, tap **扫码导入** (or paste `wgx://v1/...`), grant VPN permission, and connect.

### 4. (Optional) Two-Hop / Multi-Hop Chaining in 30 Seconds

The same `WGX-Server-Setup-v1.3.1-amd64.exe` supports **single-hop, two-hop, or N-hop chains** (`Client ↔ Hop 1 ↔ Hop 2 [↔ Hop 3...] ↔ Internet`) with **zero changes to Windows or Android clients**:

1. **Final Exit Server**: Keep direct mode, create a peer (e.g., `hop1-relay`) in Web UI **2. 设备管理**, and copy its `wgx://v1/...` URI.
2. **Relay Server(s)**: Open `http://127.0.0.1:19090` → **5. 二跳级联** → paste the next hop's `wgx://v1/...` URI and enable chaining (or run `wgx-server.exe upstream-import -uri "wgx://v1/..." -enable`).
3. **Clients**: Import only **Hop 1's** `wgx://v1/...` pairing code. Clients only ever talk HTTPS `:443` and UDP to Hop 1 (observers on Client ↔ Hop 1 never see Hop 2+), identical `10.254.0.0/24` subnets across hops never collide, and MTU does not shrink with hop count because each hop decrypts and re-encrypts at L3. For extra stealth, restrict the exit server's security group (TCP `443` + UDP `22000–22999`) to the relay server's public IP, use independent TLS domains/certificates per hop, and keep chains acyclic (`A → B → C`).

---

## CLI Quick Reference

```powershell
# Server
wgx-server.exe status
wgx-server.exe reset-token
wgx-server.exe upstream-import -uri "wgx://v1/..." -enable
wgx-server.exe run -no-tunnel -rv-listen 127.0.0.1:18443

# Windows Client & Tray
wgx-client.exe status
wgx-client.exe import -uri "wgx://v1/..."
wgx-client.exe run -tray
wgx-tray.exe -data "C:\ProgramData\wgx-client"
```

---

## Building from Source

```powershell
# Windows Binaries (Go 1.26+)
cd wgx
go vet ./...
go test -count=1 ./...
go build -trimpath -ldflags "-s -w" -o ..\dist\wgx-server.exe ./cmd/wgx-server
go build -trimpath -ldflags "-s -w" -o ..\dist\wgx-client.exe ./cmd/wgx-client
go build -trimpath -ldflags "-s -w -H=windowsgui" -o ..\dist\wgx-tray.exe ./cmd/wgx-tray
```

```bash
# Android APK (JDK 21 + Android SDK 36)
cd wgx/android
./gradlew testDebugUnitTest assembleDebug --no-daemon
```

---

## Documentation & License

- **Detailed User & Troubleshooting Guide (ZH)**: [docs/USER_GUIDE.md](docs/USER_GUIDE.md)
- **Architecture & Protocol Spec (ZH)**: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Zero-Disconnection Side-by-Side Migration Guide (ZH)**: [docs/MIGRATION.md](docs/MIGRATION.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **License**: [MIT License](LICENSE)

> **Disclaimer**: Intended for self-hosted remote access, private networking, and authorized communications research. Users are responsible for complying with applicable local laws and cloud provider terms of service.
