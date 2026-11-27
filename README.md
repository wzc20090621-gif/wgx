# WGX — Full-Stack Self-Healing WireGuard Suite

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**WGX** is a self-contained, user-friendly WireGuard stack designed for resilient personal and small-team deployments. It replaces multi-process legacy setups (`WS4W` + `Caddy` + external `wireguard.exe`) with single-binary Windows executables, an embedded HTTPS `:443` decoy rendezvous endpoint with 4-layer anti-storm UDP port rotation, kernel-mode **WireGuardNT** throughput, **Safe Connect** anti-lockout verification, and a Jetpack Compose Android client (`dev.wgx.android`).

---

## Key Features

- **Single-Binary Windows Server (`wgx-server.exe`)**
  - Embeds Microsoft-signed `wireguard.dll` (**WireGuardNT** kernel-mode data plane) and an embedded management Web UI (`127.0.0.1:19090`).
  - Native HTTPS `:443` rendezvous endpoint returning an innocuous HTML status page to unauthenticated `GET /` requests and carrying X25519 + HMAC-SHA256 port-negotiation metadata to authenticated `POST /` clients.
  - **4-Layer Anti-Storm UDP Port Rotation**: active-peer 60s handshake health gate (ignores false `state=down` reports when another peer is healthy), 30s per-peer & 300s global cooldowns, 24h bad-port blacklist, and atomic `state.json` persistence with instant in-process `ListenPort` hot-swaps.
  - **3-Mode Live TLS Hot-Swap**: switch lock-free via `GetCertificate` between `self_signed` (zero-CA-install ECDSA + SPKI Pinning), `imported` (PEM / PFX), and `acme` (automatic Let's Encrypt via HTTP-01 or TLS-ALPN-01 on `:443`) without interrupting active UDP tunnels.
  - Idempotent Windows `NetNat` provisioning & firewall rule management.

- **Windows Client Service & Pure-GUI System Tray (`wgx-client.exe` + `wgx-tray.exe`)**
  - Runs `WgxClient` as a Windows Service (boots in standby/disconnected mode — zero route changes until connected) with an embedded local Web UI (`127.0.0.1:19091`).
  - **Safe Connect (Anti-Lockout)**: brings up only the VPN internal subnet first, pulses a WireGuard handshake, and promotes full/split-tunnel routes **only** after verifying connectivity within 5s.
  - **Dynamic `/32` Physical Gateway Tracker**: watches Windows route/interface changes across Ethernet, Wi-Fi, and mobile hotspots and migrates the server `/32` bypass route automatically.
  - **3-Mode Split Tunneling + Optional Proxies**: `exclude_lan` (default), `global`, and `custom` IP/CIDR + domain matching via a lightweight local DNS split proxy (`pkg/route/dnsproxy`), plus an optional local mixed SOCKS5/HTTP proxy.
  - **Pure-GUI System Tray (`wgx-tray.exe`)**: `-H=windowsgui` companion with crisp anti-aliased multi-state shield icons (**Green** = Connected, **Gray** = Standby, **Amber** = Connecting, **Red** = Service Stopped), automatic `TaskbarCreated` recovery, single-instance guard, and quick route switching.

- **Android Client (`wgx/android`, package `dev.wgx.android`)**
  - Minimal single-page Kotlin + Jetpack Compose Material 3 app with CameraX/ZXing QR code scanning and `wgx://v1/...` URI import.
  - Direct SPKI Pinning verification (no user CA installation required on Android 7+) alongside standard system trust roots for ACME/CA certificates.
  - Reuses prebuilt `libwg-go.so` across `arm64-v8a`, `armeabi-v7a`, `x86`, and `x86_64` with `wgSetConfig` hot port updates, plus `exclude_lan` / `global` / `custom` CIDR + per-app split tunneling.

---

## Architecture

```mermaid
flowchart LR
    subgraph Srv["Server: wgx-server.exe (Windows Service)"]
        S_Web["Local Web UI (127.0.0.1:19090)"]
        S_TLS["Native TLS :443 (self_signed / imported / acme)"]
        S_RV["Rendezvous State Machine (Anti-Storm + 24h Blacklist)"]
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

    Win <-->|"HTTPS :443 (SPKI Pinning / System CA)"| S_TLS
    And <-->|"HTTPS :443 (SPKI Pinning / System CA)"| S_TLS
    Win <-->|"WireGuard UDP (Active Port Pool)"| S_WG
    And <-->|"WireGuard UDP (Active Port Pool)"| S_WG
```

---

## Repository Layout

```text
.
├── LICENSE
├── README.md
├── docs/
│   ├── ARCHITECTURE.md               # Full protocol, routing, and security architecture design
│   └── DEPLOYMENT_AND_MIGRATION.md   # Side-by-side verification, :443 cutover, and cleanup runbook
└── wgx/
    ├── go.mod
    ├── cmd/
    │   ├── wgx-server/               # Windows Server service & CLI
    │   ├── wgx-client/               # Windows Client service & CLI
    │   └── wgx-tray/                 # Pure-GUI Windows system tray companion
    ├── pkg/
    │   ├── proto/                    # wgx://v1/ pairing payload codec, Curve25519 + HMAC auth, HTML decoy
    │   ├── tlsmanager/               # 3-mode hot-swappable TLS + SPKI pinning
    │   ├── route/                    # CIDR difference router, physical gateway watcher, DNS & mixed proxy
    │   └── wgnt/                     # Embedded wireguard.dll loader & WireGuardNT UAPI wrapper
    ├── internal/
    │   ├── server/                   # State store, rendezvous state machine, NetNat, Web UI server
    │   ├── client/                   # Safe Connect controller, split-tunnel runtime, Web UI server
    │   └── tray/                     # Anti-aliased shield icons, PE .syso generator, Win32 tray loop
    ├── web/                          # Embedded static assets (server & client Web UIs)
    ├── deploy/                       # PowerShell scripts for deployment, probing, cutover, and cleanup
    ├── third_party/wireguard-windows/# Minimal WireGuardNT / winipcfg / firewall Go bindings (MIT)
    └── android/                      # Standalone Gradle / Jetpack Compose Android project
```

---

## Quickstart (Using Prebuilt Release Assets)

Download `wgx-windows-bundle-amd64.zip` (or individual binaries) and `wgx-android-debug.apk` from the [GitHub Releases](../../releases) page, and verify checksums against `SHA256SUMS.txt`.

### 1. Windows Server (`wgx-server.exe`)

Ensure your cloud security group / firewall allows **TCP `443`** and your UDP port pool (default **UDP `22000–22999`**), then run in **Administrator PowerShell**:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\deploy\server-phase1-sidebyside.ps1 -PublicEndpoint "203.0.113.10" -RendezvousPort 443
```

Open `http://127.0.0.1:19090` in the server browser, paste the printed `Admin Token`, create devices under **设备管理**, and copy the `wgx://v1/...` pairing URI or scan the QR code.

> To migrate from an older setup using port `:8443` side-by-side first, see [docs/DEPLOYMENT_AND_MIGRATION.md](docs/DEPLOYMENT_AND_MIGRATION.md).

### 2. Windows Client (`wgx-client.exe` + `wgx-tray.exe`)

In **Administrator PowerShell** inside your extracted release folder:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\deploy\client-install.ps1
```

This installs the `WgxClient` service in standby mode (boots disconnected without touching routes) and launches `wgx-tray.exe` in the notification area (also registered to auto-start on sign-in; pass `-NoAutoStartTray` to disable). Left-click the tray icon to open the Web UI (`http://127.0.0.1:19091`), paste your `wgx://v1/...` pairing string, and click **一键连接**.

### 3. Android Client (`wgx-android-debug.apk`)

Install `wgx-android-debug.apk` (package `dev.wgx.android`), open **WGX VPN**, tap **扫码导入** (or paste `wgx://v1/...`), grant VPN permission, and connect.

---

## Building from Source

### Windows Binaries (Go 1.26+)

```powershell
cd wgx
go vet ./...
go test -count=1 ./...

go build -trimpath -ldflags "-s -w" -o ..\dist\wgx-server.exe ./cmd/wgx-server
go build -trimpath -ldflags "-s -w" -o ..\dist\wgx-client.exe ./cmd/wgx-client
go build -trimpath -ldflags "-s -w -H=windowsgui" -o ..\dist\wgx-tray.exe ./cmd/wgx-tray
```

### Android APK (JDK 21 + Android SDK 36)

```bash
cd wgx/android
# Ensure local.properties points sdk.dir to your Android SDK path
./gradlew testDebugUnitTest assembleDebug --no-daemon
```

---

## Documentation & License

- [Architecture & Protocol Specification](docs/ARCHITECTURE.md)
- [Side-by-Side Verification & Migration Guide](docs/DEPLOYMENT_AND_MIGRATION.md)
- Released under the [MIT License](LICENSE).
