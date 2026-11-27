#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$PublicEndpoint = '203.0.113.10',
    [string]$InstallDir = 'C:\Program Files\WGX-Server',
    [string]$DataDir = 'C:\ProgramData\wgx-server',
    [int]$RendezvousPort = 8443
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Ensure loopback REST calls bypass any host proxy settings.
[System.Net.WebRequest]::DefaultWebProxy = New-Object System.Net.WebProxy

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SourceExe = @(
    (Join-Path $ScriptDir 'wgx-server.exe'),
    (Join-Path (Split-Path -Parent $ScriptDir) 'wgx-server.exe'),
    (Join-Path (Split-Path -Parent (Split-Path -Parent $ScriptDir)) 'dist\wgx-server.exe')
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

if (-not $SourceExe) {
    throw "Cannot locate wgx-server.exe near $ScriptDir. Place wgx-server.exe alongside this script or in its parent folder."
}

Write-Host '=== [1/5] Coexistence Pre-Check (Read-Only) ===' -ForegroundColor Cyan
Write-Host 'Existing NetNat rules:'
$existingNats = @(Get-NetNat -ErrorAction SilentlyContinue)
if ($existingNats.Count -eq 0) {
    Write-Host '  (none)'
} else {
    $existingNats | Format-Table Name, InternalIPInterfaceAddressPrefix -AutoSize | Out-String | Write-Host
}

Write-Host "Checking TCP port $RendezvousPort availability..."
$tcpInUse = Get-NetTCPConnection -LocalPort $RendezvousPort -State Listen -ErrorAction SilentlyContinue
if ($tcpInUse) {
    throw "TCP port $RendezvousPort is already in use by PID $($tcpInUse[0].OwningProcess). Specify another -RendezvousPort."
}

Write-Host 'Existing legacy services (left completely untouched):'
Get-Service -Name 'Caddy', 'caddy', 'WireGuardTunnel$*', 'WgServerforWindows*' -ErrorAction SilentlyContinue |
    Select-Object Name, Status, StartType | Format-Table -AutoSize | Out-String | Write-Host

Write-Host '=== [2/5] Install wgx-server.exe & WgxServer Service ===' -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null
$TargetExe = Join-Path $InstallDir 'wgx-server.exe'

$existingSvc = Get-Service -Name 'WgxServer' -ErrorAction SilentlyContinue
if ($existingSvc -and $existingSvc.Status -eq 'Running') {
    Write-Host 'Stopping existing WgxServer service to update binary...'
    Stop-Service -Name 'WgxServer' -Force
    $existingSvc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
}

Copy-Item -LiteralPath $SourceExe -Destination $TargetExe -Force

if (-not $existingSvc) {
    & $TargetExe service install -data $DataDir
    if ($LASTEXITCODE -ne 0) {
        throw "wgx-server.exe service install failed (exit $LASTEXITCODE)"
    }
}

Write-Host '=== [3/5] Start WgxServer Service ===' -ForegroundColor Cyan
Start-Service -Name 'WgxServer'
$svc = Get-Service -Name 'WgxServer'
$svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(15))

$ready = $false
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 250
    try {
        $chk = Invoke-RestMethod -Uri 'http://127.0.0.1:19090/api/auth/check' -TimeoutSec 2
        if ($null -ne $chk) {
            $ready = $true
            break
        }
    } catch {}
}
if (-not $ready) {
    throw 'WgxServer Web UI on http://127.0.0.1:19090 did not respond in time. Inspect Windows Event Viewer / state.json.'
}

Write-Host '=== [4/5] Configure Side-by-Side Parameters (8443 + 22000-22999) ===' -ForegroundColor Cyan
$statePath = Join-Path $DataDir 'state.json'
$state = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
$token = $state.adminToken
$headers = @{ 'X-WGX-Token' = $token }

$settings = Invoke-RestMethod -Uri 'http://127.0.0.1:19090/api/settings' -Headers $headers -Method Get
$settings.publicEndpoint = $PublicEndpoint
$settings.rendezvousListenAddr = ":$RendezvousPort"
$settings.rendezvousPublicUrl = "https://${PublicEndpoint}:${RendezvousPort}/"
$settings.portPoolStart = 22000
$settings.portPoolEnd = 22999
$settings.defaultRouteMode = 'exclude_lan'

$bodyBytes = [System.Text.Encoding]::UTF8.GetBytes(($settings | ConvertTo-Json -Depth 10))
Invoke-RestMethod -Uri 'http://127.0.0.1:19090/api/settings' -Headers $headers -Method Post -ContentType 'application/json; charset=utf-8' -Body $bodyBytes | Out-Null

# Refresh self-signed cert SAN to include PublicEndpoint if currently in self_signed mode.
$tlsInfo = Invoke-RestMethod -Uri 'http://127.0.0.1:19090/api/tls' -Headers $headers -Method Get
if ($tlsInfo.info.mode -eq 'self_signed') {
    $sanBody = [System.Text.Encoding]::UTF8.GetBytes((@{ hosts = @($PublicEndpoint, '127.0.0.1', 'localhost') } | ConvertTo-Json))
    Invoke-RestMethod -Uri 'http://127.0.0.1:19090/api/tls/selfsigned' -Headers $headers -Method Post -ContentType 'application/json; charset=utf-8' -Body $sanBody | Out-Null
}

$status = Invoke-RestMethod -Uri 'http://127.0.0.1:19090/api/status' -Headers $headers -Method Get

Write-Host '=== [5/5] Side-by-Side Summary ===' -ForegroundColor Green
& $TargetExe status -data $DataDir
Write-Host ''
Write-Host "Web UI URL   : http://127.0.0.1:19090"
Write-Host "Admin Token  : $token"
Write-Host "NetNat State : $($status.netNat.message)"
if ($status.netNat.conflict) {
    Write-Host ''
    Write-Warning @"
Detected existing NetNat '$($status.netNat.existingName)' ($($status.netNat.existingPrefix)).
For coexistence safety, Phase 1 left it untouched. WireGuard handshakes, 10.254.0.1 ping,
port rotation, Safe Connect, and TLS hot-swap work now without touching old 12000/443.
Windows WinNAT requires an exact subnet match (10.254.0.0/24; wider supernets like /22 will NOT translate traffic),
so full outbound Internet NAT for 10.254.0.0/24 activates cleanly in Phase 2 (server-phase2-cutover-443.ps1).
"@
}
Write-Host ''
Write-Host 'Next: Open http://127.0.0.1:19090 in server browser -> 设备管理 -> 创建设备并导出 wgx:// 配对码或二维码。'
