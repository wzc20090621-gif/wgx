#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$DataDir = 'C:\ProgramData\wgx-server',
    [switch]$EnableACME,
    [string]$ACMEDomain = 'vpn.example.com',
    [string]$ACMEEmail = '',
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[System.Net.WebRequest]::DefaultWebProxy = New-Object System.Net.WebProxy

$statePath = Join-Path $DataDir 'state.json'
if (-not (Test-Path -LiteralPath $statePath)) {
    throw "State file not found at $statePath. Run server-phase1-sidebyside.ps1 first."
}

$svc = Get-Service -Name 'WgxServer' -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status -ne 'Running') {
    throw 'WgxServer service must be Running before executing Phase 2 cutover.'
}

if (-not $Force) {
    Write-Host '!!! PHASE 2 CUTOVER WARNING !!!' -ForegroundColor Yellow
    Write-Host 'This script will stop & disable legacy Caddy / WS4W / WireGuardTunnel$wg_server, switch WgxServer to TCP 443,'
    Write-Host 'and migrate Windows NetNat to 10.254.0.0/24 so old 12000/443 tunnels stop serving traffic.'
    $confirm = Read-Host 'Type CUTOVER to continue'
    if ($confirm -ne 'CUTOVER') {
        throw 'Aborted by operator confirmation check.'
    }
}

Write-Host '=== [1/5] Backup Legacy Configuration & Network State ===' -ForegroundColor Cyan
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupDir = "C:\ProgramData\wgx-backup-$stamp"
New-Item -ItemType Directory -Force -Path $backupDir | Out-Null

Copy-Item -LiteralPath $statePath -Destination (Join-Path $backupDir 'wgx-state-pre-cutover.json') -Force
Get-NetNat -ErrorAction SilentlyContinue | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $backupDir 'netnat.json') -Encoding UTF8
Get-Service -Name 'Caddy', 'caddy', 'WireGuardTunnel$*', 'WgServerforWindows*', 'WgxServer' -ErrorAction SilentlyContinue |
    Select-Object Name, DisplayName, Status, StartType | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $backupDir 'services.json') -Encoding UTF8
Get-ScheduledTask -ErrorAction SilentlyContinue |
    Where-Object { $_.TaskName -match 'wg|caddy|rendezvous' } |
    Select-Object TaskName, TaskPath, State | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $backupDir 'scheduled-tasks.json') -Encoding UTF8
Write-Host "Backup saved to: $backupDir"

Write-Host '=== [2/5] Stop & Disable Legacy Caddy / WS4W / Scheduled Tasks ===' -ForegroundColor Cyan
$legacyServices = @('WireGuardTunnel$wg_server', 'Caddy', 'caddy', 'WgServerforWindowsService')
foreach ($name in $legacyServices) {
    $s = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($s) {
        Write-Host "Stopping & disabling service: $name"
        if ($s.Status -ne 'Stopped') {
            Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
        }
        Set-Service -Name $name -StartupType Disabled -ErrorAction SilentlyContinue
    }
}

Get-Process -Name 'caddy' -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host "Stopping stray caddy process PID=$($_.Id)"
    Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
}

Get-ScheduledTask -ErrorAction SilentlyContinue |
    Where-Object { $_.TaskName -match 'rendezvous|caddy|ws4w' -and $_.TaskName -notmatch 'Wgx' } |
    ForEach-Object {
        Write-Host "Disabling legacy scheduled task: $($_.TaskName)"
        Disable-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction SilentlyContinue | Out-Null
    }

Write-Host '=== [3/5] Migrate Windows NetNat to 10.254.0.0/24 ===' -ForegroundColor Cyan
$state = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
$targetSubnet = if ($state.subnet) { $state.subnet } else { '10.254.0.0/24' }

$oldNats = @(Get-NetNat -ErrorAction SilentlyContinue)
foreach ($nat in $oldNats) {
    if ($nat.InternalIPInterfaceAddressPrefix -ne $targetSubnet) {
        Write-Host "Removing legacy NetNat '$($nat.Name)' ($($nat.InternalIPInterfaceAddressPrefix))..."
        Remove-NetNat -Name $nat.Name -Confirm:$false
    }
}

$token = $state.adminToken
$headers = @{ 'X-WGX-Token' = $token }
$natResult = Invoke-RestMethod -Uri 'http://127.0.0.1:19090/api/netnat/ensure' -Headers $headers -Method Post
Write-Host "NetNat result: $($natResult.message)"

Write-Host '=== [4/5] Rebind Rendezvous HTTPS Listener to :443 ===' -ForegroundColor Cyan
$settings = Invoke-RestMethod -Uri 'http://127.0.0.1:19090/api/settings' -Headers $headers -Method Get
$settings.rendezvousListenAddr = ':443'
if ($EnableACME) {
    $settings.rendezvousPublicUrl = "https://${ACMEDomain}/"
    $settings.httpChallengeAddr = ':80'
} elseif ($settings.publicEndpoint) {
    $settings.rendezvousPublicUrl = "https://$($settings.publicEndpoint)/"
} else {
    $settings.rendezvousPublicUrl = ''
}

$settingsBytes = [System.Text.Encoding]::UTF8.GetBytes(($settings | ConvertTo-Json -Depth 10))
Invoke-RestMethod -Uri 'http://127.0.0.1:19090/api/settings' -Headers $headers -Method Post -ContentType 'application/json; charset=utf-8' -Body $settingsBytes | Out-Null

if ($EnableACME) {
    Write-Host "Switching TLS mode to automatic ACME for domain '$ACMEDomain'..."
    & netsh advfirewall firewall delete rule name=WGX-Server-HTTP01 | Out-Null
    & netsh advfirewall firewall add rule name=WGX-Server-HTTP01 dir=in action=allow protocol=TCP localport=80 profile=any | Out-Null
    $acmeBytes = [System.Text.Encoding]::UTF8.GetBytes((@{
        domain = $ACMEDomain
        email = $ACMEEmail
        httpChallengeAddr = ':80'
    } | ConvertTo-Json))
    Invoke-RestMethod -Uri 'http://127.0.0.1:19090/api/tls/acme' -Headers $headers -Method Post -ContentType 'application/json; charset=utf-8' -Body $acmeBytes | Out-Null
}

Write-Host '=== [5/5] Verify TCP 443 Listener Locally ===' -ForegroundColor Green
Start-Sleep -Milliseconds 500
$tcp = New-Object System.Net.Sockets.TcpClient
$tcp.Connect('127.0.0.1', 443)
$ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, { $true })
try {
    $targetHost = if ($EnableACME) { $ACMEDomain } else { '127.0.0.1' }
    $ssl.AuthenticateAsClient($targetHost)
    $req = [System.Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: $targetHost`r`nConnection: close`r`n`r`n")
    $ssl.Write($req, 0, $req.Length)
    $ssl.Flush()
    $reader = New-Object System.IO.StreamReader($ssl)
    $resp = $reader.ReadToEnd()
    if ($resp -notmatch 'HTTP/1\.\d 200' -or $resp -notmatch 'data-node=""') {
        throw "Unexpected 443 response after cutover:`n$resp"
    }
    Write-Host 'TCP 443 decoy GET / check PASSED (HTTP 200, data-node="").' -ForegroundColor Green
} finally {
    $ssl.Dispose()
    $tcp.Dispose()
}

Write-Host ''
Write-Host 'Cutover complete! Important reminder:' -ForegroundColor Yellow
Write-Host 'If your clients previously paired using :8443, re-export fresh pairing QR/URI strings from http://127.0.0.1:19090 (now pointing to :443).'
Write-Host "Rollback backup directory: $backupDir"
