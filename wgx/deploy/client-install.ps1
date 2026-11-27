#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\Program Files\WGX-Client',
    [string]$DataDir = 'C:\ProgramData\wgx-client',
    [switch]$NoAutoStartTray
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[System.Net.WebRequest]::DefaultWebProxy = New-Object System.Net.WebProxy

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
function Resolve-DistAsset {
    param([string]$FileName, [switch]$Required)
    $found = @(
        (Join-Path $ScriptDir $FileName),
        (Join-Path (Split-Path -Parent $ScriptDir) $FileName),
        (Join-Path (Split-Path -Parent (Split-Path -Parent $ScriptDir)) ("dist\$FileName"))
    ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($Required -and -not $found) {
        throw "Cannot locate $FileName near $ScriptDir."
    }
    return $found
}

$SourceExe = Resolve-DistAsset -FileName 'wgx-client.exe' -Required
$SourceTray = Resolve-DistAsset -FileName 'wgx-tray.exe' -Required
$SourceIco = Resolve-DistAsset -FileName 'wgx.ico'

Write-Host '=== [1/4] Install wgx-client.exe & wgx-tray.exe ===' -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null
$TargetExe = Join-Path $InstallDir 'wgx-client.exe'
$TargetTray = Join-Path $InstallDir 'wgx-tray.exe'
$TargetIco = Join-Path $InstallDir 'wgx.ico'

$trayProcs = @(Get-Process -Name 'wgx-tray' -ErrorAction SilentlyContinue)
if ($trayProcs.Count -gt 0) {
    Write-Host 'Stopping running wgx-tray process(es) before updating...'
    $trayProcs | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400
}

$existingSvc = Get-Service -Name 'WgxClient' -ErrorAction SilentlyContinue
if ($existingSvc -and $existingSvc.Status -eq 'Running') {
    Stop-Service -Name 'WgxClient' -Force
    $existingSvc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
}

Copy-Item -LiteralPath $SourceExe -Destination $TargetExe -Force
Copy-Item -LiteralPath $SourceTray -Destination $TargetTray -Force
if ($SourceIco) {
    Copy-Item -LiteralPath $SourceIco -Destination $TargetIco -Force
}

Write-Host '=== [2/4] Install & Start WgxClient Service ===' -ForegroundColor Cyan
$strayProcs = @(Get-Process -Name 'wgx-client' -ErrorAction SilentlyContinue)
if ($strayProcs.Count -gt 0) {
    Write-Host "Stopping standalone wgx-client process(es) (PID: $(($strayProcs | ForEach-Object { $_.Id }) -join ', ')) so 127.0.0.1:19091 does not conflict..." -ForegroundColor Yellow
    $strayProcs | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 800
}

if (-not $existingSvc) {
    & $TargetExe service install -data $DataDir
    if ($LASTEXITCODE -ne 0) {
        throw "wgx-client.exe service install failed (exit $LASTEXITCODE)"
    }
}

Set-Service -Name 'WgxClient' -StartupType Automatic
Start-Service -Name 'WgxClient'
$svc = Get-Service -Name 'WgxClient'
$svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(15))

for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 250
    try {
        $chk = Invoke-RestMethod -Uri 'http://127.0.0.1:19091/api/auth/check' -TimeoutSec 2
        if ($null -ne $chk) { break }
    } catch {}
}

Write-Host '=== [3/4] Create Pure-GUI Tray Shortcuts (Auto-Start On Boot) ===' -ForegroundColor Cyan
$wsh = New-Object -ComObject WScript.Shell
$iconLoc = if (Test-Path -LiteralPath $TargetIco) { "$TargetIco,0" } else { "$TargetTray,0" }

$desktopDir = [Environment]::GetFolderPath('Desktop')
if ($desktopDir) {
    $lnkPath = Join-Path $desktopDir 'WGX 客户端托盘.lnk'
    $sc = $wsh.CreateShortcut($lnkPath)
    $sc.TargetPath = $TargetTray
    $sc.Arguments = "-data `"$DataDir`""
    $sc.WorkingDirectory = $InstallDir
    $sc.IconLocation = $iconLoc
    $sc.Description = '启动 WGX 客户端系统托盘图标'
    $sc.Save()
    Write-Host "Desktop shortcut created: $lnkPath"
}

$startupDir = [Environment]::GetFolderPath('Startup')
$startupLnk = if ($startupDir) { Join-Path $startupDir 'WGX 客户端托盘.lnk' } else { '' }
if (-not $NoAutoStartTray) {
    if ($startupLnk) {
        $sc2 = $wsh.CreateShortcut($startupLnk)
        $sc2.TargetPath = $TargetTray
        $sc2.Arguments = "-data `"$DataDir`""
        $sc2.WorkingDirectory = $InstallDir
        $sc2.IconLocation = $iconLoc
        $sc2.Description = '开机自动启动 WGX 客户端系统托盘图标'
        $sc2.Save()
        Write-Host "Startup auto-launch shortcut created: $startupLnk"
    }
    Start-Process -FilePath $TargetTray -ArgumentList "-data `"$DataDir`"" -WorkingDirectory $InstallDir
    Write-Host 'Started wgx-tray.exe immediately in notification area.'
} elseif ($startupLnk -and (Test-Path -LiteralPath $startupLnk)) {
    Remove-Item -LiteralPath $startupLnk -Force
    Write-Host "Removed Startup tray shortcut (-NoAutoStartTray): $startupLnk"
}

Write-Host '=== [4/4] Ready (Existing Legacy WireGuard Tunnel Untouched) ===' -ForegroundColor Green
& $TargetExe status -data $DataDir
Write-Host ''
Write-Host 'Mode: WgxClient starts on boot in standby (VPN disconnected) state — no virtual NIC or routes until you click Connect.'
Write-Host 'Tray: Pure-GUI wgx-tray.exe starts automatically at sign-in with dynamic status icon (Gray=Standby, Amber=Connecting, Green=Connected, Red=Stopped).'
Write-Host 'Control (no UAC needed): Left-click tray icon or bookmark Direct Login URL (http://127.0.0.1:19091/?token=...), right-click for quick menu.'
Write-Host 'Note: Disconnect any legacy WireGuard tunnel before connecting wgx0 so default routes do not compete.'
