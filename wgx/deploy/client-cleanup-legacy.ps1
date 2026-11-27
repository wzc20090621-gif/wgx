[CmdletBinding()]
param(
    [switch]$DisableOldTunnel,
    [string]$LegacyTunnelName = 'wg_legacy',
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$targets = @(
    'C:\wgnew',
    'C:\wgwork',
    'C:\wgc.etl',
    'C:\wgc.txt',
    'C:\wgcap.txt',
    'C:\wgdiag.txt'
)
$legacyServiceName = "WireGuardTunnel`$$LegacyTunnelName"

if (-not $Force) {
    Write-Host 'The following diagnostic leftovers will be deleted (if present):' -ForegroundColor Yellow
    foreach ($t in $targets) {
        if (Test-Path -LiteralPath $t) { Write-Host "  - $t" }
    }
    if ($DisableOldTunnel) {
        Write-Host "  - Service $legacyServiceName will be stopped and set to Manual startup."
    }
    $confirm = Read-Host 'Type CLEANUP to proceed'
    if ($confirm -ne 'CLEANUP') {
        throw 'Aborted by operator confirmation check.'
    }
}

foreach ($t in $targets) {
    if (Test-Path -LiteralPath $t) {
        Remove-Item -LiteralPath $t -Recurse -Force
        Write-Host "Removed: $t"
    }
}

if ($DisableOldTunnel) {
    $old = Get-Service -Name $legacyServiceName -ErrorAction SilentlyContinue
    if ($old) {
        if ($old.Status -ne 'Stopped') {
            Stop-Service -Name $legacyServiceName -Force
        }
        Set-Service -Name $legacyServiceName -StartupType Manual
        Write-Host "Stopped and set $legacyServiceName startup to Manual."
    }
}

Write-Host 'Local cleanup complete.' -ForegroundColor Green
