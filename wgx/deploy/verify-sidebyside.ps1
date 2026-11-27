[CmdletBinding()]
param(
    [string]$ServerHost = '203.0.113.10',
    [int]$Port = 8443,
    [string]$SNI = '',
    [int]$TimeoutSec = 6
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$sniTarget = if ($SNI) { $SNI } else { $ServerHost }
Write-Host "Probing https://${ServerHost}:${Port}/ (SNI=$sniTarget) without touching local routes..." -ForegroundColor Cyan

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$tcp = New-Object System.Net.Sockets.TcpClient
$async = $tcp.BeginConnect($ServerHost, $Port, $null, $null)
if (-not $async.AsyncWaitHandle.WaitOne($TimeoutSec * 1000, $false)) {
    $tcp.Close()
    throw "TCP connect to ${ServerHost}:${Port} timed out after ${TimeoutSec}s."
}
$tcp.EndConnect($async)

$capturedPin = ''
$capturedSubject = ''
$capturedNotAfter = ''

$ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, {
    param($sender, $cert, $chain, $sslPolicyErrors)
    $x509 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($cert)
    $script:capturedSubject = $x509.Subject
    $script:capturedNotAfter = $x509.NotAfter.ToString('yyyy-MM-dd HH:mm:ss')
    try {
        if ($x509.PSObject.Methods.Match('ExportSubjectPublicKeyInfo').Count -gt 0) {
            $fullSpki = $x509.ExportSubjectPublicKeyInfo()
            $sha = [System.Security.Cryptography.SHA256]::Create()
            $script:capturedPin = 'sha256/' + [Convert]::ToBase64String($sha.ComputeHash($fullSpki))
        }
    } catch {}
    return $true
})

try {
    $ssl.ReadTimeout = $TimeoutSec * 1000
    $ssl.WriteTimeout = $TimeoutSec * 1000
    $ssl.AuthenticateAsClient($sniTarget)

    $req = [System.Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: $sniTarget`r`nConnection: close`r`n`r`n")
    $ssl.Write($req, 0, $req.Length)
    $ssl.Flush()
    $reader = New-Object System.IO.StreamReader($ssl, [System.Text.Encoding]::UTF8)
    $resp = $reader.ReadToEnd()
    $sw.Stop()

    $is200 = $resp -match 'HTTP/1\.\d 200'
    $isEmptyNode = $resp -match 'data-node=""'
    Write-Host "Elapsed     : $($sw.ElapsedMilliseconds) ms"
    Write-Host "Subject     : $script:capturedSubject"
    Write-Host "NotAfter    : $script:capturedNotAfter"
    if ($script:capturedPin) {
        Write-Host "SPKI Pin    : $script:capturedPin"
    }
    Write-Host "HTTP 200    : $is200"
    Write-Host "Decoy Node  : $isEmptyNode (must be True for unauthenticated GET /)"
    if (-not ($is200 -and $isEmptyNode)) {
        throw 'Probe did not receive expected HTTP 200 decoy response.'
    }
    Write-Host 'Probe PASSED.' -ForegroundColor Green
} finally {
    $ssl.Dispose()
    $tcp.Dispose()
}
