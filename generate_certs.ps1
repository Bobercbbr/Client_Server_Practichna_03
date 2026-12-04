# Генерація локального PKI для практичної роботи №3.
# Використовує openssl (у Git for Windows він лежить у Program Files\Git\usr\bin).
# Запуск: powershell -NoProfile -ExecutionPolicy Bypass -File .\generate_certs.ps1

param(
    [string]$Dir = 'certs'
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$certDir = Join-Path $root $Dir

$openssl = $null
$onPath = Get-Command openssl -ErrorAction SilentlyContinue
if ($onPath) {
    $openssl = $onPath.Source
} else {
    $candidates = @(
        (Join-Path $env:ProgramFiles 'Git\usr\bin\openssl.exe'),
        (Join-Path $env:ProgramFiles 'Git\mingw64\bin\openssl.exe'),
        'C:\Program Files (x86)\Git\usr\bin\openssl.exe'
    )
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) { $openssl = $candidate; break }
    }
}
if (-not $openssl) {
    throw 'openssl не знайдено. Встановіть Git for Windows або OpenSSL і додайте його в PATH.'
}

New-Item -ItemType Directory -Force -Path $certDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $certDir 'rogue') | Out-Null
Push-Location $certDir

function Invoke-OpenSSL {
    param([string[]]$Arguments)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $output = & $openssl @Arguments 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = $previous
    if ($code -ne 0) {
        $output | ForEach-Object { Write-Host $_ }
        throw "openssl завершився з кодом ${code}: $($Arguments -join ' ')"
    }
}

try {
    Write-Host '=== Генерація локального PKI (mTLS) ===' -ForegroundColor Cyan
    Write-Host "[*] OpenSSL: $openssl"
    Write-Host "[*] Директорія: $certDir"

    Write-Host '[1/4] Кореневий сертифікат MyRootCA...'
    Invoke-OpenSSL @(
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', 'ca.key', '-out', 'ca.crt', '-days', '3650',
        '-subj', '/CN=MyRootCA/O=Secure Alert Lab',
        '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign'
    )

    Write-Host '[2/4] Серверний сертифікат localhost (SAN: localhost, 127.0.0.1)...'
    Invoke-OpenSSL @(
        'req', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', 'server.key', '-out', 'server.csr',
        '-subj', '/CN=localhost/O=Secure Alert Gateway'
    )
    @'
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1
extendedKeyUsage=serverAuth
keyUsage=critical,digitalSignature,keyEncipherment
basicConstraints=critical,CA:FALSE
'@ | Set-Content -Path 'server.ext' -Encoding Ascii
    Invoke-OpenSSL @(
        'x509', '-req', '-in', 'server.csr',
        '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial',
        '-out', 'server.crt', '-days', '365', '-extfile', 'server.ext'
    )

    Write-Host '[3/4] Клієнтський сертифікат CN=dispatcher-agent-01...'
    Invoke-OpenSSL @(
        'req', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', 'client.key', '-out', 'client.csr',
        '-subj', '/CN=dispatcher-agent-01/O=Secure Alert Gateway'
    )
    @'
extendedKeyUsage=clientAuth
keyUsage=critical,digitalSignature
basicConstraints=critical,CA:FALSE
'@ | Set-Content -Path 'client.ext' -Encoding Ascii
    Invoke-OpenSSL @(
        'x509', '-req', '-in', 'client.csr',
        '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial',
        '-out', 'client.crt', '-days', '365', '-extfile', 'client.ext'
    )

    Write-Host '[4/4] Сторонній CA та rogue-клієнт для перевірки відмови...'
    Invoke-OpenSSL @(
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', 'rogue\rogue-ca.key', '-out', 'rogue\rogue-ca.crt', '-days', '365',
        '-subj', '/CN=RogueRootCA/O=Untrusted Lab',
        '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign'
    )
    Invoke-OpenSSL @(
        'req', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', 'rogue\rogue-client.key', '-out', 'rogue\rogue-client.csr',
        '-subj', '/CN=rogue-agent/O=Untrusted Lab'
    )
    @'
extendedKeyUsage=clientAuth
keyUsage=critical,digitalSignature
basicConstraints=critical,CA:FALSE
'@ | Set-Content -Path 'rogue\rogue-client.ext' -Encoding Ascii
    Invoke-OpenSSL @(
        'x509', '-req', '-in', 'rogue\rogue-client.csr',
        '-CA', 'rogue\rogue-ca.crt', '-CAkey', 'rogue\rogue-ca.key', '-CAcreateserial',
        '-out', 'rogue\rogue-client.crt', '-days', '365', '-extfile', 'rogue\rogue-client.ext'
    )

    Remove-Item -ErrorAction SilentlyContinue *.csr, *.ext, rogue\*.csr, rogue\*.ext, ca.srl, rogue\*.srl

    Write-Host ''
    Write-Host '[+] PKI готовий:' -ForegroundColor Green
    Get-ChildItem -Recurse -File | Sort-Object FullName | ForEach-Object {
        $rel = $_.FullName.Substring($certDir.Length + 1)
        Write-Host ('    {0,-32} {1,7} B' -f $rel, $_.Length)
    }
    Write-Host ''
    Write-Host 'Перевірка сертифіката клієнта:' -ForegroundColor Yellow
    Write-Host '    go run ./cmd/certinfo -file certs/client.crt'
}
finally {
    Pop-Location
}

exit 0
