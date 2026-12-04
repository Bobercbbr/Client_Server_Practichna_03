# Запускає Mailpit: SMTP 127.0.0.1:1025, веб-інтерфейс http://127.0.0.1:8025.
param(
    [switch]$Fresh
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $root '.tools\mailpit'
$exe = Join-Path $dest 'mailpit.exe'
$dataDir = Join-Path $dest 'data'

if (-not (Test-Path $exe)) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'get-mailpit.ps1')
}

if ($Fresh -and (Test-Path $dataDir)) {
    Remove-Item -Recurse -Force $dataDir
}
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null

Get-Process mailpit -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 400

$arguments = @(
    '--smtp', '127.0.0.1:1025',
    '--listen', '127.0.0.1:8025',
    '--database', (Join-Path $dataDir 'mailpit.db'),
    '--disable-version-check'
)
Start-Process -FilePath $exe -ArgumentList $arguments -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $dest 'mailpit.log') `
    -RedirectStandardError (Join-Path $dest 'mailpit.err.log')

for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 250
    try {
        $response = Invoke-WebRequest -Uri 'http://127.0.0.1:8025/api/v1/messages' -UseBasicParsing -TimeoutSec 1
        if ($response.StatusCode -eq 200) {
            Write-Host '[*] Mailpit готовий: http://127.0.0.1:8025 (SMTP :1025)'
            exit 0
        }
    } catch {
        # Ще стартує.
    }
}
throw 'Mailpit не піднявся на 127.0.0.1:8025'
