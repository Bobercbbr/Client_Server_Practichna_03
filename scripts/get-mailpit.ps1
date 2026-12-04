# Завантажує портативний Mailpit у .tools\mailpit (без Docker і без адмін-прав).
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tools = Join-Path $root '.tools'
$dest = Join-Path $tools 'mailpit'
$exe = Join-Path $dest 'mailpit.exe'

if (Test-Path $exe) {
    Write-Host "[*] Mailpit уже на місці: $exe"
    exit 0
}

New-Item -ItemType Directory -Force -Path $tools, $dest | Out-Null
$zip = Join-Path $tools 'mailpit-windows-amd64.zip'
$url = 'https://github.com/axllent/mailpit/releases/latest/download/mailpit-windows-amd64.zip'

Write-Host "[*] Завантаження Mailpit: $url"
Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
Expand-Archive -Path $zip -DestinationPath $dest -Force
Remove-Item $zip -Force
Write-Host "[+] Готово: $exe"
