$root = Split-Path -Parent $PSScriptRoot
$Host.UI.RawUI.WindowTitle = 'MTLS GATEWAY SERVER'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
chcp 65001 > $null
$Host.UI.RawUI.BackgroundColor = 'Black'
$Host.UI.RawUI.ForegroundColor = 'Gray'
$Host.UI.RawUI.WindowSize = New-Object System.Management.Automation.Host.Size(120, 38)
$Host.UI.RawUI.BufferSize = New-Object System.Management.Automation.Host.Size(120, 400)
Clear-Host
Write-Host ''
Set-Location $root

Write-Host 'Запуск mTLS-шлюзу...' -ForegroundColor DarkGray
& (Join-Path $root 'bin\gateway.exe') `
    -listen 127.0.0.1:8443 `
    -certs certs `
    -smtp 127.0.0.1:1025 `
    -to duty-engineer@internal.net `
    -audit audit

Write-Host ''
Write-Host 'Шлюз завершив роботу.' -ForegroundColor DarkGray
