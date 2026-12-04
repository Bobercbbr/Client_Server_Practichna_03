$root = Split-Path -Parent $PSScriptRoot
$Host.UI.RawUI.WindowTitle = 'MTLS AUTHORIZED CLIENT'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
chcp 65001 > $null
$Host.UI.RawUI.BackgroundColor = 'Black'
$Host.UI.RawUI.ForegroundColor = 'Gray'
$Host.UI.RawUI.WindowSize = New-Object System.Management.Automation.Host.Size(110, 26)
$Host.UI.RawUI.BufferSize = New-Object System.Management.Automation.Host.Size(110, 200)
Clear-Host
Write-Host ''
Set-Location $root

& (Join-Path $root 'bin\dispatcher.exe') `
    -addr 127.0.0.1:8443 `
    -certs certs `
    -msg 'CRITICAL_ERROR: Database connection timeout on node-04'

Write-Host ''
Write-Host 'Сесію клієнта завершено.' -ForegroundColor DarkGray
