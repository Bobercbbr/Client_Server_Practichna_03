$root = Split-Path -Parent $PSScriptRoot
$Host.UI.RawUI.WindowTitle = 'PKI CERTIFICATES'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
chcp 65001 > $null
$Host.UI.RawUI.BackgroundColor = 'Black'
$Host.UI.RawUI.ForegroundColor = 'Gray'
$Host.UI.RawUI.WindowSize = New-Object System.Management.Automation.Host.Size(118, 50)
$Host.UI.RawUI.BufferSize = New-Object System.Management.Automation.Host.Size(118, 300)
Clear-Host
Write-Host ''
Set-Location $root

& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'generate_certs.ps1')
Write-Host ''
Write-Host '=== Параметри клієнтського сертифіката ===' -ForegroundColor Cyan
go run ./cmd/certinfo -file certs/client.crt
Write-Host ''
Write-Host '=== Параметри серверного сертифіката (SAN для localhost) ===' -ForegroundColor Cyan
go run ./cmd/certinfo -file certs/server.crt
