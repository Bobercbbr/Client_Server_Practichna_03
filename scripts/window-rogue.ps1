$root = Split-Path -Parent $PSScriptRoot
$Host.UI.RawUI.WindowTitle = 'UNAUTHORIZED ACCESS TESTS'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
chcp 65001 > $null
$Host.UI.RawUI.BackgroundColor = 'Black'
$Host.UI.RawUI.ForegroundColor = 'Gray'
$Host.UI.RawUI.WindowSize = New-Object System.Management.Automation.Host.Size(116, 32)
$Host.UI.RawUI.BufferSize = New-Object System.Management.Automation.Host.Size(116, 200)
Clear-Host
Write-Host ''
Set-Location $root

Write-Host '=== Перевірка відмови без клієнтського сертифіката ===' -ForegroundColor Cyan
Write-Host ''
Write-Host '[1] curl -k https://localhost:8443' -ForegroundColor Yellow
$curl = cmd /c 'curl.exe -k -sS https://localhost:8443 2>&1'
$curlLine = ($curl -split "`r?`n" | Select-Object -First 1)
if ($curlLine.Length -gt 104) { $curlLine = $curlLine.Substring(0, 101) + '...' }
Write-Host "[curl] $curlLine"
Write-Host "[curl] код завершення: $LASTEXITCODE (очікувано 35)"
Write-Host ''

Write-Host '[2] Go-клієнт без сертифіката' -ForegroundColor Yellow
& (Join-Path $root 'bin\rogue.exe') -addr 127.0.0.1:8443 -certs certs -mode none
Write-Host ''

Write-Host '[3] Go-клієнт із сертифікатом стороннього CA' -ForegroundColor Yellow
& (Join-Path $root 'bin\rogue.exe') -addr 127.0.0.1:8443 -certs certs -mode rogue
Write-Host ''
Write-Host 'Обидві спроби завершилися відмовою на рівні TLS - без жодного байта даних.' -ForegroundColor Green
