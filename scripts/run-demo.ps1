$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$shots = Join-Path $root 'docs\screenshots'
$capture = Join-Path $root 'scripts\capture-window.ps1'

Set-Location $root
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
New-Item -ItemType Directory -Force -Path $shots | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $root 'bin') | Out-Null

function Start-WindowScript([string]$Name) {
    $path = Join-Path $root "scripts\$Name"
    Start-Process powershell -ArgumentList @(
        '-NoExit', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $path + '"')
    )
}

function Capture-Window([string]$Title, [string]$File, [switch]$Contains) {
    $target = Join-Path $shots $File
    if ($Contains) {
        & powershell -ExecutionPolicy Bypass -File $capture -Title $Title -Out $target -Contains
    } else {
        & powershell -ExecutionPolicy Bypass -File $capture -Title $Title -Out $target
    }
}

function Wait-Window([string]$Title, [int]$Seconds = 20) {
    for ($i = 0; $i -lt $Seconds * 4; $i++) {
        $found = Get-Process -ErrorAction SilentlyContinue |
            Where-Object { $_.MainWindowTitle -eq $Title }
        if ($found) { return }
        Start-Sleep -Milliseconds 250
    }
    throw "Вікно '$Title' не з'явилося"
}

Write-Host '[*] Збірка бінарників...'
go build -o bin\gateway.exe .\cmd\server
if ($LASTEXITCODE -ne 0) { throw 'go build gateway failed' }
go build -o bin\dispatcher.exe .\cmd\client
if ($LASTEXITCODE -ne 0) { throw 'go build dispatcher failed' }
go build -o bin\rogue.exe .\cmd\rogue
if ($LASTEXITCODE -ne 0) { throw 'go build rogue failed' }
go build -o bin\certinfo.exe .\cmd\certinfo
if ($LASTEXITCODE -ne 0) { throw 'go build certinfo failed' }

Write-Host '[*] Зупинка попередніх процесів...'
Get-Process gateway, dispatcher, rogue, notepad -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Get-Process powershell -ErrorAction SilentlyContinue |
    Where-Object { $_.MainWindowTitle -in @('MTLS GATEWAY SERVER', 'MTLS AUTHORIZED CLIENT', 'UNAUTHORIZED ACCESS TESTS', 'PKI CERTIFICATES', 'TESTS AND BUILD') } |
    Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

Write-Host '[*] Запуск Mailpit (чиста база)...'
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'scripts\run-mailpit.ps1') -Fresh

Write-Host '[*] Чистий журнал аудиту...'
Remove-Item -Recurse -Force (Join-Path $root 'audit') -ErrorAction SilentlyContinue

Write-Host '[*] Генерація PKI...'
Start-WindowScript 'window-certs.ps1'
Wait-Window 'PKI CERTIFICATES'
Start-Sleep -Seconds 8
Capture-Window 'PKI CERTIFICATES' '01-pki-certificates.png'

Write-Host '[*] Запуск mTLS-шлюзу...'
Start-WindowScript 'window-gateway.ps1'
Wait-Window 'MTLS GATEWAY SERVER'
Start-Sleep -Seconds 3
Capture-Window 'MTLS GATEWAY SERVER' '02-gateway-startup.png'

Write-Host '[*] Авторизований клієнт...'
Start-WindowScript 'window-client.ps1'
Wait-Window 'MTLS AUTHORIZED CLIENT'
Start-Sleep -Seconds 4
Capture-Window 'MTLS AUTHORIZED CLIENT' '03-authorized-client.png'

Write-Host '[*] Неавторизовані підключення...'
Start-WindowScript 'window-rogue.ps1'
Wait-Window 'UNAUTHORIZED ACCESS TESTS'
Start-Sleep -Seconds 6
Capture-Window 'UNAUTHORIZED ACCESS TESTS' '04-unauthorized-access.png'
Capture-Window 'MTLS GATEWAY SERVER' '05-gateway-audit.png'

Write-Host '[*] Скриншоти Mailpit...'
node (Join-Path $root 'scripts\capture-mail.cjs')
if ($LASTEXITCODE -ne 0) { throw 'capture-mail.cjs failed' }

Write-Host '[*] Вкладення incident_report.log...'
Start-Sleep -Seconds 1
$list = Invoke-RestMethod -Uri 'http://127.0.0.1:8025/api/v1/messages'
if (-not $list.messages -or $list.messages.Count -eq 0) { throw 'Mailpit не має листів' }
$id = $list.messages[0].ID
$detail = Invoke-RestMethod -Uri ("http://127.0.0.1:8025/api/v1/message/" + $id)
$part = $detail.Attachments[0].PartID
$report = Join-Path $root 'docs\sample-incident_report.log'
Invoke-WebRequest -Uri ("http://127.0.0.1:8025/api/v1/message/" + $id + "/part/" + $part) -OutFile $report -UseBasicParsing
$realReport = Get-ChildItem (Join-Path $root 'audit') -Filter 'INC-*.log' | Select-Object -First 1
if ($realReport) { Copy-Item $realReport.FullName $report -Force }
Start-Process notepad -ArgumentList ('"' + $report + '"')
Start-Sleep -Seconds 2
Capture-Window 'incident_report' '09-incident-report.png' -Contains
Get-Process notepad -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

Write-Host '[*] Тести та збірка...'
Start-WindowScript 'window-tests.ps1'
Wait-Window 'TESTS AND BUILD'
Start-Sleep -Seconds 14
Capture-Window 'TESTS AND BUILD' '10-tests.png'

Write-Host '[*] Завершення демонстраційних процесів...'
Get-Process gateway, dispatcher, rogue, notepad -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Get-Process powershell -ErrorAction SilentlyContinue |
    Where-Object { $_.MainWindowTitle -in @('MTLS GATEWAY SERVER', 'MTLS AUTHORIZED CLIENT', 'UNAUTHORIZED ACCESS TESTS', 'PKI CERTIFICATES', 'TESTS AND BUILD') } |
    Stop-Process -Force -ErrorAction SilentlyContinue
Get-Process mailpit -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

Write-Host '[*] Готово.'
Get-ChildItem $shots | Sort-Object Name | Select-Object Name, Length | Format-Table -AutoSize
