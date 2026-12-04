$root = Split-Path -Parent $PSScriptRoot
$Host.UI.RawUI.WindowTitle = 'TESTS AND BUILD'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
chcp 65001 > $null
$Host.UI.RawUI.BackgroundColor = 'Black'
$Host.UI.RawUI.ForegroundColor = 'Gray'
$Host.UI.RawUI.WindowSize = New-Object System.Management.Automation.Host.Size(118, 32)
$Host.UI.RawUI.BufferSize = New-Object System.Management.Automation.Host.Size(118, 300)
Clear-Host
Write-Host ''
Set-Location $root

Write-Host '=== Перевірка якості коду ===' -ForegroundColor Cyan
Write-Host ''

Write-Host '[*] gofmt -l .' -ForegroundColor Yellow
$unformatted = gofmt -l .
if ($unformatted) { Write-Host $unformatted -ForegroundColor Red } else { Write-Host '    усі файли відформатовані' -ForegroundColor Green }
Write-Host ''

Write-Host '[*] go vet ./...' -ForegroundColor Yellow
go vet ./...
if ($LASTEXITCODE -eq 0) { Write-Host '    go vet: без зауважень' -ForegroundColor Green } else { Write-Host '    go vet: є зауваження' -ForegroundColor Red }
Write-Host ''

Write-Host '[*] go test -race ./...' -ForegroundColor Yellow
go test -race ./...
if ($LASTEXITCODE -eq 0) { Write-Host '    усі тести пройшли, DATA RACE не виявлено' -ForegroundColor Green }
Write-Host ''

Write-Host '[*] go build ./...' -ForegroundColor Yellow
go build ./...
if ($LASTEXITCODE -eq 0) { Write-Host '    збірка успішна' -ForegroundColor Green }
Write-Host ''
Write-Host 'Готово.' -ForegroundColor Cyan
