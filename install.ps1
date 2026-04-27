# Install ProdGate for development or system-wide use.
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "==> Installing ProdGate..." -ForegroundColor Cyan
Set-Location $ScriptDir

pip install -e ".[full]"

Write-Host ""
Write-Host "ProdGate installed." -ForegroundColor Green
Write-Host "Usage:"
Write-Host "  prodgate guard -- rails db:migrate"
Write-Host "  prodgate check -- rails db:migrate"
Write-Host "  prodgate scan"
