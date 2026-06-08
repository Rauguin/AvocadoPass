# Sobe o Password Assessment Web nativamente no Windows (PowerShell), sem Docker.
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

if (-not (Test-Path ".venv")) {
    Write-Host "[*] Criando ambiente virtual..."
    python -m venv .venv
}
& ".\.venv\Scripts\Activate.ps1"

Write-Host "[*] Instalando dependencias..."
python -m pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt

if (-not $env:PA_HOST) { $env:PA_HOST = "127.0.0.1" }
if (-not $env:PA_PORT) { $env:PA_PORT = "5000" }
Write-Host "[+] Acesse: http://$($env:PA_HOST):$($env:PA_PORT)"
python app.py
