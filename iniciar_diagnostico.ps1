$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host "  DIAGNOSTICO WEB 3.0 - Inicializador PowerShell" -ForegroundColor Cyan
Write-Host "============================================================================" -ForegroundColor Cyan

$pythonCmd = $null
if (Get-Command python -ErrorAction SilentlyContinue) {
    $pythonCmd = "python"
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    $pythonCmd = "py"
}

if (-not $pythonCmd) {
    Write-Host "[ERRO] Python 3 nao encontrado no PATH. Instale em https://www.python.org/downloads/" -ForegroundColor Red
    Read-Host "Pressione Enter para sair"
    exit 1
}

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "[1/3] Criando ambiente virtual .venv..." -ForegroundColor Yellow
    if ($pythonCmd -eq "py") { & py -3 -m venv .venv } else { & python -m venv .venv }
}

Write-Host "[2/3] Instalando dependencias..." -ForegroundColor Yellow
& ".venv\Scripts\python.exe" -m pip install --upgrade pip
& ".venv\Scripts\python.exe" -m pip install -r requirements.txt

Write-Host "[3/3] Iniciando servidor em http://127.0.0.1:8765 ..." -ForegroundColor Green
& ".venv\Scripts\python.exe" -m app.main
