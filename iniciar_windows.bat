@echo off
title Diagnostico Web 3.0 - Inicializador
color 0B

cd /d "%~dp0"

echo ============================================================================
echo   DIAGNOSTICO WEB 3.0 - Plataforma Profissional de Infraestrutura e Redes
echo   Pasta atual: %CD%
echo ============================================================================
echo.

set "PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1"

set "PY_CMD="
where python >nul 2>&1
if not errorlevel 1 set "PY_CMD=python"

if not defined PY_CMD (
    where py >nul 2>&1
    if not errorlevel 1 set "PY_CMD=py -3"
)

if not defined PY_CMD goto :no_python

echo [INFO] Usando comando Python: %PY_CMD%
%PY_CMD% --version
if errorlevel 1 goto :bad_python

if exist ".venv\Scripts\python.exe" goto :venv_ready

echo.
echo [1/3] Criando ambiente virtual isolado (.venv)...
%PY_CMD% -m venv .venv
if errorlevel 1 goto :venv_fail
goto :install_deps

:venv_ready
echo.
echo [1/3] Ambiente virtual (.venv) encontrado.

:install_deps
echo.
echo [2/3] Atualizando pip e instalando dependencias de requirements.txt...
".venv\Scripts\python.exe" -m pip install --upgrade pip wheel
if errorlevel 1 echo [AVISO] Nao foi possivel atualizar o pip/wheel automaticamente. Continuando...

".venv\Scripts\python.exe" -m pip install --prefer-binary -r requirements.txt
if errorlevel 1 goto :pip_fail

echo.
echo [3/3] Iniciando servidor local em http://127.0.0.1:8765 ...
echo       Mantenha esta janela aberta enquanto usa o aplicativo.
echo       Pressione Ctrl+C para encerrar o servidor.
echo.
".venv\Scripts\python.exe" -m app.main
set "APP_EXIT=%errorlevel%"
echo.
echo [INFO] O servidor foi encerrado (codigo de saida: %APP_EXIT%).
pause
exit /b %APP_EXIT%

:no_python
echo [ERRO] Python 3 nao foi encontrado no PATH do Windows.
echo Instale o Python 3.10 ou superior em https://www.python.org/downloads/
echo Marque a opcao "Add python.exe to PATH" durante a instalacao.
echo.
pause
exit /b 1

:bad_python
echo [ERRO] O comando Python encontrado nao respondeu corretamente.
pause
exit /b 1

:venv_fail
echo [ERRO] Falha ao criar o ambiente virtual .venv.
echo Tente executar este arquivo como Administrador.
pause
exit /b 1

:pip_fail
echo.
echo [ERRO] Falha ao instalar as dependencias do requirements.txt.
echo Verifique sua conexao com a internet ou firewall/antivirus.
pause
exit /b 1
