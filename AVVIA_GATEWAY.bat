@echo off
title GATEWAY//WG - avvio
cd /d "%~dp0"

net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

set "SCRIPT=%~dp0gateway_wg.pyw"
if not exist "%SCRIPT%" (
    echo Non trovo gateway_wg.pyw: deve stare nella stessa cartella di questo file.
    echo.
    pause
    exit /b 1
)

where pyw >nul 2>&1
if %errorlevel%==0 (
    start "" pyw -3 "%SCRIPT%"
    exit /b
)

where pythonw >nul 2>&1
if %errorlevel%==0 (
    start "" pythonw "%SCRIPT%"
    exit /b
)

echo Python non e' installato su questo PC.
echo.
choice /c SN /m "Vuoi installarlo ora con winget"
if errorlevel 2 exit /b

winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
echo.
echo Installazione finita. Chiudi questa finestra e riavvia questo file.
pause
