@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "MENU=%~dp0start-platform-menu.ps1"
if not exist "%MENU%" (
  echo start-platform-menu.ps1 not found
  pause
  exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%MENU%"
echo.
pause
