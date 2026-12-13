@echo off
title Windows Port Monitor
echo Windows Port Monitor
echo Checking network connections and app signatures. This can take a few seconds.
echo.
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0WindowsPortMonitor.ps1"
set "monitorExit=%errorlevel%"
echo.
if "%monitorExit%"=="0" (
    echo Report ready. If it is behind this window, switch to your browser.
) else (
    echo The launcher did not finish successfully. See Troubleshooting in the project README.
)
echo Press any key to close this window.
pause >nul
exit /b %monitorExit%
