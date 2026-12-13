@echo off
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0WindowsPortMonitor.ps1"
if errorlevel 1 (
    echo.
    echo If Windows blocked the script, see the Troubleshooting section of the project README.
    pause
)
