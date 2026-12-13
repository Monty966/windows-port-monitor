@echo off
powershell.exe -NoProfile -File "%~dp0WindowsPortMonitor.ps1"
if errorlevel 1 pause
