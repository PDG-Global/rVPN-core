@echo off
rem Double-click wrapper for uninstall.ps1 (must run elevated).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1" %*
if errorlevel 1 pause
