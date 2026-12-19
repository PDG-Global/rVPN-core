@echo off
rem Double-click wrapper for install.ps1 (must run elevated).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
if errorlevel 1 pause
