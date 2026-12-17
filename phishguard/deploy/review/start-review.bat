@echo off
REM PhishGuard review deployment — startup wrapper (double-click friendly).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-review.ps1"
pause
