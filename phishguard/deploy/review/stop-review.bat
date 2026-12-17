@echo off
REM PhishGuard review deployment — shutdown wrapper (double-click friendly).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0stop-review.ps1"
pause
