<#
.SYNOPSIS
  PhishGuard temporary public-review deployment - graceful shutdown.

  Stops ONLY the processes recorded in run\*.pid, and only after verifying
  the live process command line still matches the expected service. It will
  never touch unrelated node.exe / python.exe processes.

  Usage:  powershell -ExecutionPolicy Bypass -File .\stop-review.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$DEPLOY  = $PSScriptRoot
$RUNDIR  = Join-Path $DEPLOY 'run'

function Info($m) { Write-Host "[stop] $m" -ForegroundColor Cyan }
function Ok($m)   { Write-Host "[stop] $m" -ForegroundColor Green }
function Warn($m) { Write-Host "[stop] $m" -ForegroundColor Yellow }

$targets = @(
    @{ Name = 'backend'; PidFile = Join-Path $RUNDIR 'backend.pid'; Match = 'main:app' },
    @{ Name = 'gateway'; PidFile = Join-Path $RUNDIR 'gateway.pid'; Match = 'gateway.cjs' }
)

foreach ($t in $targets) {
    if (-not (Test-Path $t.PidFile)) { Info "$($t.Name): no pidfile - nothing to stop"; continue }

    $raw = (Get-Content $t.PidFile -Raw).Trim()
    if ($raw -notmatch '^(\d+)') { Warn "$($t.Name): unreadable pidfile - leaving process alone"; continue }
    $procId = [int]$Matches[1]

    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
    if (-not $proc) {
        Ok "$($t.Name): PID $procId already exited"
        Remove-Item $t.PidFile -Force -ErrorAction SilentlyContinue
        continue
    }

    # Safety: only kill if the command line still identifies OUR service.
    if (-not ($proc.CommandLine -and $proc.CommandLine -like "*$($t.Match)*")) {
        Warn "$($t.Name): PID $procId command line does not match '$($t.Match)' - NOT stopping (PID reuse or foreign process)"
        continue
    }

    try {
        Stop-Process -Id $procId -Force -ErrorAction Stop
        Ok "$($t.Name): stopped PID $procId"
    } catch {
        Warn "$($t.Name): failed to stop PID $procId - $($_.Exception.Message)"
    }
    Remove-Item $t.PidFile -Force -ErrorAction SilentlyContinue
}

# Drain check - ports should be free shortly after exit.
Start-Sleep -Milliseconds 500
foreach ($port in 8000, 8080) {
    $c = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    if ($c) { Warn "Port $port still listening (PID $($c[0].OwningProcess)) - verify manually" }
    else { Ok "Port $port free" }
}

Write-Host "[stop] Done. Any cloudflared tunnel is NOT managed by this script -" -ForegroundColor Yellow
Write-Host "[stop] stop it separately (Ctrl+C in its console) if you started one." -ForegroundColor Yellow
