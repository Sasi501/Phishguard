<#
.SYNOPSIS
  PhishGuard temporary public-review deployment - startup.

  Starts exactly two project-owned processes:
    1. FastAPI backend  (uvicorn main:app) on 127.0.0.1:8000
    2. Node gateway     (gateway.cjs)          on 127.0.0.1:8080

  No credentials are embedded here - the backend reads phishguard/backend/.env.
  Only PIDs recorded in run\*.pid are ever stopped by stop-review.ps1.

  Usage:  powershell -ExecutionPolicy Bypass -File .\start-review.ps1
#>
[CmdletBinding()]
param(
    [int]$BackendPort = 8000,
    [int]$GatewayPort = 8080,
    [int]$HealthTimeoutSec = 90
)

$ErrorActionPreference = 'Stop'
$DEPLOY   = $PSScriptRoot
# Repo checkout root - override with $env:PHISHGUARD_REPO on other machines.
$REPO     = if ($env:PHISHGUARD_REPO) { $env:PHISHGUARD_REPO } else { 'D:\Works\phishguard\phishguard' }
$BACKEND  = Join-Path $REPO 'backend'
$DIST     = Join-Path $REPO 'frontend\dist'
$GATEWAY  = Join-Path $DEPLOY 'gateway.cjs'
$LOGDIR   = Join-Path $DEPLOY 'logs'
$RUNDIR   = Join-Path $DEPLOY 'run'
$PYTHON   = Join-Path $BACKEND 'venv_win\Scripts\python.exe'
$BACKEND_LOG = Join-Path $LOGDIR 'backend.log'
$GATEWAY_LOG = Join-Path $LOGDIR 'gateway.log'
$BACKEND_PID = Join-Path $RUNDIR 'backend.pid'
$GATEWAY_PID = Join-Path $RUNDIR 'gateway.pid'
$MAX_LOG_BYTES = 5MB

function Info($m)  { Write-Host "[start] $m" -ForegroundColor Cyan }
function Ok($m)    { Write-Host "[start] $m" -ForegroundColor Green }
function Warn($m)  { Write-Host "[start] $m" -ForegroundColor Yellow }
function Fail($m)  { Write-Host "[start] ERROR: $m" -ForegroundColor Red; exit 1 }

function Test-PortFree([int]$Port) {
    $c = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    return ($null -eq $c)
}

function Get-PortOwner([int]$Port) {
    $c = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
         Select-Object -First 1
    if (-not $c) { return $null }
    $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
    if (-not $p) { return "PID $($c.OwningProcess) (process exited)" }
    return "PID $($p.Id) $($p.ProcessName) - $($p.Path)"
}

function Read-PidFile([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    $raw = (Get-Content $Path -Raw).Trim()
    if ($raw -match '^(\d+)') { return [int]$Matches[1] }
    return $null
}

function Test-OurProcess([int]$ProcId, [string]$MustContain) {
    $p = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcId" -ErrorAction SilentlyContinue
    if (-not $p) { return $false }
    return ($p.CommandLine -and $p.CommandLine -like "*$MustContain*")
}

function Wait-HttpOk([string]$Url, [int]$TimeoutSec, [string]$Label) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        try {
            $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 5
            if ($r.StatusCode -ge 200 -and $r.StatusCode -lt 500) { return $true }
        } catch { }
        Start-Sleep -Milliseconds 800
    }
    return $false
}

function Trim-Log([string]$Path) {
    if (-not (Test-Path $Path)) { return }
    $len = (Get-Item $Path).Length
    if ($len -gt $MAX_LOG_BYTES) {
        $tail = Get-Content $Path -Tail 4000 -ErrorAction SilentlyContinue
        Set-Content -Path $Path -Value $tail
        Warn "Trimmed oversized log: $Path"
    }
}

New-Item -ItemType Directory -Force -Path $LOGDIR, $RUNDIR | Out-Null

# -- Preflight ----------------------------------------------------------------
Info "Preflight checks"

if (-not (Test-Path $PYTHON)) { Fail "Backend venv python not found: $PYTHON" }
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { Fail "node.exe not found on PATH" }
if (-not (Test-Path (Join-Path $BACKEND '.env'))) { Fail "backend/.env missing - copy .env.example and configure" }
if (-not (Test-Path (Join-Path $DIST 'index.html'))) {
    Fail "frontend/dist/index.html missing - run: cd phishguard/frontend && npm run build"
}
if (-not (Test-Path $GATEWAY)) { Fail "gateway.cjs not found: $GATEWAY" }
Ok "Executables, .env, and production build present"

# -- Port ownership: reuse only OUR recorded processes, else fail ------------
$backendUp = $false
$gatewayUp = $false

$bp = Read-PidFile $BACKEND_PID
if ($bp -and (Test-OurProcess $bp 'main:app')) {
    if (-not (Test-PortFree $BackendPort)) { $backendUp = $true }
    else { Warn "backend.pid exists but port $BackendPort is free - stale pidfile ignored" }
}
if (-not $backendUp -and -not (Test-PortFree $BackendPort)) {
    Fail "Port $BackendPort already in use by: $(Get-PortOwner $BackendPort). Stop it or choose another port."
}

$gp = Read-PidFile $GATEWAY_PID
if ($gp -and (Test-OurProcess $gp 'gateway.cjs')) {
    if (-not (Test-PortFree $GatewayPort)) { $gatewayUp = $true }
}
if (-not $gatewayUp -and -not (Test-PortFree $GatewayPort)) {
    Fail "Port $GatewayPort already in use by: $(Get-PortOwner $GatewayPort). Stop it or choose another port."
}

if ($backendUp -and $gatewayUp) {
    Ok "Both services already running (recorded PIDs $bp, $gp)"
} else {
    # -- Backend ------------------------------------------------------------
    if (-not $backendUp) {
        Info "Starting backend (uvicorn main:app) on 127.0.0.1:$BackendPort"
        Trim-Log $BACKEND_LOG
        $argLine = "-m uvicorn main:app --host 127.0.0.1 --port $BackendPort"
        $proc = Start-Process -FilePath $PYTHON -ArgumentList $argLine `
            -WorkingDirectory $BACKEND `
            -RedirectStandardOutput $BACKEND_LOG -RedirectStandardError "$BACKEND_LOG.err" `
            -PassThru -WindowStyle Hidden
        Set-Content -Path $BACKEND_PID -Value "$($proc.Id) $argLine"
        Info "Waiting for backend health (timeout ${HealthTimeoutSec}s)..."
        if (-not (Wait-HttpOk "http://127.0.0.1:$BackendPort/api/health/" $HealthTimeoutSec 'backend')) {
            Fail "Backend did not become healthy. See $BACKEND_LOG / $BACKEND_LOG.err"
        }
        Ok "Backend healthy (PID $($proc.Id))"
    } else { Ok "Backend already running" }

    # -- Gateway ------------------------------------------------------------
    if (-not $gatewayUp) {
        Info "Starting gateway (node gateway.cjs) on 127.0.0.1:$GatewayPort"
        Trim-Log $GATEWAY_LOG
        $proc = Start-Process -FilePath 'node' -ArgumentList "`"$GATEWAY`"" `
            -WorkingDirectory $DEPLOY `
            -RedirectStandardOutput $GATEWAY_LOG -RedirectStandardError "$GATEWAY_LOG.err" `
            -PassThru -WindowStyle Hidden
        Set-Content -Path $GATEWAY_PID -Value "$($proc.Id) gateway.cjs"
        Info "Waiting for gateway readiness..."
        if (-not (Wait-HttpOk "http://127.0.0.1:$GatewayPort/" 30 'gateway')) {
            Fail "Gateway did not become ready. See $GATEWAY_LOG"
        }
        Ok "Gateway ready (PID $($proc.Id))"
    } else { Ok "Gateway already running" }
}

# -- Verify end-to-end through the gateway ------------------------------------
$apiOk = $false
try {
    $r = Invoke-WebRequest -Uri "http://127.0.0.1:$GatewayPort/api/health/" -UseBasicParsing -TimeoutSec 10
    $apiOk = ($r.StatusCode -eq 200)
} catch { }
if (-not $apiOk) { Warn "Gateway is up but /api/health/ did not return 200 - check backend" }
else { Ok "End-to-end API check through gateway: OK" }

Write-Host ""
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host "  PhishGuard review deployment is UP" -ForegroundColor Cyan
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host "  Local dashboard : http://127.0.0.1:$GatewayPort"
Write-Host "  Backend health  : http://127.0.0.1:$GatewayPort/api/health/"
Write-Host "  Backend direct  : http://127.0.0.1:$BackendPort/api/health/"
Write-Host "  Logs            : $LOGDIR"
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host "  Public tunnel (run manually, requires approval):"
Write-Host "    cloudflared tunnel --url http://127.0.0.1:$GatewayPort"
Write-Host "==============================================" -ForegroundColor Cyan
