# M77 — Outstanding Defects

## D1 — Scan/Deep-Scan POST hangs indefinitely; never emits a packet (CRITICAL — release blocker)

**Status: UNRESOLVED, escalated from M76 D1. Now deterministic and fully characterized.**

Re-verified this milestone on device `EYZTYTNVDMLFBU6X` after **full device reboot**:

- `POST /api/scan/` (URL scan) → spinner forever, SCAN button `enabled=false`, **zero TCP packets** to backend observed across 25s+ of 1s-interval `netstat` polling.
- `POST /api/phase2/scan/` (Deep Scan) → identical hang.
- `GET /api/health/` → **works** (Settings "Test connection" → "Connected — backend status: ok"; home shows "Online · engines ready").
- Backend independently healthy: `curl -X POST /api/scan/ -F url=... -F record_investigation=1` → **200 in 1.2s**; `total_scans` increments only for curl, never for app.
- **Decisive isolation**: `adb reverse tcp:8000` + base URL `http://127.0.0.1:8000` (loopback, bypasses LAN entirely) → **still hangs**. The defect is therefore **not network-path-related** — it is inside the app's request dispatch for POST endpoints.
- Survives `am force-stop`, fresh process, device reboot, Wi-Fi re-association.
- OkHttp timeouts (connect 15s / call 200s) demonstrably do not fire — suggesting the call never reaches the socket layer (stuck in Retrofit/OkHttp dispatch or coroutine never resumes), or an unbounded wait upstream of the network.

**Impact**: the app's two core functions (URL scan, Deep Scan) are non-functional on device in the current state. Blocks: scan timing metrics, repeated-scan stability, real-scan acceptance, backend persistence verification, battery-during-scan.

**History**: scans worked in M74/M75 (verified `POST /api/scan/ 200` from phone IP, identical scores). First observed hanging in M76 after Wi-Fi+data disable/enable cycle; has never recovered since — including after reboot, indicating persistent app-level or device-level state rather than transient radio state. The `svc wifi/data disable` commands used in M76 are nonstandard; whether they triggered a lasting device-side network quirk for this app's UID cannot be ruled out — but the adb-reverse loopback result points at the app.

**Recommended next step (for fix milestone, not this acceptance pass)**: add `withTimeout` + `try/finally{loading=false}` in `ScanViewModel`/DeepScan VM AND instrument OkHttp with `HttpLoggingInterceptor` + `EventListener` to identify where the call stalls; check `retryOnConnectionFailure` interaction and whether `record_investigation` multipart triggers a pre-dispatch block.

## D2 — Investigation rows display-only (LOW, carried from M75)

## D3 — Compose controls lack accessibility identifiers (LOW, carried from M75)

## R-1 — Release build has no R8/minification (MEDIUM, release-hardening)

`isMinifyEnabled=false` in release type.

## R-2 — Release signing unavailable (BLOCKER for distribution, not a defect)

No keystore/env vars; release APK cannot be produced until owner provisions signing.
