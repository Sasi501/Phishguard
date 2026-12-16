# M78 — Scan Reliability Fix

## Root-cause finding (important correction)

**The M76/M77 "permanent scan hang" was a test artifact, not an app defect.**

Evidence reconstructed this milestone:
- The scan form's URL field starts **empty** (`ScanUiState(url = "")`); `https://example.com` is only the TextField **label/hint**.
- The SCAN button is `enabled = !loading && url.isNotBlank()` — with an empty field it is **disabled**.
- uiautomator reported a `clickable enabled="false"` container — I misread that as `loading=true`. The button actually displayed `SCAN` (not `Analyzing…`), which is the definitive loading indicator I failed to check.
- Zero TCP packets, no error, no 'Analyzing…' — all consistent with **no request ever being submitted**.
- Proof: after typing a real URL into the field, the **unmodified-behavior path** completed a scan in ~3.9s and persisted to the backend.

**Consequence**: M76 defect D1 and the M77 FAIL verdict were wrong. The app was almost certainly healthy; the "hang" never existed. I am correcting the record honestly rather than claiming a fix for a non-bug.

## What was still worth fixing (and shipped)

Even though the observed hang was an artifact, the code review surfaced **genuine latent risks** that this milestone hardened:

1. **OkHttp `callTimeout` does not cover dispatcher-queue wait** (e.g. per-host connection-slot waits after connectivity loss). A call could in principle queue indefinitely → infinite spinner. Fixed at the coroutine layer where queue wait IS bounded.
2. **`loading`/`scanning` flags had no `finally`** — any unexpected throw or cancellation path could wedge the button.
3. **`catch (t: Throwable)` swallowed `CancellationException`** — structured cancellation was not preserved.

## Changes

### `data/ScanRepository.kt`
- New `CallTimeouts` data class (health 15s, scan 90s, deepScan 170s, investigations 60s) — injectable for tests.
- New `boundedCall(timeoutMs, block)` helper: `withTimeout` around every API call; `TimeoutCancellationException` → `ApiResult.Error(TIMEOUT, "Request timed out. Check your connection and try again.")`; `CancellationException` **rethrown** (structured cancellation preserved); other throwables → existing `friendlyMessage`/`kindOf` mapping.
- Applied to `health()`, `scan()`, `deepScan()`, `submitInvestigation()`, `investigationHistory()` — covers **all six call sites** (Scan/DeepScan/QR/Message/Share/Browser VMs).

### ViewModels — `try/finally` loading reset
- `ScanViewModel.scan()`, `DeepScanViewModel.scan()`, `QrScanViewModel.scan()` (`scanning` flag), `ShareScanViewModel.scan()` — loading now resets on success, error, timeout **and** cancellation.

### Timeout vs. duplicate-submit vs. retry
- Duplicate guard unchanged (`loading` set synchronously before launch).
- Retry = fresh `repo.scan()` call → fresh HTTP request (verified by test asserting `requestCount == 2`).
- No fabricated verdicts: timeout/error paths never reach `onResult`/`notifier` and never persist history (test asserts `dao.inserted.isEmpty()` after timeout).

## Tests added (8)

`ScanRepositoryTest` (MockWebServer, real HTTP):
- scan timeout on `NO_RESPONSE` → `ApiErrorKind.TIMEOUT`, no history persisted
- deepScan timeout → `TIMEOUT`
- unreachable backend → `NETWORK` (fast)
- cancellation propagates as `CancellationException` (not swallowed)
- retry after timeout → fresh request succeeds (`requestCount == 2`)

`ScanViewModelTest`:
- timeout error surfaces message + loading resets
- error result never invokes `onResult`
- retry after failure submits fresh request and succeeds

Note: repo tests moved `runTest`→`runBlocking` because `withTimeout` must measure real elapsed time against real HTTP.

## Verification

- `testDebugUnitTest`: **174 tests, 0 failures** (was 7 failures mid-fix due to virtual-time interaction, resolved by `runBlocking` + injectable timeouts).
- `assembleDebug`: BUILD SUCCESSFUL; new APK SHA-256 `eb3b1f32…` installed on device.
