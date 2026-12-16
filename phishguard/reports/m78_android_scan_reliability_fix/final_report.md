# M78 — Final Report: Android Scan Reliability Fix & Device Regression

## VERDICT: **PASS** (with an important correction to prior milestones)

## Headline

**The "critical scan-hang defect" was a test artifact.** The scan form starts with an empty URL field; `https://example.com` seen in every dump was the input's *hint label*, not a value. The SCAN button was disabled (`url.isNotBlank()`), taps did nothing, and zero packets were emitted because **no request was ever sent**. The tell I missed: the button showed `SCAN`, never `Analyzing…`.

With a real URL typed in, scans complete in ~3.9s on the physical device — including the pre-fix code path.

## What shipped anyway (genuine hardening)

- `boundedCall()` + injectable `CallTimeouts` on **all** repository endpoints — closes the real (if unobserved) gap where OkHttp `callTimeout` doesn't cover dispatcher-queue waits.
- `try/finally` loading reset in Scan/DeepScan/QR/Share ViewModels.
- Structured `CancellationException` preservation.
- Timeout → clear user-facing error; no fabricated verdicts; no history writes on failure.

## Test results

- **174/174 unit tests pass** (8 new M78 tests: timeout, network error, cancellation, retry, loading-reset, no-stale-result).
- Device: normal scan PASS · offline bounded failure PASS · retry-after-restore PASS · bg/fg PASS · backend persistence verified (`total_scans` increments).

## Corrections to prior reports

- **M76 D1** ("scan hangs >8min, zero packets") — reclassified: not an app defect; empty-field/disabled-button artifact.
- **M77 verdict FAIL** — was based on D1; the scan-dependent criteria were actually unverifiable due to the same test error, not app failure. Launch/stability/security findings from M77 remain valid.
- M78's shipped changes stand on their own merits as reliability hardening.

## Remaining honest limitations

- True mid-request connectivity loss (radio killed *while* a POST is in flight) was not cleanly reproduced — offline tests killed radios *before* submit. The `withTimeout` + cancellation path covers this by design and unit test, but a live mid-flight cut remains unverified on device.
- Timeout bounds (90s scan / 170s deep) are generous; a faster UX timeout could be tuned later.
- The `input text` automation garbles long URLs occasionally — test-harness limitation, not app.

## Files

`fix_report.md` · `device_verification.md` · `final_report.md` · `screenshots/` (empty — evidence is textual/log-based this milestone)
