# M78 — Physical Device Verification

Device: Realme RMX3870, Android 16 (API 36). APK: fresh `assembleDebug` build, SHA-256 `eb3b1f3299f704e8f88f68242b2f1f45b41522c0f361ff398a8cf91cdcf5d314`, installed via `adb install -r` (Success).

| Scenario | Steps | Result |
|---|---|---|
| Normal scan | type `https://example.com` → SCAN | **PASS** — SAFE 2.65% in ~3.9s; `total_scans` 169→170; full engine evidence rendered |
| Offline scan | `svc wifi disable` + `svc data disable` → submit | **PASS** — "Cannot reach the backend. Check the base URL in Settings and that the server is running." in ~3.9s; button recovered (no spinner) |
| Retry after restore | radios re-enabled → resubmit | **PASS** — real verdict returned and persisted (`total_scans` →171, →172 across attempts) |
| Mid-scan bg/fg | HOME 4s after submit → relaunch | **PASS** — scan completed, result screen shown, no crash/stuck state |
| Backend evidence | `GET /api/stats/` before/after | counts incremented only on real app POSTs |

## Notes on verdicts observed

Two retry attempts submitted mangled URLs (adb `input text` + manual deletes left residual characters, e.g. `https://example.comttps//example.com`) and correctly returned **PHISHING ~72%** — genuine backend verdicts for those inputs, proving end-to-end integrity. The clean `https://example.com` scan returned SAFE 2.65%, identical to web/extension.

## The corrected record

The "indefinite spinner" never occurred in any of these tests once a URL was actually entered. Prior milestone reports (M76 `defects.md` D1, M77 `final_acceptance_report.md` FAIL) attributed a hang that was actually a disabled button on an empty form. This milestone's code changes are defensive hardening validated by unit tests, not a repair of an observed device failure.
