# M76 — Android Security & Reliability: Final Report

**Verdict: PASS WITH ONE HIGH-SEVERITY RELIABILITY DEFECT (D1)**

Device: Realme RMX3870, Android 16 (API 36), debug build `com.phishguard.aegis.debug` v1.0.0, backend `http://192.168.1.4:8000` (LAN).

## Security posture — strong

- **TLS**: release NSC is TLS-only (`cleartextTrafficPermitted=false`); debug cleartext is domain-scoped to loopback + one LAN IP and never ships in release. `SettingsViewModel.isValidBackendUrl()` enforces https for non-loopback in release — defense in depth.
- **No TLS weakening anywhere**: zero trust-all managers, hostname-verifier bypasses, or cert pinning removal in source.
- **WebView**: locked down — no JS bridge, no file/content access, mixed content never, safe browsing on.
- **Manifest**: `allowBackup=false`, minimal permissions (INTERNET/POST_NOTIFICATIONS/CAMERA), only MainActivity exported with appropriate share/open-with filters and explicit-tap confirmation.
- **Secrets**: none hardcoded; zero logging calls → no logcat leakage.
- **Token**: optional analyst Bearer, `MODE_PRIVATE` prefs, explicit Clear, sent only on auth-gated endpoints. Plaintext-at-rest is the one low finding (T-1) — mitigated by disabled backup; recommend `EncryptedSharedPreferences` for release.

## Reliability — one real defect found

**D1 (HIGH)**: after total network loss, `POST /api/scan/` hangs **>8 minutes** with zero TCP packets emitted, spinner forever, no error — surviving force-stop. Meanwhile GET health recovers fine and the backend answers identical curl POSTs in 1.2s. Root cause is client-side (request never dispatched); configured OkHttp timeouts demonstrably do not surface. Recommended: `withTimeout` + `finally{loading=false}` in `ScanViewModel.scan()`.

Everything else verified: offline cold-start degradation is exemplary (honest "Offline" banner, preserved history, no fabricated results), duplicate-submit guard holds, recovery path works for health checks.

## Honestly untested

- Runtime TLS/cert validation (no TLS backend exists in this environment) — static config verified only.
- Server 500 / malformed-response injection (backend kept healthy; error-display code paths verified by inspection only).
- Screen lock, phone reboot, low-memory pressure.
- DNS failure mode (backend is an IP literal).
- Backup/restore (moot — `allowBackup=false`).
- Intent-based attack simulation, root/Frida — out of scope.

## Acceptance criteria check

- ✅ No critical/high **security** defect remains — D1 is reliability, not security; security findings are all LOW/info.
- ⚠️ Token handling verified — with T-1 (plaintext storage) documented as low.
- ✅ Production network security not weakened — release config is TLS-only.
- ❌ Failure states: **D1 means one failure state (total network loss during scan) is NOT handled safely** — this is the milestone's one failing criterion.
- ✅ Lifecycle recovery tested (background/kill/network-toggle).
- ✅ Limitations documented.

## Bottom line

Ship-blocking? **No for security; yes for reliability polish** — D1 should be fixed before calling the Android app production-reliable, since a user on a flaky connection gets a permanently stuck scan with no explanation. The fix is small and localized (`ScanViewModel.scan()` timeout/finally).

## Files

`network_security.md` · `token_security.md` · `lifecycle_tests.md` · `failure_scenarios.md` · `privacy_audit.md` · `apk_security_review.md` · `defects.md` · `screenshots/recovery_scan_result.png`
