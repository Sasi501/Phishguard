# M77 — Final Acceptance Report: Android Performance & Release Acceptance

## VERDICT: **FAIL**

A critical, deterministic defect remains unresolved: **all scan POSTs from the app hang indefinitely without emitting a single TCP packet**, while GET health checks succeed and the backend verifiably answers identical requests in ~1.2s. Verified after full device reboot and isolated to the app via `adb reverse` loopback testing.

## What passed

- **Launch performance**: cold 1.45–1.66s, warm/hot ~105ms — good.
- **Stability (non-scan)**: 10 launch/bg/nav cycles + reboot — zero crashes, zero ANRs.
- **Memory**: 121MB PSS idle — reasonable.
- **Compatibility**: Android 16 verified; font_scale 1.3 → zero offscreen nodes; dark mode renders; minSdk 26/targetSdk 36 sane.
- **UI layout**: 0 clipped/offscreen nodes on audited screens (pixel review still delegated to human — screenshots in `screenshots/`).
- **Release config**: signing correctly env-gated (fail-loud on partial config); release NSC TLS-only; `allowBackup=false`; no secrets.
- **APK identity**: SHA-256 `676d6937…` matches M74 build; installed and verified on device.

## What failed / is blocked

| Item | Status |
|---|---|
| Scan submission→completion timing | **FAIL — never completes (D1)** |
| Repeated scans / scan-load stability | **BLOCKED by D1** |
| Real scan → backend persistence | **FAIL on device** (curl persistence verified; app path broken) |
| Battery during scans | unmeasurable (D1) |
| Release APK build | **BLOCKED — no signing material** (env vars unset, no keystore) |
| R8/minification | disabled in release (R-1, medium) |
| Other Android versions | untested (single device) |

## Root-cause status of D1

Characterized this milestone: not network-path (loopback fails identically), not backend (curl 200/1.2s), not process state (survives force-stop + reboot), GET-vs-POST asymmetric. The request appears to stall inside the app's POST dispatch before socket creation. First seen in M76 after radio toggling; never recovered. Fix requires instrumentation (OkHttp EventListener/HttpLoggingInterceptor) in a code milestone — out of scope for acceptance testing.

## Acceptance criteria check

- Fresh APK identity ✅ · SHA-256 ✅ · Installation ✅ · Launch ✅ · Authentication ✅ (token paths verified M75/M76) · **Real scan ❌** · Backend persistence (via app) ❌ · Security checks ✅ · Performance measurements ⚠️ (partial — scan metrics blocked) · Crash-free sessions ✅ (non-scan)

## Required before re-attempt

1. Fix D1 (instrument + timeout-guard the scan path).
2. Re-run M74–M77 scan acceptance on device.
3. Provision release signing (keystore + 4 env vars) if distribution is intended.
4. Consider enabling R8 for release.

## Files

`performance_results.md` · `stability_results.md` · `compatibility_matrix.md` · `ui_acceptance.md` · `release_configuration.md` · `apk_identity.md` · `outstanding_defects.md` · `screenshots/` (3 PNGs)
