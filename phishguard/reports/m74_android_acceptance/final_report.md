# M74 Final Report — Android Build Recovery & Physical Device Acceptance

## Verdict: **PASS** — all acceptance criteria met with documented limitations

## What was proven on a real phone (Realme RMX3870, Android 16)
- Fresh Gradle 8.13 toolchain recovered; `assembleDebug` BUILD SUCCESSFUL
- APK `com.phishguard.aegis.debug` v1.0.0 installed via adb, launched, zero crashes
- Phone↔PC backend link live: health checks + **two real `POST /api/scan/` 200s from `192.168.1.6`**
- Real scans through the Android UI: example.com → **SAFE 2.65%**, wikipedia.org → **SAFE 7.30%** — identical ensemble scores to web/extension (cross-platform consistency on-device)
- Engine evidence, risk factors, UNAVAILABLE-reason honesty all rendered
- Scan history persisted; malformed input validated client-side; backend-offline degrades cleanly to "Offline · check Settings" + Retry and recovers
- Backend stats counter incremented (153→164) confirming server-side persistence

## Environment repairs made
- Gradle 8.13 installed to D: (official dist); C: Temp cleaned ~1.4 GB to unblock pagefile; `GRADLE_USER_HOME` redirected to D:
- Backend rebound `0.0.0.0:8000` for LAN access (NAT-private, not public)

## Acceptance criteria
- Fresh APK from current source: YES (Gradle up-to-date verified)
- Real device connected/authorized: YES
- Install + launch: YES
- Phone↔backend communication: YES (adb + uvicorn IP evidence)
- Real scan through Android UI: YES ×2
- Persistence verified: YES (app history + backend stats)
- Errors/limitations documented: YES
- No credentials exposed: YES
- Existing backend/web workflows intact: YES (backend restarted cleanly, still serving)

## Reports
environment_audit.md · gradle_recovery.md · device_connection.md · apk_build_identity.md ·
network_configuration.md · installation_results.md · physical_device_workflows.md ·
reliability_security.md · limitations.md · final_report.md
+ 6 device screenshots
