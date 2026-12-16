# M73 Android Acceptance

## Build identity (verified via aapt on prebuilt APK)
- `release-delivery/PhishGuard-Aegis-v1.0.0-debug.apk`
- package `com.phishguard.aegis.debug`, versionCode 1, versionName 1.0.0
- minSdk 26, target/compileSdk 36
- permissions: INTERNET, ACCESS_NETWORK_STATE, POST_NOTIFICATIONS, CAMERA (+ debug receiver perm) — proportionate

## Integration contract (code-verified)
- `PhishGuardApi.kt` Retrofit: `GET api/health/`, `POST api/scan/` (multipart `url` — same contract as extension), `POST api/phase2/scan/`, `POST/GET api/investigations/`
- `SettingsStore.DEFAULT_BASE_URL = "http://10.0.2.2:8000"` — correct emulator→host loopback; user-configurable
- `ScanRepository` builds Retrofit per base URL; token persistence via DataStore (prior milestones)

## BLOCKED items
- **Fresh debug APK build: BLOCKED** — no `gradlew` wrapper (empty `gradle/wrapper/`), no system gradle on PATH.
- **Physical device acceptance: BLOCKED** — `adb devices` returns empty list; no emulator running. No install/launch/logcat/scan workflow possible.
- Android unit/instrumentation tests: not run (no device; gradle unavailable).

Per mission rules these are marked BLOCKED, not passed.
