# M77 — APK Identity

## Artifact under test (debug — only build available)

| Property | Value |
|---|---|
| File | `android/app/build/outputs/apk/debug/app-debug.apk` |
| Size | 43,164,931 bytes (~41.2 MiB) |
| SHA-256 | `676d693729ed5a63b79042a107d139974ac12b6121bfc38b9e7fd72b17c001d0` |
| Built | Nov 30, 2025 21:31 (Gradle `assembleDebug`, tasks UP-TO-DATE — inputs unchanged since M74 build) |
| Package | `com.phishguard.aegis.debug` |
| versionCode / versionName | 1 / 1.0.0 |
| minSdk / targetSdk | 26 / 36 |
| Installed | `lastUpdateTime=2026-12-01 14:26:46` on device `EYZTYTNVDMLFBU6X` |
| Install path | `/data/app/~~-ZPGJEVG9KVgR2zoZZjlfA==/com.phishguard.aegis.debug-*/base.apk` |

SHA-256 matches the M74-recorded checksum — **same binary, verified identity, no silent substitution**.

## Freshness caveat (carried from M74)

The APK was built once (Nov 30) and Gradle reported tasks UP-TO-DATE on subsequent builds — input-hash proof of currency, but **not a forced clean rebuild**. No source changes to `android/` have occurred since (verified: `git diff` clean for ScanRepository.kt and no uncommitted android changes affecting the build inputs). For absolute certainty a `clean assembleDebug` is recommended when memory permits (C: drive was 100% full during M74; GRADLE_USER_HOME lives on D:).

## Release APK

**Not produced** — signing env vars unset, no keystore (see release_configuration.md). Debug build verified instead, per mission rules.

## Runtime identity checks this milestone

- `dumpsys package` → versionCode=1, versionName=1.0.0, targetSdk=36 — matches build config.
- `run-as` prefs read/write confirmed debuggable build (expected for `.debug` suffix).
- Base URL restored to `http://192.168.1.4:8000` after adb-reverse diagnostic; `adb reverse` removed.
