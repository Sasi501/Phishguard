# M77 — Release Configuration Review

Source: `android/app/build.gradle.kts` (inspected, not built).

## Identity & versioning

| Item | Value | Assessment |
|---|---|---|
| applicationId | `com.phishguard.aegis` | release ID; debug appends `.debug` — correct separation |
| versionCode / versionName | 1 / 1.0.0 | first release candidate; bump required for any re-release |
| minSdk / targetSdk | 26 / 36 | target current; min covers ~2017+ devices — reasonable |
| compileSdk | 36 | current |
| Java/Kotlin | JVM 17 | consistent |

## Build types

- **debug**: `applicationIdSuffix=".debug"` — verified on device (`com.phishguard.aegis.debug`).
- **release**: `isMinifyEnabled = false` — **no R8/ProGuard shrinking or obfuscation**. proguard-rules.pro is wired but inactive. For a security product, enabling R8 + keeping rules for kotlinx.serialization/Retrofit/Room is recommended before distribution (smaller APK, harder reverse engineering). **R-1 (medium)**.

## Signing — BLOCKED

- Signing is deliberately env-gated: all four `PHISHGUARD_KEYSTORE_{PATH,PASSWORD,ALIAS,KEY_PASSWORD}` must be set; partial config fails the build loudly (good design — prevents half-signed artifacts).
- **Environment check: 0 of 4 vars set; no `.jks`/`.keystore` anywhere in the project.**
- Per mission rules: release APK **not built** — signing material unavailable. `assembleRelease` would produce an unsigned APK that cannot be installed/distributed.
- **Release signing: BLOCKED — owner must provision a keystore and set the four env vars.** Never commit keystores.

## Security config (carried from M76 — verified)

- Release `network_security_config`: cleartext denied globally — TLS only.
- `allowBackup=false`; minimal permissions; no exported services.
- No secrets in source or build files.

## Other release gaps

- App label/icon: present (`@string/app_name`, `ic_launcher`).
- No `android:extractNativeLibs`/ABI splits reviewed — APK is universal ~41 MiB (fat). Consider ABI splits/App Bundle for Play distribution.
- DataStore/backup rules N/A (allowBackup=false).
- **R-2**: enable R8 for release (currently disabled).
- **R-3**: versionCode strategy for updates.
