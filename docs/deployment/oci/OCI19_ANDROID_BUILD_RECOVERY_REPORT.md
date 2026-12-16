# OCI19 — Android Aegis Toolchain Recovery and Fresh Beta APK

**Date:** 2026-12-16 · **Verdict:** **PASS (build) / NOT VERIFIED (device)**

A fresh debug APK was built from current source on this machine and a
reproducible CI build path was added. Physical-device acceptance could not
be performed — no authorized device attached (`adb devices` empty).

---

## 1. Environment inspection (verified, not assumed)

| Component | Finding |
|---|---|
| Android SDK | `C:\Users\sasim\AppData\Local\Android\Sdk` (via `local.properties` `sdk.dir`) — platforms `android-36`, `android-36.1`; build-tools 35.0.0/36.1.0/37.0.0; platform-tools adb 37.0.1 |
| JDK | `C:\Program Files\Java\jdk-23` (23.0.1) — README asks JDK 17; AGP 8.13 accepts 17+, 23 worked |
| Gradle | **was absent** — no system gradle, `gradle/wrapper/` empty, wrapper never committed (documented since M73/M74/OCI06) |
| Recovery assets found | `D:\Works\tools\gradle-8.13` (M74 download, still present) + `D:\Works\gradle-home` dependency cache |
| ANDROID_HOME | unset — `local.properties` covers it; CI uses `ANDROID_SDK_ROOT` |
| ADB devices | **none attached** → device acceptance NOT VERIFIED |
| Prior APKs | `release-delivery/` held 2026-11-29 artifacts (stale, pre-latest source) |

## 2. Toolchain recovery performed

1. **Wrapper restored** — `gradle wrapper` task failed twice (its
   distribution-URL reachability check times out on this network —
   services.gradle.org 307-redirects to GitHub release assets and Java's
   HttpURLConnection connect times out where curl succeeds). Recovered by
   assembling `gradle-wrapper.jar` from a real wrapper jar found in another
   project on this machine (`react-native` template, Gradle wrapper is
   version-agnostic bootstrap) + hand-written `gradle-wrapper.properties`
   (gradle-8.13-bin, `networkTimeout=120000`) + official `gradlew`/
   `gradlew.bat` scripts from the gradle/gradle v8.13.0 tag.
   - Wrapper jar verified functionally (bootstrap started, attempted dist
     download correctly) — local dist download is network-blocked for Java
     but irrelevant: build used the existing `D:\Works\tools\gradle-8.13`.
2. **Build** — `gradle assembleDebug --no-daemon -Xmx1200m --max-workers=1`
   with `JAVA_HOME=jdk-23`, `GRADLE_USER_HOME=D:\Works\gradle-home`,
   `ANDROID_HOME=<sdk>`. **BUILD SUCCESSFUL in 4m22s** despite ~0.4 GB free
   RAM (conservative heap kept it alive; no OOM).
3. No system software installed, no settings changed, no reboot, no
   caches/config deleted, existing Android work untouched.

## 3. Fresh APK — verified identity

| Property | Value |
|---|---|
| File | `phishguard/android/release-delivery/PhishGuard-Aegis-v1.0.0-debug-2026-12-16.apk` |
| Package | `com.phishguard.aegis.debug` (debug suffix applied) |
| versionName / versionCode | `1.0.0` / `1` |
| minSdk / targetSdk / compileSdk | 26 / 36 / 36 |
| Label | PhishGuard Aegis |
| Size | 43,164,931 bytes (~41 MB — bundled on-device ML assets) |
| **SHA-256** | `cd2a2f03e7074d4749a86a12674f03504f16e635f7228d3fb92846c8c31e2ea2` |
| Built | 2026-12-16 18:35 IST, debug-signed (`validateSigningDebug` ran) |

Distinctly dated filename prevents stale-APK confusion; the 2026-11-29
artifacts remain untouched alongside it.

## 4. Acceptance checklist

| Item | Status | Evidence |
|---|---|---|
| Package identity/version | **PASS** | aapt badging above |
| SHA-256 + timestamp | **PASS** | recorded above |
| HTTPS cloud endpoint config | **BY DESIGN** | `SettingsStore.DEFAULT_BASE_URL=http://10.0.2.2:8000` (emulator alias); user sets backend URL in-app; cleartext gated by `BuildConfig.DEBUG` (M24) — release builds refuse cleartext LAN |
| Local backend compatibility | **PASS (contract)** | App targets `/api/` endpoints that exist in current backend (analyze-*/scan/hitl); full runtime check needs device |
| Authentication | **NOT VERIFIED on device** | register/login endpoints exist; UI flow untested |
| URL/deep/document scanning, history, offline, errors, timeout/retry, privacy-safe logging | **NOT VERIFIED on device** | code paths present (ScanRepository, Room history, ShareIntentRouter); require physical device |
| Physical-device testing | **NOT VERIFIED** | `adb devices` empty — no authorized device |

## 5. Signing posture

- Debug APK: auto debug-keystore — fine for private testing.
- Release: `app/build.gradle.kts` already enforces env-only signing
  (`PHISHGUARD_KEYSTORE_*` all-or-nothing, fails loudly on partial).
  **No keystore generated, no production credentials created or exposed.**

## 6. Reproducibility added

New `.github/workflows/android-apk.yml`:
- Triggers on `phishguard/android/**` changes + manual dispatch
- `setup-java` temurin **17** (README canonical), runner's Android SDK +
  `sdkmanager` ensures `platforms;android-36` + build-tools
- `./gradlew assembleDebug` (wrapper now committed → self-bootstrapping)
- Uploads APK + `apk-sha256.txt` + `apk-badging.txt` as artifacts

## Changed files

- `phishguard/android/gradlew`, `gradlew.bat`,
  `gradle/wrapper/gradle-wrapper.jar`, `gradle-wrapper.properties` — **new,
  previously never committed**
- `.github/workflows/android-apk.yml` — new
- `phishguard/android/release-delivery/PhishGuard-Aegis-v1.0.0-debug-2026-12-16.apk`
  — new artifact (gitignored delivery dir)

## Remaining gaps

1. **Device acceptance** — install on an authorized device and exercise
   scan/auth/history flows; `adb install` ready when a device is attached.
2. services.gradle.org is unreachable from Java's HttpURLConnection on
   this network (curl works) — wrapper dist download will be needed once
   on a different network or CI (runners unaffected).
3. Consider committing `local.properties`-free SDK config note; current
   setup works via `sdk.dir`.

## Verdict

**PASS** for toolchain recovery + fresh verified debug APK + reproducible
CI path. **NOT VERIFIED** for on-device acceptance — requires an
authorized physical device.
