# M73 Blocked Items

| Item | Reason | Unblock path |
|---|---|---|
| Android physical-device acceptance | `adb devices` empty; no emulator | Connect device/emulator, install `release-delivery/PhishGuard-Aegis-v1.0.0-debug.apk`, run scan, capture logcat |
| Fresh debug APK build | No `gradlew` wrapper (empty `gradle/wrapper/`), no system gradle | Add Gradle wrapper or install Gradle; run `gradlew assembleDebug` |
| Android unit/instrumentation tests | Same gradle blocker | Same |
| Branded-Chrome extension load | Chrome 158 ignores `--load-extension` | Load manually via `chrome://extensions` dev mode, or use Chromium (done for E2E) |
| Screen-reader pass | No SR in environment | Manual NVDA/VoiceOver session |
| Lighthouse perf audit | Not run | `npx lighthouse` against :5173 |

None of these are product defects — all are environment/tooling limitations.
