# M77 — Compatibility Matrix

## Device under test (only device available)

| Property | Value |
|---|---|
| Model | Realme RMX3870 (RE5C86L1) |
| OS | Android 16, API 36 |
| Screen | 1080x2400 px, 480 dpi (~2.625" diagonal class, tall 20:9-ish) |
| Display scaling | default; font_scale tested at 1.0 and 1.3 |
| Dark mode | `ui_night_mode=2` (on) during all testing — app renders correctly |
| IME | keyboard opens/closes correctly (M75); `adjustResize` in manifest |

## App configuration

| Property | Value |
|---|---|
| applicationId | `com.phishguard.aegis` (debug adds `.debug` suffix) |
| minSdk / targetSdk / compileSdk | **26 / 36 / 36** |
| versionCode / versionName | 1 / 1.0.0 |
| Java/Kotlin target | JVM 17 |

## API-level compatibility

| Range | Status |
|---|---|
| API 36 (tested) | PASS — all exercised surfaces work |
| API 26–35 | **UNTESTED** — no emulator/second device available. Risk areas: `POST_NOTIFICATIONS` runtime permission (API 33+ gated correctly in code), predictive-back behavior, `uiautomator`-observed Compose semantics are version-stable. Documented as untested, not assumed |

## Form-factor / display

- Portrait verified; landscape not forced-tested this milestone (rotation safe per M75; app is portrait-locked by default usage).
- Font scale **1.3**: relaunch + uiautomator audit → **0 offscreen/clipped nodes**, all 14 home texts present — PASS.
- Foldables/tablets: untested (out of scope, single device).

## Permission compatibility

CAMERA/POST_NOTIFICATIONS are runtime requests — verified gated in code and exercised in M75. INTERNET normal-install.

## Untested environments (honest list)

Other Android versions, other OEM skins, tablets/foldables, Android Go, work-profile/Device-Owner modes, Android 17 preview.
