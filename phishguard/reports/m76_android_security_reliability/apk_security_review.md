# M76 — APK Security Review (static)

Artifact: `app-debug.apk` — `com.phishguard.aegis.debug` v1.0.0 (versionCode 1), targetSdk 36, minSdk 26, ~41 MiB, built Nov 30, installed on device Dec 1 14:26.

## Manifest

| Check | Result |
|---|---|
| `android:debuggable` | Debug build → debuggable=true expected. **Must be false in release** — verify `assembleRelease` output before any distribution |
| `allowBackup` | **false** — PASS |
| Exported components | Only `MainActivity` (`exported=true`, LAUNCHER + SEND/SEND_MULTIPLE text/plain, uri-list, image/* + VIEW http/https BROWSABLE). Appropriate for share-target/open-with scanner UX; no exported services/receivers/providers |
| Intent surface | Share/open-with intents feed URL text into a **confirmation screen requiring explicit tap** before scanning (`MainActivity.kt:65`) — no auto-scan on malicious shared content. Image shares get graceful rejection |
| Deep links | http(s) VIEW only; no custom scheme, no app-link auto-verification claims |
| Permissions | INTERNET, POST_NOTIFICATIONS, CAMERA — all justified, runtime-gated where required. No excessive permissions |

## Network security config

- Release (`src/main`): `cleartextTrafficPermitted="false"` — TLS only.
- Debug (`src/debug`): cleartext scoped to `10.0.2.2`, `localhost`, `127.0.0.1`, `192.168.1.4` only — dev backend support, never in release.

## WebView (`ui/browser/BrowserScreen.kt:412-421`)

| Setting | Value | Assessment |
|---|---|---|
| `javaScriptEnabled` | true | Required for real pages; **no JS bridge added** (no `addJavascriptInterface`) — PASS |
| `domStorageEnabled` | true | Standard |
| `allowFileAccess` / `allowContentAccess` | **false / false** | PASS — no local file/content exposure |
| `mixedContentMode` | `MIXED_CONTENT_NEVER_ALLOW` | PASS |
| `javaScriptCanOpenWindowsAutomatically` / `setSupportMultipleWindows` | false / false | PASS |
| `mediaPlaybackRequiresUserGesture` | true | PASS |
| `safeBrowsingEnabled` | true | PASS |
| Custom `WebViewClient` gate | blocks loads before navigation | Defense-in-depth for the in-app browser |

## Secrets / crypto

- **No hardcoded credentials, API keys, or tokens** in source (grep audit). Only URL-scheme denylist strings in `UrlValidator.kt` (`api_key`, `secret`, etc. — those are *detected phishing parameters*, not secrets).
- Default backend URL `http://10.0.2.2:8000` is emulator loopback — not a secret.
- No embedded private keys/certs.

## Dependencies / hardening notes

- OkHttp timeouts sane; `retryOnConnectionFailure` documented as POST-safe.
- Room DB, Retrofit, kotlinx.serialization — standard stack.
- **R-1 (release gate)**: confirm `assembleRelease` produces `debuggable=false`, release NSC only, and no debug-only cleartext domains before distribution.
- **R-2 (low)**: token plaintext in prefs — see token_security.md T-1.

## Findings

No critical or high-severity static findings. Debug build is intentionally debuggable; release posture must be re-verified at release time.
