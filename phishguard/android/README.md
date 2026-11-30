# PhishGuard Aegis — Android

Android client for the PhishGuard Aegis FastAPI backend. Kotlin + Jetpack
Compose (Material 3), Retrofit/kotlinx-serialization, Room for local scan
history, Navigation Compose.

## Build

Requirements: JDK 17, Android SDK (compileSdk 36), Gradle wrapper included.

```bash
cd android
./gradlew :app:assembleDebug      # debug APK
./gradlew :app:assembleRelease    # unsigned release APK (see Signing)
./gradlew :app:testDebugUnitTest  # JVM unit tests (no device needed)
```

Artifacts:

- Debug: `app/build/outputs/apk/debug/app-debug.apk` (applicationId
  `com.phishguard.aegis.debug`)
- Release: `app/build/outputs/apk/release/app-release-unsigned.apk`
  (applicationId `com.phishguard.aegis`) — **unsigned**; sign before
  distribution. `isMinifyEnabled` is currently `false`; enabling R8 requires
  validating the kotlinx-serialization/Retrofit keep rules first.

## Backend configuration

The app talks to the existing FastAPI backend:

- `GET  /api/health/` — connection check (Home/Settings)
- `POST /api/scan/` — multipart `url` field → ensemble result
- `POST /api/phase2/scan/` — JSON `{"url": ...}` → campaign/behaviour/
  predictive/forensic deep scan

Base URL is stored in `SettingsStore` (SharedPreferences), editable in the
in-app **Settings** screen, default `http://10.0.2.2:8000` (emulator → host
loopback).

### Emulator

Default config works out of the box: `http://10.0.2.2:8000` reaches a backend
running on the host at `localhost:8000`. Cleartext HTTP to `10.0.2.2`,
`localhost`, and `127.0.0.1` is permitted **only in debug builds**
(`src/debug/res/xml/network_security_config.xml`).

### Physical device

Cleartext is not permitted for LAN addresses. Two options:

1. Serve the backend over HTTPS and set the base URL accordingly (production
   posture — TLS verification stays enabled; do not disable it).
2. For local dev only: `adb reverse tcp:8000 tcp:8000`, then set the base URL
   to `http://localhost:8000` in Settings (debug builds allow loopback
   cleartext).

### Device test checklist (run on emulator or hardware)

**Networking for a physical phone:** the phone cannot reach the dev machine
via `127.0.0.1`/`localhost`. Options:

- **LAN IP (recommended):** find the dev machine's LAN address
  (`ipconfig` → IPv4, e.g. `192.168.1.10`), run the backend on `0.0.0.0:8000`,
  open the firewall port (`netsh advfirewall firewall add rule name="PhishGuard 8000" dir=in action=allow protocol=TCP localport=8000`),
  then set the app base URL to `http://<LAN-IP>:8000`. Note: cleartext to a
  LAN IP is **not** permitted by the release network config — for local dev
  either use a debug build with a temporary `network_security_config` domain
  entry for that IP, or terminate TLS (see below).
- **`adb reverse` (no firewall/LAN needed):** `adb reverse tcp:8000 tcp:8000`
  forwards device `localhost:8000` → host `localhost:8000`; set the app base
  URL to `http://localhost:8000` (debug builds permit loopback cleartext).
- **HTTPS (production posture):** serve the backend over TLS and use the
  `https://` base URL — works on any network with no cleartext exceptions.

Steps:

```bash
adb install app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n com.phishguard.aegis.debug/.MainActivity
```

1. Install debug APK; launch → Home shows backend status (ONLINE when the
   backend is reachable at the configured base URL).
2. Configure backend connectivity in Settings → Backend base URL → Save →
   Test connection.
3. SCAN URL → `https://example.com` → result screen shows risk level.
4. DEEP SCAN → same URL → campaign/behaviour/predictive/forensic panels.
5. Share a URL from a browser → PhishGuard's Shared Link screen → SCAN LINK.
6. Share text containing two URLs → selection list; only the chosen URL scans.
7. ACTION_VIEW: long-press a link → "Open with" → PhishGuard → Shared Link screen.
8. Image share (screenshot) → graceful "can't be scanned" message; an image
   share *with* caption text containing a URL still offers the URL.
9. Notification permission: Settings → PHISHING ALERTS → toggle on →
   "Allow notifications" (Android 13+).
10. Phishing notification: scan a URL the backend flags phishing/suspicious →
    alert appears in the "Phishing alerts" channel.
11. Tap the notification → app opens directly on the stored result.
12. Deny notification permission → scanning unaffected; result screen shows
    the alerts hint.
13. Stop the backend → Home shows OFFLINE; scans show a clear network error.
14. History screen lists past scans; Delete/Clear work; URLs shown are
    sanitized (no userinfo/fragments/sensitive query values).
15. In-app browser: from a result screen tap IN APP BROWSER → scan gate →
    page loads; tap a cross-host link → "LEAVE SCANNED SITE?" dialog →
    SCAN & CONTINUE scans the new host; try a phishing-flagged URL →
    blocking interstitial; OPEN EXTERNALLY launches the system browser.
16. Rotation/process recreation: rotate the device mid-scan and on the
    Shared Link screen — no duplicate share screens, no crash; force-stop
    and relaunch — app returns to Home cleanly.
17. Settings validation: enter a non-URL base address (e.g. `ftp://x`) →
    Save/Test shows a validation error and the previous URL is kept.

## Release signing

Signing is configured entirely through environment variables — no keystore or
password is stored in the repo. **All four variables are required**; setting
only some fails the build loudly rather than producing a half-signed artifact.
With none set, `assembleRelease` still produces an **unsigned** APK.

### 1. Generate a production keystore (once)

```bash
keytool -genkeypair -v \
  -keystore phishguard-release.keystore \
  -alias aegis \
  -keyalg RSA -keysize 4096 -validity 10000 \
  -storetype PKCS12
```

Use a strong, unique store and key password. The keystore file itself is a
secret — it must never be committed (`.gitignore` already excludes
`*.keystore`/`*.jks`; keep it outside the repo anyway).

### 2. Back up the keystore — critically

**Losing this keystore means you can never publish an update to the same
applicationId.** Store an encrypted offline backup (password manager /
hardware token / safe deposit). Do not rely on a single copy on a dev machine.

### 3. Build the signed release APK

```bash
export PHISHGUARD_KEYSTORE_PATH=/secure/path/phishguard-release.keystore
export PHISHGUARD_KEYSTORE_PASSWORD='…'   # never echo or commit these
export PHISHGUARD_KEY_ALIAS=aegis
export PHISHGUARD_KEY_PASSWORD='…'
./gradlew :app:assembleRelease
# → app/build/outputs/apk/release/app-release.apk (signed)
```

Unset the variables afterwards; shells/history retain them otherwise.

### 4. Verify the signature before distribution

```bash
# Android SDK build-tools:
apksigner verify --print-certs app/build/outputs/apk/release/app-release.apk
# or inspect manually:
jarsigner -verify -verbose -certs app-release.apk | head
```

Confirm the signer certificate matches your release key, then distribute via
the Play Console or direct APK install.

### 5. Release checklist

- [ ] `PHISHGUARD_KEYSTORE_*` env vars set for the build shell only
- [ ] `assembleRelease` succeeds; output named `app-release.apk` (not `-unsigned`)
- [ ] `apksigner verify` passes and cert fingerprint matches the backup record
- [ ] Physical-device checklist (above) passed on the release-signed build
- [ ] `versionCode`/`versionName` bumped for the release
- [ ] Keystore backed up offline before the file leaves the build machine

Without credentials the release build stays unsigned
(`app-release-unsigned.apk`). `isMinifyEnabled` is `false`; enable R8 only
after validating the kotlinx-serialization keep rules in
`proguard-rules.pro`.

## Share Sheet behavior

`MainActivity` is `singleTask` and handles:

- `ACTION_SEND` / `ACTION_SEND_MULTIPLE` (`text/plain`, `text/uri-list`,
  `image/*`) — shared text/URLs.
- `ACTION_VIEW` (`http`/`https`) — "Open with PhishGuard" (system chooser;
  user may set a default).

Shared content goes to `ShareIntake` → the **Shared Link** screen, which:

- extracts http(s) URLs — explicit links, scheme-less `www.` links, and a
  single bare-domain fallback (promoted to https) — via `ShareTextParser`,
  combining `EXTRA_TEXT`, `EXTRA_STREAM` and `ClipData` URIs,
- validates each with `UrlValidator` and shows them for **explicit selection**,
- never auto-scans and never opens the link,
- offers Scan / Deep Scan for the selected URL only,
- blocks duplicate submissions while a scan is in flight,
- shows a graceful message for unsupported shares (e.g. images without link
  text — no OCR, no upload); image shares carrying caption text still yield
  their URLs.

## URL validation

`UrlValidator` accepts only absolute `http(s)` URLs, rejects credentials in
the authority, dangerous schemes (`javascript:`, `data:`, `file:`, `intent:`…),
control characters/whitespace, backslashes, and out-of-range ports. It
canonicalizes scheme/host to lowercase and converts IDN hosts to punycode —
the *destination is never changed*. `displayUrl` (no fragment) is what the UI
shows and what history stores; the normalized `url` is sent to the backend.

Validation means *well-formed for scanning*, not *safe* — risk assessment is
the backend's job.

## In-app browser (opt-in)

Result screens offer **IN APP BROWSER (SCANNED)** next to **OPEN IN EXTERNAL
BROWSER**. The in-app browser is a hardened `WebView` gated by
`BrowserViewModel`:

- **Scan-before-navigation**: the URL is validated (`UrlValidator`) and sent
  to `POST /api/scan/` before any page loads. `phishing` verdicts show a
  blocking interstitial (external-open remains an explicit user choice);
  `suspicious`/unknown verdicts require an explicit "PROCEED ANYWAY" tap;
  `safe`/`low` loads directly. Backend/network failure shows "SCAN
  UNAVAILABLE" — never treated as safe.
- **Redirect/navigation gate**: `shouldOverrideUrlLoading` blocks all
  non-http(s) schemes (`javascript:`, `file:`, `content:`, `intent:`, …),
  `onCreateWindow` refuses `window.open`/`target=_blank` popups, allows
  same-host main-frame navigations, and intercepts **every cross-host
  main-frame navigation including redirects** — the destination is re-scanned
  and shown in a "LEAVE SCANNED SITE?" dialog before loading. If that rescan
  flags phishing, the user stays on the current page. Any navigation arriving
  before a verified origin exists is blocked outright.
- **WebView hardening**: JavaScript enabled (required for real pages) but **no
  JavaScript bridge**; `allowFileAccess`/`allowContentAccess` off;
  `mixedContentMode = NEVER_ALLOW`; multiple windows and JS-opened windows
  disabled; media requires user gesture; `safeBrowsingEnabled`; TLS errors are
  always cancelled — certificate errors are never bypassed.
- **Honest limits**: this is not a secure browser. It does not inspect page
  content beyond what backend URL analysis covers, cannot guarantee safety of
  dynamically loaded subresources, and same-host navigations are trusted after
  the initial scan. Do not enter credentials on sites you would not trust in
  a normal browser.

## Notifications

- Triggered only by **fresh successful scans** whose verdict is phishing or
  suspicious — never for safe results, failed requests, or history replays.
- Ensemble scans alert on `ensemble_risk_level`; deep scans alert on strong
  predictive/forensic signals and always label content as heuristic
  ("not confirmed threat intelligence").
- Content: sanitized URL (no userinfo/fragment, sensitive query params
  masked) + short explanation. No HTML, credentials, or backend internals.
- Tap-through carries only the Room **history id** — the app resolves it
  against local history; deleted records show a graceful "unavailable" state.
- Dedup: one alert per scan record per process; alerts disabled or OS
  permission missing → nothing posted, nothing suppressed for later.
- Channel `phishguard_alerts` (IMPORTANCE_HIGH); `POST_NOTIFICATIONS` is
  requested only from Settings on Android 13+; denied permission never breaks
  scanning.

## Privacy & security

- Only `INTERNET` permission is requested.
- TLS verification is never disabled; release builds permit no cleartext.
- Scan history (Room) stores URL (sanitized: no userinfo/fragment), risk
  level, score, and the serialized result DTO — **never HTML, credentials,
  or tokens**.
- Submitted URLs are not written to logs.
- `allowBackup="false"`; no secrets in the repo (`local.properties` holds only
  the SDK path and is git-ignored).
- Timeouts: 15 s connect / 180 s read / 30 s write / 200 s call. OkHttp
  `retryOnConnectionFailure` only replays requests that never reached the
  server — scan POSTs are not blindly retried.

## Known limitations

- **Not device-tested in this environment** (no emulator/AVD available).
  Build + JVM unit tests pass; first launch should be smoke-tested on a
  device/emulator.
- Predictive/forensic fields render defensively — absent backend data shows
  as unavailable, never fabricated.
- `ACTION_VIEW` for all http(s) links means PhishGuard appears in the browser
  chooser for every link; users who don't want that can avoid setting it as
  default.
- Deep scans can take up to ~3 minutes (200 s call timeout).
- The in-app browser reloads the page (not scroll/session state) when
  returning from a blocked cross-host navigation, and does not restore
  browsing state across process death or configuration changes.
- History-opened results carry the sanitized stored URL — links whose query
  contained sensitive params (masked as `***` in history) will scan/browse
  the masked form; the result screen shows a warning to re-share the
  original link for an accurate scan. Fresh scans always use the real
  target URL. The original URL is intentionally **not** persisted anywhere —
  recovering secrets from masked display strings is not possible by design.
- Cross-host form POSTs confirmed via "SCAN & CONTINUE" are re-requested as
  GET navigations to the scanned URL — the original POST body is not replayed.

## Tests

- `UrlValidatorTest` — 27 cases (schemes, IDN/punycode, IPv6, ports,
  credentials, control chars, backslashes, normalization, sensitive-param
  masking).
- `ShareTextParserTest` — 9 cases (extraction, www. links, punctuation,
  dedupe, bare-domain, bounds).
- `ShareIntakeTest` — 13 cases (intake state, consume, unique ids,
  SEND/SEND_MULTIPLE/VIEW routing, uri-list streams, image shares).
- `ShareScanViewModelTest` — 12 cases (load/idempotence per payload id,
  selection, empty and invalid input, unsupported shares, uri-list,
  duplicate-submit guard, error surfacing, deep-scan routing).
- `ScanViewModelTest` — 4 cases (validation gate, normalized scan target,
  duplicate-submit guard, error surfacing).
- `ScanRepositoryTest` — 6 MockWebServer contract tests (multipart scan,
  JSON deep scan, error mapping).
- `AlertDeciderTest` — 9 cases (verdict→alert mapping, deep-scan heuristic
  labeling, sensitive-param masking in notification text, tag stability).
- `ScanAlertNotifierTest` — 9 cases (phishing/suspicious/safe, dedup,
  disabled preference, OS permission denied, deep scan, missing history id).
- `HistoryResultViewModelTest` — 4 cases (found/missing/wrong-id/corrupt
  record handling for notification tap-through).
- `ScanViewModelTest` — notifier invoked on success with history id, never
  on failure.
- `BrowserViewModelTest` — 16 cases (scan-before-navigation, phishing block,
  suspicious/unknown confirmation, network-failure handling, retry,
  scheme blocking, pre-scan navigation block, same-host allow, cross-host
  rescan gate, pending-nav confirm/cancel, subresource passthrough,
  return-to-site).
- `NavigationTest` (androidTest) — requires an emulator/device; not run here.

## Protection roadmap (next milestones)

1. **On-device verification** — run the checklist above plus the in-app
   browser steps; fix any device-only issues (cleartext, Room migrations,
   intent delivery, WebView behavior on OEM builds, notification channel
   behavior on real devices).
2. ~~Warning notifications~~ — done (Milestone 4).
3. ~~Share-target polish~~ — done (Milestone 5).
4. ~~Opt-in in-app browser~~ — done (Milestone 6); see above.
5. **Future network protection** — evaluate supported Android APIs
   (e.g. `VpnService`-based local DNS/URL filtering with explicit user
   consent). No unrestricted traffic interception or HTTPS inspection is
   planned or promised.
