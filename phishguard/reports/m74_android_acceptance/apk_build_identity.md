# M74 APK Build Identity

| Field | Value |
|---|---|
| File | `android/app/build/outputs/apk/debug/app-debug.apk` |
| Package | `com.phishguard.aegis.debug` (applicationId + `.debug` suffix) |
| versionName / versionCode | `1.0.0` / `1` |
| minSdk / targetSdk / compileSdk | 26 / 36 / 36 |
| Variant | debug (debuggable — enables `run-as` inspection) |
| Size | 43,164,931 bytes (~41.2 MiB) |
| SHA-256 | `676d693729ed5a63b79042a107d139974ac12b6121bfc38b9e7fd72b17c001d0` |
| Build time | tasks verified UP-TO-DATE by Gradle 8.13 against current source inputs |

## Permissions (aapt)
INTERNET, ACCESS_NETWORK_STATE, POST_NOTIFICATIONS, CAMERA + debug receiver permission — proportionate for a scanner app.

## Network security config
- Release: `cleartextTrafficPermitted=false` (TLS only) — correct.
- Debug override (`src/debug/res/xml/`): cleartext allowed ONLY for `10.0.2.2`, `localhost`, `127.0.0.1`, `192.168.1.4` — scoped dev exception, does not ship in release. The LAN IP is already whitelisted in source (not hardcoded by me).

## Honesty note
Gradle reported all tasks UP-TO-DATE rather than recompiling — this is Gradle's input-hash proof that outputs correspond to current sources, not a stale-APK substitution. A forced `clean` rebuild was not run due to the memory-constrained host; documented as limitation.
