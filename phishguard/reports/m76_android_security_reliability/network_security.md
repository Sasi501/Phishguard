# M76 — Network Security

Device: Realme RMX3870 (Android 16, API 36), debug build `com.phishguard.aegis.debug` v1.0.0.
Backend under test: `http://192.168.1.4:8000` (LAN, cleartext HTTP — debug configuration only).

## TLS / certificate posture (static source audit)

| Check | Result |
|---|---|
| Trust-all `TrustManager` / `HostnameVerifier` | **None found** — no `checkServerTrusted` overrides, no `ALLOW_ALL_HOSTNAME_VERIFIER`, no custom `sslSocketFactory`/`trustManager` in `app/src/main` |
| Certificate pinning (`CertificatePinner`) | Not configured — standard CA validation only. Acceptable for a LAN/dev backend; recommend pinning or private-CA trust if a production TLS endpoint is deployed |
| Cleartext in **release** config | `src/main/res/xml/network_security_config.xml`: `base-config cleartextTrafficPermitted="false"` — **TLS-only, correct** |
| Cleartext in **debug** config | `src/debug/res/xml/network_security_config.xml`: cleartext permitted **only** for `10.0.2.2`, `localhost`, `127.0.0.1`, `192.168.1.4` (scoped `domain-config`, `includeSubdomains=false`); base config still denies cleartext elsewhere. Debug-only file, never ships in release |
| Insecure fallback | None. `SettingsViewModel.isValidBackendUrl()` rejects non-http(s) schemes; in release (`BuildConfig.DEBUG=false`) http is allowed only for loopback/emulator hosts — private-LAN http is debug-only. Defense in depth: release NSC would block it anyway |
| Timeouts (OkHttp, `ScanRepository.kt:56-60`) | connect 15s, read 180s (Phase II is slow), write 30s, call 200s, `retryOnConnectionFailure=true` with comment confirming POST is never replayed after bytes are sent |

## Live device verification

- **LAN connectivity**: phone `192.168.1.6` → PC `192.168.1.4:8000`. Health GET and scan POST both verified working earlier in the milestone series (M74/M75) and re-verified during M76 via Settings "Test connection" → `Connected — backend status: ok`.
- **Offline degradation**: with Wi-Fi + mobile data disabled (`svc wifi disable`, `svc data disable`; verified `Active default network: none`, `ping: Network is unreachable`), force-stopped app showed **"Offline · check Settings" + Retry** and preserved RECENT SCANS — no fabricated results.
- **Recovery**: re-enabled radios → Wi-Fi reassociated (`DL House wifi`, IP .6) → Retry → **"Online · engines ready"**.
- **HTTPS production path**: not exercisable — no TLS backend exists in this environment. Static config is correct (release = TLS-only); runtime TLS validation untested. See limitations.

## Findings

- **N-1 (info)**: debug cleartext is correctly domain-scoped; release posture is TLS-only.
- **N-2 (low)**: no certificate pinning — standard CA validation only.
- **N-3 (see defects.md D1)**: under total network loss, `POST /api/scan/` hung >8 min with **zero TCP packets emitted** despite configured timeouts — see defects.md.
