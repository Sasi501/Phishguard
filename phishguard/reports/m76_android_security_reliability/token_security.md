# M76 — Token Security

## Storage mechanism

- Analyst token stored in `SharedPreferences` file `phishguard_settings.xml`, `MODE_PRIVATE`, key `analyst_token` (`data/SettingsStore.kt:15-16,23,41-48`).
- **Plaintext at rest** — no `EncryptedSharedPreferences`/Keystore. Verified on device via `run-as`: file contains only `backend_base_url`, `alerts_enabled` (token absent — clean state left by M75).
- Mitigations present: `android:allowBackup="false"` in manifest → token cannot leave via adb backup/Auto Backup; `MODE_PRIVATE` blocks other apps.
- **T-1 (low, release-hardening)**: for a production build, migrate to `EncryptedSharedPreferences` (AES256-SIV/GCM via Android Keystore). Acceptable for current debug/internal posture because backup is disabled and the token is optional/analyst-scoped.

## Lifecycle

- **Set/clear**: Settings → "Save token" / "Clear" (`SettingsViewModel.clearAnalystToken` → `prefs.edit().remove(KEY_ANALYST_TOKEN)`) — explicit logout-equivalent exists and was exercised in M75 (401 without token verified both directions).
- **Lifetime/expiry**: JWT expiry is **not checked client-side** — app sends `Authorization: Bearer` on investigation/SOC calls; backend enforces expiry (401). Acceptable design; a stale token simply yields 401s until cleared. **T-2 (info)**.
- **Session restoration**: token persists across force-stop/relaunch (SharedPreferences); verified prefs file intact after M74's accidental truncation was restored.
- **Scope**: token is sent only via explicit `@Header("Authorization")` params on investigation/SOC endpoints — never on `/api/scan/` (verified in `PhishGuardApi.kt` and `ScanRepository.authHeader()`).

## Leakage checks

- **Logs**: zero `Log.*`/`Timber`/`println` calls anywhere in `app/src/main` — nothing can leak to logcat. Verified `logcat --pid` during M76 testing: no token material.
- **Payloads**: token appears only in the Authorization header; never in URL, body, or persisted scan history (Room `ScanHistoryEntity` stores URL/result metadata only).
- **UI**: Settings token field is a password-style input; "Analyst token saved." confirmation contains no token material.
- **Exported components**: only `MainActivity` is exported (LAUNCHER + SEND/VIEW intent filters for URL sharing — appropriate for a scanner). No exported services/receivers/providers; no deep-link scheme handlers beyond http(s) VIEW which routes to scan-confirm, not auto-scan.

## Findings

- **T-1 (low)**: plaintext SharedPreferences — recommend EncryptedSharedPreferences for release.
- **T-2 (info)**: no client-side expiry check; relies on backend 401 (correct boundary).
- No high/critical token findings.
