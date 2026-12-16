# M76 — Data Privacy Audit

## Local storage

| Store | Contents | Assessment |
|---|---|---|
| `SharedPreferences phishguard_settings.xml` (`MODE_PRIVATE`) | `backend_base_url`, `alerts_enabled`, optional `analyst_token` (plaintext — see token_security.md T-1) | Acceptable for debug; `allowBackup=false` prevents exfiltration via backup |
| Room `AppDatabase` (`ScanHistoryEntity`, v2) | scanned URL, verdict, score, timestamps — **URLs are user-submitted scan targets**, stored locally for RECENT SCANS | By design; no page content, credentials, or message bodies stored. URLs may be sensitive if users scan private links — acceptable for a security tool, documented |
| Logs | **None** — zero `Log.*` calls in codebase | PASS — nothing sensitive can leak via logcat |

## Clipboard / screenshots / exports

- No clipboard writes found in source.
- Share intents receive text/URLs; images get a graceful "can't scan" message — **no OCR, no upload of shared content** (manifest comments + `ShareIntake.kt`).
- No export/share functionality that writes scan data externally.

## Backup / device-transfer exposure

- `android:allowBackup="false"` → adb backup and Auto Backup both excluded. Verified in manifest.
- `run-as` access works only because this is a **debuggable debug build** — release builds won't allow it.

## Network payloads

- Scan POST sends only the URL (+ `record_investigation=1`) — no device identifiers, no analytics, no telemetry.
- Investigation/SOC calls add `Authorization: Bearer` header only.
- Notification content is sanitized: "Alerts show only a sanitized URL — never page content or credentials" (Settings UI copy, `NotificationScanNotifier`).

## Permissions vs. privacy

- `CAMERA` — runtime-requested only when QR scanner opened; never background.
- `POST_NOTIFICATIONS` — runtime on API 33+; revocable in Settings.
- `INTERNET` — required.
- No contacts, location, storage, microphone, or broad network permissions. **Minimal footprint — PASS.**

## Findings

- **P-1 (low)**: plaintext token in prefs (covered by T-1).
- **P-2 (info)**: scan-target URLs persist in Room history indefinitely until cleared — by design; users should be aware private URLs remain on-device.
