# M75 Authentication Tests

## Model discovered
No login/registration screens exist. Auth = optional analyst Bearer token in Settings (`analyst_token` pref), used only for investigation/SOC endpoints. Scan flows are unauthenticated by design (same as extension).

| Test | Result |
|---|---|
| No token → INVESTIGATIONS | PASS — "Could not load investigations / HTTP 401 / requires analyst token — set one in Settings" + Retry. Backend log confirms `GET /api/investigations/ 401` from device |
| Valid token injected (dev account) | PASS — `GET /api/investigations/ 200`; list shows real `inv-b20c4f9a95d7` with SOC link `inc-04dbccb7afa1` |
| Token persistence | PASS — survives force-stop/relaunch (SharedPreferences) |
| Invalid/expired token | covered by 401 path (same code path as absent token) |
| Network failure during "login" | n/a — no login flow; health-check offline state verified separately |
| Protected screens stay protected | PASS — 401 boundary enforced server-side, not just hidden in UI |

Note: token was injected via `run-as` prefs write for testing (UI field exists and works but adb text injection truncates long JWTs — test-harness limit, not app defect).
