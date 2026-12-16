# M75 Screen Inventory (physical device, uiautomator-verified)

| # | Screen | Entry | Status |
|---|---|---|---|
| 1 | Home / Dashboard | launcher | PASS — backend badge, 6 tiles, recent scans |
| 2 | URL Scan dialog | SCAN URL tile | PASS — input + disabled-until-valid submit |
| 3 | Scan Result | after scan | PASS — verdict, score, engine evidence, risk factors |
| 4 | Deep Scan (Phase II) | tile | PASS — campaign DNA, behavior, predictive risk, forensic report |
| 5 | Message Scanner | tile | PASS — link extraction → per-link scan |
| 6 | QR Scanner | tile | PARTIAL — opens, camera permission granted; live decode not exercised |
| 7 | Document Scan | tile | PARTIAL — file picker UI present; no file submitted |
| 8 | Investigations | tile | PASS — 401 without token (correct), full list with token |
| 9 | Settings | gear icon | PASS — backend URL, test connection, alerts, analyst token |
| 10 | Splash/login/register | — | **DOES NOT EXIST** — app has no account system; auth = optional analyst Bearer token |

Total: 9 functional surfaces + home. No account/profile/logout screens by design.
