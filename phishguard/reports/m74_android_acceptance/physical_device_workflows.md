# M74 Physical Device Workflows — REAL EVIDENCE

All interactions via `adb shell input` on the physical Realme RMX3870; UI state verified via `uiautomator dump`; backend verified via uvicorn access log (source IP `192.168.1.6`).

## Workflow results
| Test | Result | Evidence |
|---|---|---|
| Launch → home | PASS | "Backend connection: Online · engines ready" |
| Scan `https://example.com` | PASS | UI: SAFE, **2.65%**; backend `POST /api/scan/ 200` from phone IP; engine evidence shown (URL Intel 4.9%, Domain 0.0%, Text/Visual UNAVAILABLE w/ reasons) |
| Scan history | PASS | RECENT SCANS shows `https://example.com · safe · 2.7%` |
| Second scan `https://www.wikipedia.org` | PASS | SAFE **7.30%**; second `POST /api/scan/ 200` logged |
| Malformed input `notaurl` | PASS | Client-side inline error "URL must start with http:// or https://" — no wasted backend call |
| Backend unavailable | PASS | Pointed pref at dead port → "Backend connection: **Offline · check Settings**" + Retry; history preserved; restored → "Online" again |
| Scan persistence (backend) | PASS | `/api/stats/` `total_scans` 153→164 across sessions incl. device scans; app keeps local Room history |
| Cross-platform verdict | PASS | example.com = **2.65% safe** on web, extension-stored result, AND Android — identical |

## Not exercised
- INVESTIGATIONS screen (requires analyst token — optional field exists in Settings; token entry not driven)
- DEEP SCAN / MESSAGE / QR / DOCUMENT scanners (tiles present; out of scope for URL-scan acceptance)
- Token expiry simulation (scan path doesn't use tokens)
- Logout (no auth gate on scan flows)
