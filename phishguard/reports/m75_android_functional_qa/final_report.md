# M75 Final Report — Android Complete Functional QA

## Verdict: **PASS WITH MINOR DEFECTS**

## Coverage achieved on physical device (Realme RMX3870, Android 16)
- **9 screens inventoried** via uiautomator; no hidden/broken navigation found
- **3 real scan pipelines verified end-to-end with backend log correlation**:
  - URL scan ×4 inputs (https, http, long-path, message-extracted) — all `POST /api/scan/ 200` from device IP
  - Deep Scan Phase II — `POST /api/phase2/scan/ 200`, full campaign/behavior/predictive/forensic output
  - Message scanner — link extraction → scan → inline verdict
- **Client-side validation verified**: empty/whitespace disable submit; bad scheme rejected inline; duplicate taps produce exactly one POST
- **Auth boundary verified both directions**: 401 without token (backend-enforced), 200 with token showing real investigation + SOC linkage
- **Offline degradation verified** (M74): "Offline · check Settings" + Retry + recovery
- **Rotation, back navigation, loading/empty/error states** all PASS
- **Permissions proportionate**; cleartext correctly scoped to debug/LAN only
- **Zero crashes** in logcat crash buffer

## Defects (all LOW, documented with repro steps)
- D1: investigation rows display-only, no drill-down
- D2: missing accessibility identifiers on Compose controls

## Honest limitations
- QR live decode, document file scan, IDN domains, >500-char URLs not exercised (tooling/asset constraints)
- TalkBack not run; permission-denial paths not exercised
- 12 screenshots in `screenshots/` captured from the real device

## Reports
screen_inventory.md · navigation_tests.md · scan_functional_tests.md ·
authentication_tests.md · permissions_tests.md · ux_findings.md ·
defects.md · final_report.md + screenshots/
