# M73 Web Dashboard Acceptance

Verified live via Playwright (Chromium + installed Chrome) across M70–M72 runs; re-confirmed this milestone:

- Command Center / hero renders real `/api/stats/` (153 scans etc.)
- Scan workflow: URL → `/api/analyze-ensemble/` → risk card → XAI panel (advanced mode) — PASS, <30s
- Investigations: panel-local analyst login → list → detail → SOC handoff (incident `inc-04dbccb7afa1` created end-to-end in M69)
- All 16 panels open; RBAC gates intact (401/403 boundaries verified at API level)
- axe-core: 0 violations all panels (M72); 0 console errors
- UI faithfully renders backend fields incl. `engine_status` unavailable reasons ("No text input was submitted" etc.)

No regressions found in M73; no web code changed this milestone.
