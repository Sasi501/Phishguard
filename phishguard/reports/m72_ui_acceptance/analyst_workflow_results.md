# M72 Analyst Workflow Results (live, real backend)

Playwright-driven end-to-end run (`backend/qa_m72_workflow.py` + `qa_m72_scan.py`), analyst `qa_analyst_m69`, 1920×1080.

## Workflow steps
| Step | Result | Notes |
|---|---|---|
| Command Center renders | PASS | hero + stats, real `/api/stats/` data |
| Start New Scan → submit URL | PASS | `input[type=url]` + `scanner-panel__submit` |
| Scan result appears | PASS | `.risk-card` in <30s (API itself: 0.85s for example.com) |
| XAI panel (advanced mode) | PASS | renders after switching Basic→Advanced toggle |
| Investigations: sign-in → list → row → detail | PASS | panel-local auth, DataTable row select, detail pane |
| SOC Incidents panel | PASS | renders with incident data |
| Threat Hunting panel | PASS | renders |
| HITL Review panel | PASS | renders (admin-key gated content) |
| Campaigns panel | PASS | renders |

## Usability observations (documented, not "fixed")
- **View-mode gate**: XAI/explainability only visible in Advanced mode — a new user in Basic sees `BasicDetectionSummary` and must discover the toggle. Acceptable by design; documented.
- **Scan submit is a real `<form>`** — Enter in the URL field submits natively. Good.
- **No unnecessary clicks found** in the core path; panel switching is single-click sidebar.
- **Workflow interruption**: none blocking. Investigation→SOC handoff verified in M69/M70 (incident `inc-04dbccb7afa1`).

## Instrumentation note
An earlier run reported `scan_result: false` — root cause was **test-selector error** (`button:has-text("Scan")` matched the "Deep Scan" nav item), not an app defect. Corrected selector `.scanner-panel__submit` passes. This is recorded to avoid future false alarms.
