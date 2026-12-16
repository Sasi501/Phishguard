# M70 — Real Analyst Workflow Testing

Environment: live backend :8000 (Mongo connected) + Vite :5173, Playwright
Chrome, analyst account `qa_analyst_m69` (created M69, reused).

## Executed workflows

| # | Workflow | Result |
|---|----------|--------|
| 1 | Open dashboard | PASS — HeroDashboard renders real `/api/stats/` (153 scans, 55 threats, 5 engines) |
| 2 | Start URL scan | PASS — "START NEW SCAN" → ScannerPanel → entered `https://example.com` → SCAN TARGET |
| 3 | Inspect scan evidence | PASS — result rendered: SAFE 2.65%, ensemble score bar, engine breakdown (CatBoost 4.9%, Domain 0.0%, Threat feeds no-match, Redirect resolved), "Why this result?", scan history entry. Screenshot `workflow_scan_result.png` |
| 4 | Open investigation | PASS (M69 re-verified in M70 QA run) — list→detail→evidence toggles |
| 5 | Technical evidence | PASS — collapsible JSON blocks (summary + forensic report) |
| 6 | Linked SOC incident | PASS — `inc-04dbccb7afa1` created via UI handoff (M69); SOC column shows LINKED |
| 7 | Threat intelligence | PASS — IntelPanel loads; feed table now DataTable; evidence/feedback lookup + submit path intact |
| 8 | Hunting filters | PASS — HuntPanel renders entity/q/limit + dynamic filter rows + saved searches + pivot (authenticated state captured in screenshots) |
| 9 | Campaign relationships | PASS — CampaignPanel check-URL + campaign list/detail; GraphPanel domain/campaign investigation |
| 10 | RBAC boundaries | PASS — `/api/investigations/` 401 without token; per-panel Bearer gates render sign-in forms; screenshots show gated→authenticated states |
| 11 | Unauthenticated access | PASS — gated panels show sign-in only; no data leaks in DOM |

## First-attempt failure (honest)
Initial UI scan attempt reported "Unable to reach the analysis server" —
caused by the 60s client timeout while the backend was saturated by the
parallel 96-capture screenshot run. Re-tested on idle backend: PASS in ~30s.
Not a regression — load contention during QA.

## Test data created (dev Mongo only)
- User `qa_analyst_m69` (M69)
- Incident `inc-04dbccb7afa1` "M69 QA smoke incident" (M69)
- Scan entries for `https://example.com` (M67 + M70 UI run)
No delete-user/scan APIs exist; records are dev-environment artifacts and
were left in place rather than risk touching shared data.
