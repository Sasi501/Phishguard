# M55 — Frontend Tests & Layout Verification

## Automated coverage

Backend aggregation is covered by `tests/test_dashboard.py` (8 tests):
section correctness, tenant isolation (orgA vs orgB), range filtering
(24h vs 30d incl. exclusion of out-of-window docs), infra change-event
counting, geography inferred-labelling, provenance block, empty-store
graceful degradation, export hash integrity, export tenant scoping.

## Manual/structural verification performed

| Requirement | Verification |
|---|---|
| Loading state | `loading` flag → "Loading…" text; export + range buttons not gated but fetch guarded |
| Empty state | Per-section `dash-empty` ("No data in range.") when count maps/lists are empty; whole-panel "No data loaded." fallback |
| Unavailable state | `available:false` sections render "Unavailable — {reason}"; feeds failure path tested at backend level |
| Error state | `soc-error` banner on fetch failure; data cleared to avoid stale display |
| Auth states | Login gate when no token; 401 → token cleared → gate returns |
| Responsive | `dash-grid` uses `auto-fit minmax(320px,1fr)`; `@media (max-width:640px)` collapses to single column, header stacks, bar labels shrink. No fixed-width layouts; volume chart uses `flex:1` columns |
| Real data only | Every widget binds to overview fields; grep-verified no hardcoded metrics in `GlobalDashboard.tsx` |
| Drill-down | incident_id / candidate_id / campaign_id surfaced in lists; analysts pivot via Hunt/SOC/Early Warn panels |
| Export | Downloads canonical JSON incl. sha256 — verified hash recomputation in tests |

## Build verification

- `npx tsc --noEmit` — clean
- Backend `import main` — clean
- Full pytest regression — see regression_results (in final report)

## Not covered (honest gaps)

- No browser-level E2E (Playwright/Cypress) in repo — responsive layout
  verified structurally via CSS, not pixel-tested.
- No visual regression snapshots.
- Feed-health section depends on live TI telemetry; in dev without
  feeds it correctly shows `unavailable`/`never_synced` states.
