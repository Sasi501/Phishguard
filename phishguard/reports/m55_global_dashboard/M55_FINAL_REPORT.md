# M55 — Global Threat Intelligence Dashboard: Final Report

## Verdict: **PASS** — 1225 passed / 12 skipped / 0 failed

A unified, tenant-scoped intelligence overview aggregating **real stored
data only** — no mocked metrics anywhere in the pipeline.

## Delivered

### Backend — `dashboard_module/overview.py`

- `GET /api/dashboard/overview/?range=24h|7d|30d` — one-call aggregate:
  - **detections**: investigations by kind, risk distribution
    (score-banded, `scored_count` exposes coverage), avg risk,
    high-risk email count, bucketed volume series
  - **incidents**: in-range by state/severity + all-time open backlog +
    recent 5
  - **campaigns**: observations, distinct domains/campaigns, top-5
  - **emerging**: early-warning candidates by label + top-5 +
    "not verified threats" disclaimer
  - **infrastructure**: observations, distinct domains, change events
    (from `platform_events` `infra.changed`), collection status
  - **geography**: ASN-registration country counts — explicitly
    `inferred: true`, `observed_location_available: false`, with note
  - **feeds**: `feed_health()` freshness classes + index totals + caveat
- `GET /api/dashboard/export/` — same payload + SHA-256 over canonical
  JSON (tamper-evident, consistent with M52 exports)
- Tenant model: investigations/incidents org-filtered; campaign/infra/
  earlywarn/events shared-global (matches M51–M54 semantics)
- Every section reports `available:false`+reason on failure — never a
  fabricated zero; `provenance` block declares sources & scope

### Supporting change

`infra_signature()` now persists `asn_countries` (Team Cymru CC codes)
— additive; powers inferred-geography display. Observed vs inferred
geography is distinguished end-to-end.

### Frontend — `GlobalDashboard.tsx` + CSS + "Dashboard" nav toggle

- 6-section responsive grid (`auto-fit minmax(320px,1fr)`, mobile
  single-column @640px)
- Dependency-free visualizations: bar rows, volume column chart
- Range selector (24h/7d/30d), export-JSON button, generated-at/org
  header
- Loading / empty / unavailable / error / auth-expired states all
  handled per-section and globally
- Drill-down via surfaced IDs into Hunt/SOC/Early Warn panels

## Evidence

- **8 new tests** (`test_dashboard.py`): real-data correctness, tenant
  isolation both directions, range filtering, geo labelling, provenance,
  empty-store graceful, export hash verification
- **Perf**: ~5 ms overview / ~5 ms export on 2,450 in-memory docs;
  bounded queries (≤2000 docs/leg), indexes recommended in report
- `tsc --noEmit` clean; `import main` clean
- Full regression: **1225/12skip/0fail** (222 s)

## Honest gaps

- No observed-location data exists → no map; geography is inferred
  ASN-registration country only, labelled as such
- Counts are capped windowed samples (≤2000 docs/query) — at very large
  scale, exact totals would need `count_documents` aggregation
- No E2E/browser test harness in repo — responsive layout verified
  structurally
- Feed-health reflects in-memory telemetry; real freshness depends on
  configured feeds
- Dashboard is pull-based (range change/reload); M53 SSE available for
  live updates if desired

## Files

- `backend/dashboard_module/{__init__.py,overview.py}`
- `backend/main.py` — 2 endpoints (~line 2407)
- `backend/infra_module/changes.py` — `asn_countries` field
- `backend/tests/test_dashboard.py`
- `frontend/src/components/{GlobalDashboard.tsx,GlobalDashboard.css}`,
  `NavigationBar.tsx`, `App.tsx`
- `reports/m55_global_dashboard/` — all 7 deliverables

Nothing staged or committed; all prior milestone work preserved.
