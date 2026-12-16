# M69 — Regression Tests

All run in `phishguard/frontend` after the changes:

| Check | Command | Result |
|---|---|---|
| TypeScript | `npx tsc -b` | clean, 0 errors |
| Production build | `npm run build` | ✓ built (460ms; pre-existing >200kB chunk warning only) |
| Lint | `npm run lint` (oxlint) | 0 errors; 1 pre-existing warning in `URLAnatomy.tsx` (untouched) |
| Frontend unit tests | `npm run test:status` | **9/9 pass** |

## Live API / contract checks
- `GET /api/health/` → ok, persistence `connected` (Mongo, auto mode), all 7
  engines ready. Backend restarted this session on :8000.
- `POST /api/register/` + `/api/login/` → signed token issued (qa_analyst_m69).
- `GET /api/investigations/?limit=` → 200 with Bearer token; **401 without**
  (auth boundary intact).
- `GET /api/investigations/{id}/` → detail payload consumed unchanged.
- `POST /api/investigations/{id}/incident/` → `inc-04dbccb7afa1` created and
  persisted; investigation now shows `soc_incident_id` — **shared persistence
  across Investigations ↔ SOC verified end-to-end**.
- `GET /api/dashboard/overview/` → KPI strip rendered real aggregate values.

## Regression assessment
- No backend files modified. No API contracts changed. No props/interfaces
  removed — `DataTable` is additive; `InvestigationsPanel` keeps the same
  endpoints and payload shapes as before.
- `App.tsx`, `NavigationBar` props contract, and all other panels untouched
  except the `aria-label` addition.
- No M69-attributable regression found.
