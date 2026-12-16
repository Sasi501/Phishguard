# M70 — Regression Tests

Run in `phishguard/frontend` after all changes:

| Check | Command | Result |
|---|---|---|
| TypeScript | `npx tsc -b` | clean, 0 errors |
| Production build | `npm run build` | ✓ built (~400ms; pre-existing chunk-size warning only) |
| Unit tests | `npm run test:status` | **9/9 pass** |
| Lint | `npm run lint` (oxlint) | 0 errors; 1 pre-existing warning (`URLAnatomy.tsx` fast-refresh, untouched) |

## Live contract checks
- `GET /api/health/` → ok, Mongo `connected`, all engines ready.
- Auth: `/api/login/`, `/api/register/` issue tokens; protected endpoints 401
  without Bearer (verified M69, unchanged).
- `/api/dashboard/overview/`, `/api/investigations/`, `/api/hunt/*`,
  `/api/earlywarn/*`, `/api/compliance/*`, `/api/phase2/campaigns/` — all
  consumed with unchanged request/response shapes.
- UI scan `POST /api/scan/` (multipart) → real ensemble result rendered.

## Behavior changes (intentional, documented)
- **Panel switching is now mutually exclusive** — previously all toggled
  panels stacked vertically. This is a UX correction, not a contract change:
  every panel still mounts/unmounts on the same nav props; `isXOpen` states
  and toggle semantics preserved (click open panel → others close; click
  again → closes).
- "Command Center" (logo/home) now also closes open panels.
- No backend files modified. No API contracts changed. No props removed —
  `NavigationBar` signature identical; `App.tsx` only re-routes the same
  callbacks through `togglePanel`.

## Regression assessment
No M70-attributable regression found. The only behavioral delta is the
intended panel-exclusivity fix.
