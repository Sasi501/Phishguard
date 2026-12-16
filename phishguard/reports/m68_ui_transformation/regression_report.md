# M68 — Regression Report

| Check | Result |
|---|---|
| `npx tsc -b` | PASS (0 errors) |
| `npm run build` (tsc + vite) | PASS — 115 modules, 7.9s |
| `npm run test:status` | 9/9 pass |
| `npx oxlint` | 1 pre-existing warning (URLAnatomy export) — unchanged |
| API contracts | Untouched — zero frontend API changes |
| Auth/RBAC | Verified live: panels show sign-in gates; nav exposes same items as before |
| Backend | Zero changes; `/api/health/` + `/api/stats/` verified |
| i18n | `t()` keys preserved (registry/hitl/settings/status) |
| Functionality | All 16 panel toggles preserved 1:1; view-mode toggle preserved; health poll preserved |

## M68-attributable regressions: NONE found

The only intentional behavioral change: navigation moved from
top-bar+sub-toolbar to sidebar. All toggles, routes (panels), and
state logic identical.
