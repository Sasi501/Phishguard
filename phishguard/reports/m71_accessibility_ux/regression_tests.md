# M71 Regression Tests

| Check | Command | Result |
|---|---|---|
| TypeScript | `npx tsc -b` | clean, 0 errors |
| Production build | `npm run build` (vite) | ✓ built |
| Unit tests | `node --experimental-strip-types --test` | 9/9 pass |
| Lint | `npm run lint` (oxlint) | 0 errors; 1 pre-existing fast-refresh warning in `URLAnatomy.tsx` (not introduced by M71) |
| Keyboard: tab order | Playwright traversal | logical order, no positive tabindex |
| Keyboard: DataTable sort | Playwright Enter on sort button | `aria-sort` toggles correctly |
| Keyboard: row activation | Playwright Enter on `tr[tabindex]` | row selects, detail opens |
| RBAC boundary | panel sign-in gates | unchanged; unauthenticated panels still gate |
| API contracts | zero backend edits this milestone | preserved by construction |
| Responsive | M70 `layout_metrics.jsonl` corpus + M71 contact sheets | 96/96 zero-overflow baseline unchanged; new components use existing `.pg-*`/`.dt` classes inside `.table-scroll`/`max-width:100%` guards |

## Workflow re-verification
- Investigations sign-in → list → row select → detail pane: PASS (Playwright).
- HITL panel loads with admin key flow intact (code-verified; no pending samples in dev DB to click through).
- XAI panel renders only from real scan results — no mock path introduced.
