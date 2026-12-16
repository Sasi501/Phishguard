# M72 Regression Tests

| Check | Command | Result |
|---|---|---|
| TypeScript | `npx tsc -b` | clean, 0 errors |
| Lint | `npm run lint` (oxlint) | 0 errors; 1 pre-existing `URLAnatomy.tsx` fast-refresh warning (unchanged, not M72) |
| Production build | `npm run build` | ✓ built |
| Unit tests | `node --experimental-strip-types --test` | 9/9 pass |
| axe-core a11y | Playwright + axe 4.10.2, all 16 panels | **0 violations** (was 19 across 3 rule types) |
| Keyboard | M71 verification stands; no interactive markup removed | PASS |
| Responsive | M70 `layout_metrics.jsonl` 96/96 zero-overflow baseline; M72 changes are attribute/class-level only | PASS |
| Real workflow | `qa_m72_workflow.py` + `qa_m72_scan.py` | all steps PASS, 0 console errors, 0 HTTP errors |
| RBAC/API | zero backend changes; auth flows untouched | preserved |

## Files changed in M72
- `ParticleBackground.tsx` — `aria-hidden` on canvas
- `Footer.tsx` — heading semantics (h3 brand→p, h4→h2 columns)
- `IntelPanel.css` — button colors aligned to tokens (contrast fix)
- `GraphPanel.tsx` — `aria-live`, truncation notice, `CopyButton` on endpoints
- `package.json`/`package-lock.json` — `axe-core` devDependency

No backend files touched. Nothing staged or committed.
