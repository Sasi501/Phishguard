# M70 — Responsive QA

## Method
Playwright-driven real Chrome at all 6 required viewports × 16 panels.
Per capture, recorded `innerWidth`, `documentElement.scrollWidth`,
`overflowX` flag, and up to 5 elements extending past the viewport
(`shots/layout_metrics.jsonl` — machine-readable evidence).

## Results
| Viewport | Panels captured | Page overflow |
|---|---|---|
| 1920×1080 | 16/16 | 0 |
| 1440×900 | 16/16 | 0 |
| 1366×768 | 16/16 | 0 |
| 1024×768 | 16/16 | 0 |
| 768×1024 | 16/16 | 0 |
| 390×844 | 16/16 | **0 (after fixes)** |

## Defects found & fixed during QA (pass 1 → pass 2)
1. **Panel stacking** — all panels accumulated in DOM; at 390px the union of
   wide content produced scrollWidth 525. → Mutual exclusivity in App.tsx.
2. **`.app-main` flex `align-items:center`** let fit-content panels exceed
   the column. → `.app-main > * { max-width:100%; min-width:0 }`.
3. **Unstyled `hunt-*`/`soc-*` tables** overflowed. → shared CSS +
   `.table-scroll` wrappers (SocPanel ×2, EarlyWarn ×1) + `overflow-x:auto`
   on `.hunt-results`/`.hunt-pivot`.
4. **Email file input** intrinsic width. → `min-width:0; width:100%` <560px.
5. **`pg-badge` white-space:nowrap** on DNS label. → class removed.
6. **Registry admin-key input / Model-eval status pill** → mobile rules.
7. **Email grid `minmax(320px,1fr)`** overflowed ~300px columns. → 1-col <560px.

## Verified responsive behaviors
- Sidebar auto-collapses to 64px icon rail <900px; items keep `aria-label`+`title`.
- `.inv-layout` master–detail → single column <1100px.
- `.dash-kpis`, `.soc-cards`, `.inv-stats`, `.inv-meta` use auto-fit grids.
- Tables scroll inside `.table-scroll`/`.hunt-results` rather than page.

## Caveat
Metrics prove no document-level horizontal overflow; they do not prove
visual polish (pixel inspection unavailable — see screenshot_index.md).
