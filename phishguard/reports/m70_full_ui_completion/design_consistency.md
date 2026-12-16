# M70 — Design Consistency

## What was inconsistent → what was done

| Issue | Resolution |
|---|---|
| 3 panels with zero CSS for their classes | `SocPanel.css` expanded into shared ops stylesheet (soc-*, hunt-*) |
| Raw `<button>`/`<input>` scattered | `pg-btn`, `pg-btn--primary`, `pg-input` adopted in IntelPanel, EmailPanel; shared ops CSS styles the rest uniformly |
| Tables with no scroll on mobile | `.table-scroll` wrapper + `overflow-x:auto` on `.hunt-results`/`.hunt-pivot`; `min-width` guards |
| Panels stacking | Mutual exclusivity in `App.tsx` |
| Flex-item overflow at 390px | `.app-main > * { max-width:100%; min-width:0 }` |
| Badge semantics | `soc-sev--{critical,high,medium,low}`, `soc-state--*`, `soc-badge`, `hunt-leg--{ok,bad}` — colour + text label always paired |

## Shared primitives now in use
`pg-card`/`glass-card`, `pg-page-header` (Investigations, dashboards),
`pg-stat` strips, `pg-badge`, `pg-btn`, `pg-input`, `pg-table`/`dt` (DataTable),
`pg-empty`, `pg-skeleton`, `table-scroll`, `soc-*`/`hunt-*` ops classes.

## Remaining inconsistency (honest)
- `email-panel__badge`, `intel-badge`, `graph-badge`, `campaign-panel__badge`,
  `phase2-badge`, `model-evaluation__*` remain panel-scoped badge systems —
  visually consistent via theme vars but not unified into `pg-badge`.
- Some panels use eyebrow+H2 headers, others `pg-page-header` — cosmetic.
- `HITLLabelingPanel`/`XAIPanel` are dense legacy layouts (themed, not rebuilt).
