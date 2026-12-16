# M69 — Design System Additions

Built on the M68 token layer (`index.css`, `theme.ts`). No new palette.

## New reusable components
- **`DataTable<T>`** (`components/DataTable.tsx` + `.css`) — generic typed table:
  sortable columns (`aria-sort`, keyboard-focusable sort buttons), client-side
  filter with clear button, row count, pagination (Prev/Next + page info),
  skeleton loading, empty state, clickable/selected rows, `toolbar` slot,
  horizontal scroll container for narrow viewports. All controls functional.
- **Panel CSS conventions** (`InvestigationsPanel.css`): `.inv-*` BEM classes
  mapped to `--pg-*` tokens; stat strips reuse `.pg-stat`; badges reuse
  `.pg-badge--{danger,warning,safe,info}`.

## Interaction patterns introduced
- Master–detail workspace: list left (1.15fr), sticky detail pane right (1fr),
  collapses to single column < 1100px.
- Submission-type pill tabs (`role=tablist`, `aria-selected`).
- Progressive disclosure: `<details>`-style evidence toggles
  (`aria-expanded`, monospace `<pre>` bodies, max-height scroll).
- Risk presentation never colour-only: badge text carries level + score %.

## Accessibility fixes
- Collapsed sidebar nav items now expose `aria-label` (were icon-only with
  empty accessible names).
- DataTable rows are `tabIndex=0`, Enter activates `onRowClick`.
- Sort buttons are real `<button>`s with `aria-sort` on `<th>`.

## Tokens reused (no additions needed)
`--pg-bg-app/surface/surface-2`, `--pg-border(-subtle/-strong)`, `--pg-accent(-soft)`,
`--pg-danger/-warning`, `--pg-radius-*`, `--pg-space-*`, `--font-mono`.
