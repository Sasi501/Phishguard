# M69 — Responsive QA

Method: live DOM measurement in the IDE browser preview (~511px effective
viewport — the narrowest practical width available in this environment) plus
CSS media-query audit. Pixel screenshots unavailable (see interaction_qa.md).

## Measured
- `documentElement.scrollWidth` 501 vs `innerWidth` 511 → **no horizontal
  overflow** on the Global Dashboard view at ~511px. PASS
- Sidebar auto-collapses to 64px icon rail below the M68 breakpoint; nav items
  retain `title` tooltips and now `aria-label`s.

## CSS-verified breakpoints
- `.inv-stats` → 1 column < 720px.
- `.inv-layout` master–detail → single column < 1100px (detail stacks below list).
- `.inv-url-row`/`.inv-file-row` are flex rows; inputs have `min-width:0`-safe
  flex sizing; file input truncates.
- `.dt__scroll` wraps the table in `overflow-x:auto` → tables scroll inside
  their container rather than pushing page width (usable at 390px).
- `.inv-detail` is `position:sticky` only in the two-column layout; harmless
  when stacked.
- `.dash-kpis` uses `auto-fit minmax(170px,1fr)` → wraps to 1–2 cols on mobile.
- `.inv-meta` uses `auto-fill minmax(180px,1fr)` → reflows.

## Not visually verified
1920/1440/1366/1024/768/390 exact widths were not each rendered — the preview
viewport is fixed. CSS rules were audited for each range; only ~511px was
measured live. Claim limited accordingly.
