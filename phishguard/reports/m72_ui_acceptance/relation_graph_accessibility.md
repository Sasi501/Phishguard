# M72 Relation Graph Accessibility

## Correction to M71 limitation
M71 reported the graph as "canvas/SVG, pointer-first" — **incorrect**. `GraphPanel.tsx` is a semantic list-based relationship view (`<ul>` of `src → dst` edges grouped by relationship type). No graph canvas exists. The panel was already largely accessible.

## Improvements applied
- `aria-live="polite"` on the results region — screen readers announce investigation/campaign results.
- **Truncation honesty**: edges were silently capped at 25 per group; now renders "… N more {rel} relationships not shown".
- `CopyButton` on both endpoint entity values (real clipboard + `aria-label` per node).

## Accessibility posture (verified)
- Inputs have `aria-label`; Enter submits both investigation and campaign lookups.
- Results are semantic headings (`h3` per relationship group) + lists — fully keyboard/screen-reader traversable.
- Confidence badges are text (`observed`/`heuristic`/`weak_candidate`), not color-only.
- No zoom/pan controls needed — there is no canvas to zoom; the "graph" is the list itself.

## Remaining gap
- No visual node-link diagram exists; if a true graph viz is desired later it must ship with this list as its accessible equivalent (which it now effectively is).
