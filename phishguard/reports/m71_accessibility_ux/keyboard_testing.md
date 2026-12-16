# M71 Keyboard Testing

Method: Playwright-driven Tab/Enter traversal against the live app (backend :8000, frontend :5173), analyst account `qa_analyst_m69`.

## Verified live
- **Tab order**: sidebar nav items → view-mode toggles → Settings → hero CTA → panel controls. Logical DOM order, no positive `tabindex` anywhere (grepped: none).
- **DataTable sorting**: header cells contain real `<button class="dt__sort-btn">` — focusable, Enter/Space activates `toggleSort`; `aria-sort` updates (`ascending`/`descending`).
- **Clickable rows**: `tbody tr[tabindex]` receives focus; Enter triggers `onRowClick` (verified: row gains `dt__row--selected`, detail pane opens in InvestigationsPanel).
- **HITL pending rows**: same pattern; Enter loads case evidence.
- **CopyButton**: native `<button>`, Enter/Space works, `aria-label` per instance.
- **Modal**: Escape closes, Tab trapped inside, focus restored to trigger (pre-existing, re-verified by code inspection).
- **Sign-in forms**: inputs have `aria-label` or placeholder+label association; Enter submits (HITL/Investigations password fields have `onKeyDown` Enter handlers).

## Not verified live
- Full-screen screen-reader traversal (no SR available in this environment).
- Keyboard operation inside Relation Graph canvas (SVG/canvas widget — pointer-first; noted as limitation).
