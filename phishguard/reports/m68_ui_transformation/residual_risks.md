# M68 — Residual Risks & Known Limitations

1. **Per-panel deep redesign incomplete** — panels inherit new tokens
   but their internal layouts/tables/charts were not individually
   reworked. Verdict reflects shell+system, not pixel-perfect panels.
2. **No light theme** — dark-only by design choice.
3. **No client-side routing** — panels still toggle-additive; a future
   milestone could introduce real routes for shareable URLs.
4. **No global search/notifications/breadcrumbs** — need backend
   support; not fabricated.
5. **Visual QA depth** — DOM/computed-style verified; pixel-level and
   mobile-rendered inspection limited (no screenshot capability).
6. **Panel CSS drift** — ~30 panel stylesheets still contain legacy
   var references; they work via aliases but a future pass could
   migrate them to semantic `--pg-*` tokens.
7. **Collapse state not persisted** — resets on reload (acceptable).
8. **Orbitron removed** — any panel hardcoding it falls back to
   system fonts (ComingSoonModal/Footer references remain, harmless).
