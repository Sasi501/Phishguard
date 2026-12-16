# M70 — Limitations

1. **No pixel-level visual inspection.** 104 real screenshots were captured
   via Playwright+Chrome, but this model cannot render image content.
   Visual QA = DOM/a11y inspection + programmatic layout metrics
   (96/96 zero-overflow). Screenshots are archived in `shots/` for human
   review — pixel polish (spacing feel, contrast, alignment aesthetics)
   remains unverified by machine.
2. **Panel rewrite depth varies.** Hunt/EarlyWarn/Compliance/SOC got a full
   shared-stylesheet transformation; Intel/Email got primitive adoption +
   mobile fixes; Campaign/Graph/PhaseII/ModelEval/Registry got targeted
   small-viewport CSS. `HITLLabelingPanel` (696 ln) and `XAIPanel` (744 ln)
   remain dense legacy layouts on the theme — not structurally rebuilt.
3. **DataTable adoption partial** — used in Investigations + Intel feeds.
   SOC/Hunt/Compliance tables use the styled `soc-table`/`hunt-table`
   (row-click, badges) rather than DataTable; converting them is future work.
4. **Client-side table limits** — DataTable filters the loaded page only;
   SOC incident list has no pagination (pre-existing backend contract).
5. **Per-panel auth duplication retained** — 6 panels hold independent
   Bearer tokens + login forms (contract-preserving decision from M69).
6. **A11y gaps** — clickable `<tr>` rows lack keyboard support; no
   screen-reader or full keyboard walkthrough; contrast not machine-verified.
7. **No command palette / copy-indicator controls** — deferred (no real
   backend action registry / existing controls to extend).
8. **Test data** — `qa_analyst_m69`, `inc-04dbccb7afa1`, example.com scan
   entries remain in dev Mongo (no safe delete APIs; documented, not removed).
9. **Scan latency under load** — UI scan hit the 60s client timeout while
   the 96-capture QA run saturated the backend; passed on idle backend.
   Worth noting for future concurrent QA.
10. **Pre-existing issues untouched** — `URLAnatomy.tsx` oxlint warning,
    >200kB bundle chunk warning.
