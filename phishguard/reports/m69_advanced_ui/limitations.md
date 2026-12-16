# M69 — Limitations (honest)

1. **No pixel screenshots.** The IDE browser preview returns images the model
   cannot view; all visual QA is DOM/accessibility-tree/computed-layout based.
   "Visual QA" here means structural + behavioral verification, not pixel
   inspection. A human should do a screenshot pass.
2. **Partial panel coverage.** Deep redesigns landed on Investigations +
   Global Dashboard KPI strip + DataTable primitive + nav a11y. Remaining
   ~20 panels (SocPanel internals, HeroDashboard scan flow, Email/QR/Doc,
   Hunt, Intel, Campaigns, Fusion, Attack Surface, Early Warn, Compliance,
   HITL, XAI, Model Registry/Eval, Orchestration, Settings) keep legacy
   internals on the M68 theme. `DataTable` is ready for incremental adoption.
3. **Viewport coverage.** Only ~511px was measured live (no overflow). Other
   required widths (1920→360) are covered by audited CSS breakpoints, not
   rendered verification.
4. **Client-side table limits.** `DataTable` filters/sorts the loaded page
   (≤100 investigations fetched); no server-side sort/pagination added —
   would require backend changes (out of scope).
5. **Per-panel auth duplication retained.** Investigations, SOC and Global
   Dashboard each hold their own Bearer token + login form. Consolidating
   into shared auth context was deliberately avoided to protect RBAC
   contracts; flagged as future work.
6. **Test data created.** QA analyst `qa_analyst_m69` registered in dev Mongo;
   SOC incident `inc-04dbccb7afa1` ("M69 QA smoke incident") linked to
   `inv-b20c4f9a95d7`. Dev-environment artifacts only.
7. **Untouched pre-existing issues.** `URLAnatomy.tsx` oxlint warning,
   >200kB bundle chunk warning — both pre-date M69.
