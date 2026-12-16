# M72 Global UI Consistency Audit

## Method
Static audit of all 40 component files: counted raw `<button>`/`<input>` vs `pg-btn`/`pg-input` usage, `<table>` vs `DataTable`, plus targeted CSS checks for divergent control styling.

## Findings
- **Buttons**: zero bare `<button>` without a className. All panels style controls via `pg-btn` or panel-scoped classes (`soc-*`, `hunt-*` in shared `SocPanel.css`, `hitl-*`, `intel-*`, `graph-*`). The one real divergence found — `IntelPanel.css` overriding `.pg-btn--primary` colors — was fixed in M72 (see accessibility_results.md).
- **Inputs**: panel inputs consistently use `pg-input`/`pg-select` or panel classes; M70 added `.pg-input` styling globally.
- **Tables**: mixed by design (documented in `datatable_adoption.md` M71) — `DataTable` where sorting/filtering/pagination help; semantic `.pg-table` elsewhere. All have keyboard access post-M71.
- **Headers**: panels use `aria-labelledby` section headers; footer heading hierarchy fixed in M72.
- **States**: loading (`.pg-skeleton`/`aria-busy`), empty (`.pg-empty`), error (`ErrorBanner`/inline) patterns consistent across panels audited.
- **Severity/status**: badge classes (`pg-badge`, `graph-badge`, threat badges) consistent; no color-only status indicators found in audited markup.

## Fixes applied this milestone
1. `ParticleBackground` canvas → `aria-hidden`.
2. `Footer` heading levels corrected (brand → p, columns → h2).
3. `IntelPanel.css` button override aligned to tokens.
4. `GraphPanel` live region + truncation notice + copy controls.

## No-change decisions
No wholesale class renames — panel-scoped styles already render consistently within the M68 token system; churn risk outweighed cosmetic gain.
