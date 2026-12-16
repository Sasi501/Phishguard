# M70 — Panel Redesign Status

## Redesigned / materially upgraded this milestone

| Panel | Change |
|---|---|
| **Threat Hunting** | Was unstyled (`hunt-*` had no CSS). Now: styled form/labels, filter rows as chips, results/pivot/saved-search cards, leg-status pills, pager, table styling — all via rewritten `SocPanel.css`. |
| **Early Warning** | Same unstyled fix + `.table-scroll` wrapper on candidates table. |
| **Compliance & Audit** | Same unstyled fix — tabs, posture grid, activity/controls/exports tables now styled; retention/export actions themed. |
| **SOC Incidents** | `SocPanel.css` rewritten (55→300 lines): header/role pill, tabs, stat cards, severity/state badges, tables with hover, detail grid, timeline/notes/evidence lists, create-incident form, report `<pre>`. Table-scroll wrappers added. |
| **Threat Intelligence** | Feed-health table → `DataTable` (sortable, paginated); controls → `pg-input`/`pg-btn`. |
| **Email Intelligence** | Controls → `pg-input`/`pg-btn--primary`; small-viewport layout fixes (grid→1col, file input `min-width:0`, section table scroll). |
| **App shell** | Mutually exclusive panels; Command Center closes all panels; `.app-main > *` width clamp. |
| **Campaigns / Relation Graph / Deep Scan(PhaseII) / Model Eval / Registry** | Small-viewport CSS fixes (column collapse, input `min-width:0`, grid→1col). |

## Verified adequate (no rewrite needed)
`HeroDashboard`, `ScannerPanel` + result components, `ScanAnalytics`,
`SettingsPanel`, `GlobalDashboard` (M69), `InvestigationsPanel` (M69),
`GraphPanel`, `ModelRegistryPanel`, `ModelEvaluationCenter`, `HITLLabelingPanel`,
`XAIPanel` — already structured with headers, states and themed CSS.

## Not done (documented)
- `HITLLabelingPanel` (696 lines) and `XAIPanel` (744 lines): themed but
  internals remain legacy density; no structural rewrite this milestone.
- `DataTable` adopted in 2 panels (Investigations, Intel feeds); SOC incident
  tables kept as styled `soc-table` (row-click + badges already fit).
- No command palette (would need a real action registry — deferred).
- Copy-to-clipboard indicator buttons not added (no existing control to extend).
