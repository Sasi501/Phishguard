# M69 — Redesigned Panels

## 1. Investigations workspace (`InvestigationsPanel.tsx` — rewritten, 435 lines)
Before: plain list + detail, inline-styled, no sorting/search/pagination.
After:
- Page header + sign-out; 3-stat strip (Total / High risk / SOC linked) computed
  from the loaded page of real records.
- Submission bar with kind pills (URL·Email·Document·QR), mono URL input,
  file picker with per-kind `accept`, Enter-to-submit, busy/disabled states.
- `DataTable` list: sortable Risk/Type/Target/Client/Status/Created, text filter,
  pagination (15/page), SOC-linked badge column, row→detail, selected-row state.
- Detail pane: risk badge + score, meta grid (id/client/status/created/modality
  ref), subject/sender, analyst narrative, Top reasons, Risk factors,
  Classified URLs, collapsible "Full summary (technical)" and "Forensic report"
  JSON, SOC handoff (create/link incident or show linked id).
- Auth gate preserved: `/api/login/` Bearer token, 401 → re-auth.

Verified live: sign-in → list shows `inv-b20c4f9a95d7` (safe 2.65%) → detail →
created SOC incident `inc-04dbccb7afa1` → list/detail reflect "LINKED".

## 2. Global Dashboard (`GlobalDashboard.tsx`)
Added a 5-KPI command strip above existing sections, all from
`/api/dashboard/overview/` real payload: Detections (range), Open incidents
(+in-range), Campaigns (+observations), Emerging threats, Intel indicators.
Zero backend/contract changes; existing sections untouched.

Verified live: KPIs rendered real values (1 detection 7d, 1 open incident,
5 campaigns, 0 emerging, 0 intel indicators).

## 3. NavigationBar
Collapsed-rail items got `aria-label` (accessibility fix only).

## Not redesigned (documented limitation)
SocPanel internals (already structured: tabs/cards/filters/timeline — retheme
only), HeroDashboard scan flow, EmailPanel, HuntPanel, CompliancePanel,
XAIPanel, HITLLabelingPanel, ModelRegistry/Eval, RelationGraph, DeepScan,
ScanAnalytics, Settings. They inherit the M68 theme; internals remain legacy.
See limitations.md.
