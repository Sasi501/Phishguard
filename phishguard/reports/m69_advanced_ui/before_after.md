# M69 — Before / After

## Investigations panel
- **Before**: bespoke fetch wrapper, plain stacked layout, unstyled table,
  no search/sort/pagination, detail below list, JSON dumped inline.
- **After**: page header + stat strip, kind-tab submission bar, `DataTable`
  (sort/filter/paginate/empty/skeleton), master–detail workspace with sticky
  evidence pane, progressive-disclosure JSON, SOC handoff card.

## Global Dashboard
- **Before**: jumped straight into sections; analyst had to scan cards for
  posture.
- **After**: 5-KPI command strip (detections, open incidents, campaigns,
  emerging threats, intel indicators) sourced from the same overview payload.

## Navigation (collapsed rail)
- **Before**: icon-only buttons with empty accessible names.
- **After**: `aria-label` on every collapsed item.

## Design system
- **Before**: no shared table/list primitive; each panel reinvented markup.
- **After**: `DataTable<T>` reusable across any panel (typed columns, sorting,
  filtering, pagination, states) — available for SocPanel/HuntPanel/Intel
  adoption in a follow-up.

Screenshots: not captured — the environment's screenshot payload is not
viewable by this model; QA evidence is DOM/a11y-tree based (see
interaction_qa.md). Before-state descriptions are from the pre-change source
(`git show HEAD:...InvestigationsPanel.tsx` lineage) and M68 audit.
