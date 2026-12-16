# M69 — Frontend Audit

## Inventory
~52 component files under `frontend/src/components/`. Largest by line count:
`XAIPanel` 744, `HITLLabelingPanel` 696, `SocPanel` 589, `GlobalDashboard` 392,
`EmailPanel` 333, `InvestigationsPanel` 317, `HuntPanel` 295, `CompliancePanel` 273,
`ModelRegistryPanel` 270.

## Operational ranking (post-M68 shell)
1. **Command Center** (`HeroDashboard`) — landing screen, `/api/stats/` real data.
2. **Investigations** — unified intake (url/email/document/qr), own Bearer auth,
   list→detail, SOC handoff. Highest analyst value.
3. **Global Dashboard / SOC** (`GlobalDashboard` + `SocPanel`) — `/api/dashboard/overview/`,
   own auth gate, tabs (overview/list/detail), incident queue.
4. **Deep Scan / scan results** — verdict, evidence, engines.
5. **Threat Intel / Hunting / Campaigns / Fusion / Attack Surface / Early Warn**.
6. Governance: Compliance, HITL, Model Registry/Eval, XAI, Orchestration, Settings.

## Findings
- Panels inherited M68 theme via legacy CSS var remap but kept prototype-grade
  internals: raw `<table>`s, no sorting/pagination, inline styles, minimal empty
  states, inconsistent headers.
- `InvestigationsPanel` had a bespoke `api()` fetch + inline auth — duplicated
  pattern also present in `SocPanel`/`GlobalDashboard` (kept: contract requires
  per-panel Bearer tokens; not consolidated to avoid breaking RBAC).
- No reusable data-table primitive existed — every panel rolled its own.
- `NavigationBar` collapsed rail items lacked `aria-label` (fixed this milestone).
- No fabricated data found in audited panels; all metrics trace to real endpoints.

## Redesign priority executed
P0: reusable `DataTable` + `InvestigationsPanel` workspace rewrite,
`GlobalDashboard` KPI command strip, `NavigationBar` a11y fix.
P1 (documented, not rewritten): SocPanel internals (already tabbed/cards/filters),
scan-result panels, Hunt/Intel/Campaign panels — inherit theme, internals remain
legacy (see limitations.md).
