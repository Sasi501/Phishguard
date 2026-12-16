# M68 — Workflow Usability Assessment

| Workflow | Clicks | Assessment |
|---|---|---|
| Staff opens app → understands dashboard | 0 | HeroDashboard + live stats; sidebar self-explanatory groups |
| Scan suspicious URL | 1 (START NEW SCAN) → paste → submit | unchanged flow, now on clean surface |
| Understand verdict/evidence | scroll results | basic/advanced toggle preserved in sidebar footer |
| Analyst opens investigation | 1 nav click | Investigations group-visible; sign-in gate preserved |
| Review incident | 1 nav click | SOC Incidents; orchestration/copilot inside SocPanel unchanged |
| Search threat intel | 1 nav click | Threat Intelligence + Global Dashboard sections |
| Campaign relationships | 1 nav click | Campaigns + Relation Graph separate entries |
| AI Copilot | inside SOC panel | unchanged, read-only advisory preserved |
| Admin compliance/audit | 1 nav click | Compliance & Audit; RBAC gate verified live |

## Improvements delivered

- 15-button horizontal toolbar → 4 labeled groups (biggest IA win)
- Consistent surfaces/typography/borders across all panels
- Status health always visible in sidebar footer
- Collapse for dense analyst screens

## Remaining friction (documented)

- Panels stack additively — no dedicated page-per-section routing;
  closing requires toggling same item again (existing behavior kept)
- No global search / breadcrumbs / notification center (would need
  backend endpoints — not fabricated)
