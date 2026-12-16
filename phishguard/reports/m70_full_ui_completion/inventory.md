# M70 — Full Frontend Inventory

## Screen count (verified in `App.tsx` + `NavigationBar.tsx`)

**17 routed panels** + shared sub-components:

| # | Panel | Component | Auth | State after M70 |
|---|-------|-----------|------|-----------------|
| 1 | Command Center | `HeroDashboard` | none | themed (M68); stats real via `/api/stats/` |
| 2 | Global Dashboard | `GlobalDashboard` | analyst Bearer | M69 KPI strip + sections |
| 3 | URL/Deep Scan | `ScannerPanel` + results stack (`BasicDetectionSummary`, `EngineSignalCard`, `EvidenceMatrix`, `RiskAssessmentCard`, `ThreatMeter`, `URLAnatomy`, `RedirectAnalysis`, `VisualIntelPanel`, `XAIPanel`) | none | themed; scan flow verified live |
| 4 | Email Intelligence | `EmailPanel` | none (public analyze) | controls → pg primitives; small-viewport fixes |
| 5 | Threat Intelligence | `IntelPanel` | lazy analyst token | **DataTable adopted** for feed health; pg inputs |
| 6 | Early Warning | `EarlyWarnPanel` | analyst Bearer | **was unstyled** → shared SOC CSS + table scroll |
| 7 | Investigations | `InvestigationsPanel` | analyst Bearer | M69 rewrite (DataTable workspace) |
| 8 | SOC Incidents | `SocPanel` | analyst Bearer | shared CSS overhaul; table-scroll wrappers |
| 9 | Threat Hunting | `HuntPanel` | analyst Bearer | **was unstyled** → shared SOC CSS |
| 10 | Campaigns | `CampaignPanel` | none | CSS small-viewport fixes |
| 11 | Relation Graph | `GraphPanel` | none | inherits theme; edge groups + confidence badges |
| 12 | Scan Analytics | `ScanAnalytics` | none | already structured (session analytics) |
| 13 | Model Evaluation | `ModelEvaluationCenter` | none | small-viewport fix |
| 14 | Registry | `ModelRegistryPanel` | admin key (in-panel) | small-viewport fix |
| 15 | HITL Review | `HITLLabelingPanel` (696 ln) | analyst | themed; large legacy file, CSS inherited |
| 16 | Compliance & Audit | `CompliancePanel` | analyst Bearer | **was unstyled** → shared SOC CSS |
| 17 | Settings | `SettingsPanel` | none | already i18n + reduced-motion + Esc-close |

Plus: `PhaseIIPanel` (Deep Scan tab content), `EngineStatus`, `Footer`,
`NavigationBar`, `ParticleBackground`, `Modal`, `ComingSoonModal`,
`ScanHistory`, `ThreatBadge`, `EnginePanel` — sub-components, not routes.

## Key structural findings
- **`hunt-*` classes used by Hunt/EarlyWarn/Compliance had ZERO CSS rules** —
  three analyst panels rendered effectively unstyled. Fixed via SocPanel.css.
- **Panels were independent toggles that stacked vertically** — opening
  "SOC Incidents" then "Threat Hunting" rendered both. Fixed: mutually
  exclusive panel switching in `App.tsx`; "Command Center" closes all panels.
- `.app-main` is `display:flex; align-items:center` — flex items sized to
  fit-content could exceed viewport; fixed with `max-width:100%; min-width:0`.
