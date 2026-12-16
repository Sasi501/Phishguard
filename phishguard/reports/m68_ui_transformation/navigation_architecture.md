# M68 — Navigation Architecture

## Before

Top navbar (logo, view-mode toggle, health dot, settings) + horizontal
sub-toolbar of 15 unlabeled-icon buttons visible only in advanced mode.

## After — left sidebar (`NavigationBar.tsx` rewritten, same props)

Fixed 236px sidebar (`--pg-sidebar-w`), collapsible to 64px icon rail
(state internal to component; content offsets via `.pg-sidebar ~`
sibling selectors — no App.tsx changes needed).

```
OVERVIEW
  Command Center      → onHomeClick (HeroDashboard)
  Global Dashboard    → isDashboardOpen
DETECTION & INTELLIGENCE
  Email Intelligence  → isEmailOpen
  Threat Intelligence → isIntelOpen
  Early Warning       → isEarlyWarnOpen
SECURITY OPERATIONS
  Investigations      → isInvestigationsOpen
  SOC Incidents       → isSocOpen
  Threat Hunting      → isHuntOpen
  Campaigns           → isCampaignsOpen
  Relation Graph      → isGraphOpen
  Deep Scan           → isPhaseIIOpen
  Scan Analytics      → isAnalyticsOpen
MODELS & GOVERNANCE
  Model Evaluation    → isEvaluationOpen
  Registry (i18n)     → isRegistryOpen
  HITL Review (i18n)  → isHITLOpen
  Compliance & Audit  → isComplianceOpen
Footer: Basic|Advanced view-mode segmented control, core-status dot
(30s /api/health poll preserved), Settings button.
```

All 16 toggles preserved 1:1 — zero functionality removed. Panels
still render additively in `<main>`; active item highlighted.
Mobile (<900px): sidebar collapses to 64px icon rail automatically.
