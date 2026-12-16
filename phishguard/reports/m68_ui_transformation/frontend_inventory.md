# M68 — Frontend Inventory

SPA, no router: `App.tsx` holds 16 boolean panel toggles; panels render
additively inside `<main>`. HeroDashboard is the default view.

## Screens/panels (all preserved)

| Area | Components |
|---|---|
| Command/scanner | HeroDashboard, ScannerPanel, ThreatMeter, RiskAssessmentCard, BasicDetectionSummary, URLAnatomy, XAIPanel, EngineSignalCard, EvidenceMatrix, VisualIntelPanel, ScanHistory, EngineStatus, ErrorBanner |
| Detection/intel | EmailPanel, IntelPanel, EarlyWarnPanel |
| Operations | InvestigationsPanel, SocPanel (incl. OrchestrationPanel, copilot), HuntPanel, CampaignPanel, GraphPanel, PhaseIIPanel (deep scan), ScanAnalytics |
| Governance/models | CompliancePanel, ModelEvaluationCenter, ModelRegistryPanel, HITLLabelingPanel, SettingsPanel, Footer |
| Global | GlobalDashboard (threat dashboard, intel fusion, attack surface sections), ParticleBackground |

Also: i18n (en/ta/hi/fr), hooks/useAnalysis, types/api, 3 util/test files.
