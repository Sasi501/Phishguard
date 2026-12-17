/* ---------------------------------------------------------------------------
   Route table + navigation model for the PhishGuard web dashboard.
   Every entry maps a URL path to a page title used for breadcrumbs and
   document.title. Nav groups drive the sidebar.
   --------------------------------------------------------------------------- */

export type RouteMeta = {
  path: string
  title: string
  description?: string
}

export const ROUTES: RouteMeta[] = [
  { path: '/', title: 'Command Center', description: 'Security overview and quick scan' },
  { path: '/scan', title: 'URL Scanner', description: 'Scan a URL for phishing indicators' },
  { path: '/history', title: 'Scan History', description: 'Recent scans from this session' },
  { path: '/analysis/deep-scan', title: 'Deep Scan', description: 'Multi-engine deep analysis' },
  { path: '/analysis/email', title: 'Email Intelligence', description: 'Analyze suspicious emails' },
  { path: '/analysis/threat-intelligence', title: 'Threat Intelligence', description: 'External threat context' },
  { path: '/analysis/campaigns', title: 'Campaigns', description: 'Phishing campaign correlation' },
  { path: '/analysis/graph', title: 'Relation Graph', description: 'Entity relationship graph' },
  { path: '/analysis/analytics', title: 'Scan Analytics', description: 'Aggregate scan statistics' },
  { path: '/security/dashboard', title: 'Analyst Dashboard', description: 'Security operations overview' },
  { path: '/security/soc', title: 'SOC Incidents', description: 'Security operations center incidents' },
  { path: '/security/investigations', title: 'Investigations', description: 'Case management and investigation workflow' },
  { path: '/security/threat-hunting', title: 'Threat Hunting', description: 'Proactive threat discovery' },
  { path: '/security/compliance', title: 'Compliance & Audit', description: 'Compliance posture and audit trail' },
  { path: '/security/early-warning', title: 'Early Warning', description: 'Emerging threat indicators' },
  { path: '/models/evaluation', title: 'Model Evaluation', description: 'Detection model evaluation metrics' },
  { path: '/models/registry', title: 'Model Registry', description: 'Registered detection models' },
  { path: '/models/hitl', title: 'HITL Labeling', description: 'Human-in-the-loop review queue' },
  { path: '/settings', title: 'Settings', description: 'Application preferences' },
  { path: '/help', title: 'Help & About', description: 'Product information and guidance' },
]

export function matchRoute(path: string): RouteMeta | undefined {
  return ROUTES.find(r => r.path === path)
}

export type NavItem = { id: string; label: string; icon: string; to: string }
export type NavGroup = { title: string; items: NavItem[] }

export const NAV_GROUPS: NavGroup[] = [
  {
    title: 'Overview',
    items: [
      { id: 'home', label: 'Command Center', icon: 'home', to: '/' },
      { id: 'scan', label: 'URL Scanner', icon: 'scan', to: '/scan' },
      { id: 'history', label: 'Scan History', icon: 'inv', to: '/history' },
    ],
  },
  {
    title: 'Analysis',
    items: [
      { id: 'deepscan', label: 'Deep Scan', icon: 'deep', to: '/analysis/deep-scan' },
      { id: 'email', label: 'Email Intelligence', icon: 'email', to: '/analysis/email' },
      { id: 'intel', label: 'Threat Intelligence', icon: 'intel', to: '/analysis/threat-intelligence' },
      { id: 'campaigns', label: 'Campaigns', icon: 'campaign', to: '/analysis/campaigns' },
      { id: 'graph', label: 'Relation Graph', icon: 'graph', to: '/analysis/graph' },
      { id: 'analytics', label: 'Scan Analytics', icon: 'analytics', to: '/analysis/analytics' },
    ],
  },
  {
    title: 'Security Operations',
    items: [
      { id: 'socdash', label: 'Analyst Dashboard', icon: 'dashboard', to: '/security/dashboard' },
      { id: 'soc', label: 'SOC Incidents', icon: 'soc', to: '/security/soc' },
      { id: 'investigations', label: 'Investigations', icon: 'inv', to: '/security/investigations' },
      { id: 'hunt', label: 'Threat Hunting', icon: 'hunt', to: '/security/threat-hunting' },
      { id: 'compliance', label: 'Compliance & Audit', icon: 'compliance', to: '/security/compliance' },
      { id: 'earlywarn', label: 'Early Warning', icon: 'warn', to: '/security/early-warning' },
    ],
  },
  {
    title: 'Models & Governance',
    items: [
      { id: 'evaluation', label: 'Model Evaluation', icon: 'eval', to: '/models/evaluation' },
      { id: 'registry', label: 'Model Registry', icon: 'registry', to: '/models/registry' },
      { id: 'hitl', label: 'HITL Labeling', icon: 'hitl', to: '/models/hitl' },
    ],
  },
]

export const NAV_FOOTER_ITEMS: NavItem[] = [
  { id: 'settings', label: 'Settings', icon: 'settings', to: '/settings' },
  { id: 'help', label: 'Help & About', icon: 'help', to: '/help' },
]
