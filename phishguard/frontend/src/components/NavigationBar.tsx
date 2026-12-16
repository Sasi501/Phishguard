import { useEffect, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import './NavigationBar.css'

type Props = {
  viewMode: 'basic' | 'advanced'
  onViewModeChange: (mode: 'basic' | 'advanced') => void
  onHomeClick?: () => void
  onToggleRegistry?: () => void
  onToggleHITL?: () => void
  onToggleSettings?: () => void
  onToggleEvaluation?: () => void
  onToggleAnalytics?: () => void
  onToggleCampaigns?: () => void
  onTogglePhaseII?: () => void
  onToggleGraph?: () => void
  onToggleIntel?: () => void
  onToggleEmail?: () => void
  onToggleSoc?: () => void
  onToggleInvestigations?: () => void
  onToggleHunt?: () => void
  onToggleCompliance?: () => void
  onToggleEarlyWarn?: () => void
  onToggleDashboard?: () => void
  isRegistryOpen?: boolean
  isHITLOpen?: boolean
  isEvaluationOpen?: boolean
  isAnalyticsOpen?: boolean
  isCampaignsOpen?: boolean
  isPhaseIIOpen?: boolean
  isGraphOpen?: boolean
  isIntelOpen?: boolean
  isEmailOpen?: boolean
  isSocOpen?: boolean
  isInvestigationsOpen?: boolean
  isHuntOpen?: boolean
  isComplianceOpen?: boolean
  isEarlyWarnOpen?: boolean
  isDashboardOpen?: boolean
}

type NavItem = {
  id: string
  label: string
  icon: string
  active?: boolean
  onClick?: () => void
}

type NavGroup = { title: string; items: NavItem[] }

const ICONS: Record<string, ReactNode> = {
  home: <path d="M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z" />,
  dashboard: <><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></>,
  scan: <><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></>,
  email: <><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 6L2 7"/></>,
  intel: <><circle cx="12" cy="12" r="9"/><path d="M12 3a15 15 0 0 1 4 9 15 15 0 0 1-4 9 15 15 0 0 1-4-9 15 15 0 0 1 4-9z"/><path d="M3.5 9h17M3.5 15h17"/></>,
  warn: <><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/></>,
  inv: <><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M9 13h6M9 17h6"/></>,
  soc: <><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></>,
  hunt: <><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3M11 8v3M8 11h3"/></>,
  campaign: <><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></>,
  graph: <><circle cx="6" cy="6" r="3"/><circle cx="18" cy="6" r="3"/><circle cx="12" cy="18" r="3"/><path d="M8.5 7.5 10.5 16M15.5 7.5l-2 8.5M9 6h6"/></>,
  deep: <><path d="M12 2 2 7l10 5 10-5-10-5z"/><path d="m2 17 10 5 10-5M2 12l10 5 10-5"/></>,
  analytics: <><path d="M3 3v18h18"/><path d="M7 15l4-6 4 3 5-8"/></>,
  eval: <><path d="M9 3h6M10 3v6L4.5 18a2 2 0 0 0 1.8 3h11.4a2 2 0 0 0 1.8-3L14 9V3"/><path d="M7.5 15h9"/></>,
  registry: <><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></>,
  hitl: <><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/></>,
  compliance: <><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></>,
}

function Icon({ name }: { name: string }) {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {ICONS[name]}
    </svg>
  )
}

export default function NavigationBar({
  viewMode, onViewModeChange, onHomeClick,
  onToggleRegistry, onToggleHITL, onToggleSettings, onToggleEvaluation,
  onToggleAnalytics, onToggleCampaigns, onTogglePhaseII, onToggleGraph,
  onToggleIntel, onToggleEmail, onToggleSoc, onToggleInvestigations,
  onToggleHunt, onToggleCompliance, onToggleEarlyWarn, onToggleDashboard,
  isRegistryOpen, isHITLOpen, isEvaluationOpen, isAnalyticsOpen,
  isCampaignsOpen, isPhaseIIOpen, isGraphOpen, isIntelOpen, isEmailOpen,
  isSocOpen, isInvestigationsOpen, isHuntOpen, isComplianceOpen,
  isEarlyWarnOpen, isDashboardOpen,
}: Props) {
  const { t } = useTranslation()
  const [coreOnline, setCoreOnline] = useState<boolean | null>(null)
  const [collapsed, setCollapsed] = useState(false)

  useEffect(() => {
    let cancelled = false
    const checkHealth = async () => {
      try {
        const response = await fetch('/api/health/')
        if (!response.ok) throw new Error(`Health request failed: ${response.status}`)
        const health: { status?: string } = await response.json()
        if (!cancelled) {
          setCoreOnline(health.status?.toLowerCase() === 'ok' || health.status?.toLowerCase() === 'healthy')
        }
      } catch {
        if (!cancelled) setCoreOnline(false)
      }
    }
    void checkHealth()
    const interval = window.setInterval(() => void checkHealth(), 30000)
    return () => { cancelled = true; window.clearInterval(interval) }
  }, [])

  const groups: NavGroup[] = [
    {
      title: 'Overview',
      items: [
        { id: 'home', label: 'Command Center', icon: 'home', onClick: onHomeClick },
        { id: 'dashboard', label: 'Global Dashboard', icon: 'dashboard', active: isDashboardOpen, onClick: onToggleDashboard },
      ],
    },
    {
      title: 'Detection & Intelligence',
      items: [
        { id: 'email', label: 'Email Intelligence', icon: 'email', active: isEmailOpen, onClick: onToggleEmail },
        { id: 'intel', label: 'Threat Intelligence', icon: 'intel', active: isIntelOpen, onClick: onToggleIntel },
        { id: 'earlywarn', label: 'Early Warning', icon: 'warn', active: isEarlyWarnOpen, onClick: onToggleEarlyWarn },
      ],
    },
    {
      title: 'Security Operations',
      items: [
        { id: 'investigations', label: 'Investigations', icon: 'inv', active: isInvestigationsOpen, onClick: onToggleInvestigations },
        { id: 'soc', label: 'SOC Incidents', icon: 'soc', active: isSocOpen, onClick: onToggleSoc },
        { id: 'hunt', label: 'Threat Hunting', icon: 'hunt', active: isHuntOpen, onClick: onToggleHunt },
        { id: 'campaigns', label: 'Campaigns', icon: 'campaign', active: isCampaignsOpen, onClick: onToggleCampaigns },
        { id: 'graph', label: 'Relation Graph', icon: 'graph', active: isGraphOpen, onClick: onToggleGraph },
        { id: 'deepscan', label: 'Deep Scan', icon: 'deep', active: isPhaseIIOpen, onClick: onTogglePhaseII },
        { id: 'analytics', label: 'Scan Analytics', icon: 'analytics', active: isAnalyticsOpen, onClick: onToggleAnalytics },
      ],
    },
    {
      title: 'Models & Governance',
      items: [
        { id: 'evaluation', label: 'Model Evaluation', icon: 'eval', active: isEvaluationOpen, onClick: onToggleEvaluation },
        { id: 'registry', label: t('nav.registry'), icon: 'registry', active: isRegistryOpen, onClick: onToggleRegistry },
        { id: 'hitl', label: t('nav.hitl'), icon: 'hitl', active: isHITLOpen, onClick: onToggleHITL },
        { id: 'compliance', label: 'Compliance & Audit', icon: 'compliance', active: isComplianceOpen, onClick: onToggleCompliance },
      ],
    },
  ]

  return (
    <aside className={`pg-sidebar ${collapsed ? 'pg-sidebar--collapsed' : ''}`} aria-label="Main navigation">
      <div className="pg-sidebar__brand">
        <button
          type="button"
          className="pg-sidebar__logo"
          onClick={onHomeClick}
          aria-label="PhishGuard — return to Command Center"
          title="PhishGuard"
        >
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          </svg>
          {!collapsed && <span className="pg-sidebar__logo-text">PhishGuard</span>}
        </button>
        <button
          type="button"
          className="pg-sidebar__collapse"
          onClick={() => setCollapsed(c => !c)}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          aria-expanded={!collapsed}
        >
          {collapsed ? '›' : '‹'}
        </button>
      </div>

      <nav className="pg-sidebar__nav" aria-label="Sections">
        {groups.map(group => (
          <div className="pg-sidebar__group" key={group.title}>
            {!collapsed && <div className="pg-sidebar__group-title">{group.title}</div>}
            {collapsed && <div className="pg-sidebar__group-rule" aria-hidden="true" />}
            {group.items.map(item => (
              <button
                key={item.id}
                type="button"
                className={`pg-sidebar__item ${item.active ? 'pg-sidebar__item--active' : ''}`}
                onClick={item.onClick}
                aria-pressed={item.active}
                aria-label={collapsed ? item.label : undefined}
                title={collapsed ? item.label : undefined}
              >
                <span className="pg-sidebar__item-icon"><Icon name={item.icon} /></span>
                {!collapsed && <span className="pg-sidebar__item-label">{item.label}</span>}
              </button>
            ))}
          </div>
        ))}
      </nav>

      <div className="pg-sidebar__footer">
        <div className="pg-sidebar__viewmode" role="group" aria-label="View mode">
          <button
            type="button"
            className={`pg-sidebar__viewmode-btn ${viewMode === 'basic' ? 'pg-sidebar__viewmode-btn--active' : ''}`}
            onClick={() => onViewModeChange('basic')}
            aria-pressed={viewMode === 'basic'}
            title="Basic view"
          >
            Basic
          </button>
          <button
            type="button"
            className={`pg-sidebar__viewmode-btn ${viewMode === 'advanced' ? 'pg-sidebar__viewmode-btn--active' : ''}`}
            onClick={() => onViewModeChange('advanced')}
            aria-pressed={viewMode === 'advanced'}
            title="Advanced analysis view"
          >
            Advanced
          </button>
        </div>
        <div className="pg-sidebar__status" role="status">
          <span className={`pg-sidebar__status-dot pg-sidebar__status-dot--${coreOnline === null ? 'checking' : coreOnline ? 'online' : 'unavailable'}`} aria-hidden="true" />
          {!collapsed && (
            <span className="pg-sidebar__status-text">
              {t(coreOnline === null ? 'nav.core_checking' : coreOnline ? 'nav.core_online' : 'nav.core_unavailable')}
            </span>
          )}
        </div>
        <button
          type="button"
          className="pg-sidebar__item pg-sidebar__item--settings"
          onClick={onToggleSettings}
          aria-label={t('nav.settings')}
          title={collapsed ? t('nav.settings') : undefined}
        >
          <span className="pg-sidebar__item-icon">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <circle cx="12" cy="12" r="3" />
              <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z" />
            </svg>
          </span>
          {!collapsed && <span className="pg-sidebar__item-label">{t('nav.settings')}</span>}
        </button>
      </div>
    </aside>
  )
}
