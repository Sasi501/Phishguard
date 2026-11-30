import { useEffect, useState } from 'react'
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

export default function NavigationBar({
  viewMode,
  onViewModeChange,
  onHomeClick,
  onToggleRegistry,
  onToggleHITL,
  onToggleSettings,
  onToggleEvaluation,
  onToggleAnalytics,
  onToggleCampaigns,
  onTogglePhaseII,
  onToggleGraph,
  onToggleIntel,
  onToggleEmail,
  onToggleSoc,
  onToggleInvestigations,
  onToggleHunt,
  onToggleCompliance,
  onToggleEarlyWarn,
  onToggleDashboard,
  isRegistryOpen,
  isHITLOpen,
  isEvaluationOpen,
  isAnalyticsOpen,
  isCampaignsOpen,
  isPhaseIIOpen,
  isGraphOpen,
  isIntelOpen,
  isEmailOpen,
  isSocOpen,
  isInvestigationsOpen,
  isHuntOpen,
  isComplianceOpen,
  isEarlyWarnOpen,
  isDashboardOpen,
}: Props) {
  const { t } = useTranslation()
  const [coreOnline, setCoreOnline] = useState<boolean | null>(null)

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
    return () => {
      cancelled = true
      window.clearInterval(interval)
    }
  }, [])

  return (
    <>
      <nav role="navigation" aria-label="Main navigation" className="nav-bar">
        {/* Left: Clickable Brand Logo redirects to Home Dashboard */}
        <div className="nav-bar__left">
          <div
            className="nav-bar__logo-container"
            onClick={onHomeClick}
            role="button"
            tabIndex={0}
            title="Return to Home Dashboard"
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault()
                onHomeClick?.()
              }
            }}
          >
            <svg className="nav-bar__logo-icon" xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            </svg>
            <span className="nav-bar__logo">PHISHGUARD</span>
          </div>
        </div>

        {/* Center: 2 View mode icon toggle switches centered on the bar */}
        <div className="nav-bar__center">
          <div className="nav-bar__mode-switch-compact" role="group" aria-label="View Mode">
            <button
              type="button"
              className={`nav-bar__mode-icon-btn ${viewMode === 'basic' ? 'nav-bar__mode-icon-btn--active' : ''}`}
              onClick={() => onViewModeChange('basic')}
              aria-pressed={viewMode === 'basic'}
              aria-label="Basic View"
            >
              <span className="nav-bar__mode-icon">⚡</span>
              <span className="nav-bar__tooltip" role="tooltip">Basic View</span>
            </button>
            <button
              type="button"
              className={`nav-bar__mode-icon-btn ${viewMode === 'advanced' ? 'nav-bar__mode-icon-btn--active' : ''}`}
              onClick={() => onViewModeChange('advanced')}
              aria-pressed={viewMode === 'advanced'}
              aria-label="Advanced Analysis View"
            >
              <span className="nav-bar__mode-icon">🔬</span>
              <span className="nav-bar__tooltip" role="tooltip">Advanced Analysis View</span>
            </button>
          </div>
        </div>

        {/* Right side: Core Status & Settings on the far right edge */}
        <div className="nav-bar__right">
          <div className="nav-bar__status">
            <span className={`nav-bar__status-dot nav-bar__status-dot--${coreOnline === null ? 'checking' : coreOnline ? 'online' : 'unavailable'}`} aria-hidden="true" />
            <span className="nav-bar__status-text" role="status">
              {t(coreOnline === null ? 'nav.core_checking' : coreOnline ? 'nav.core_online' : 'nav.core_unavailable')}
            </span>
          </div>

          <div className="nav-bar__settings-wrapper">
            <button 
              className="nav-bar__button nav-bar__button--settings" 
              onClick={onToggleSettings} 
              aria-label={t('nav.settings')}
              title="Settings"
            >
              <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="nav-bar__btn-icon nav-bar__btn-icon--settings">
                <circle cx="12" cy="12" r="3"></circle>
                <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path>
              </svg>
            </button>
          </div>
        </div>
      </nav>

      {/* Centered Sub-Toolbar below the Navbar in Advanced Mode */}
      {viewMode === 'advanced' && (
        <div className="nav-bar__sub-toolbar-wrapper">
          <div className="nav-bar__sub-toolbar" role="toolbar" aria-label="Advanced Tools">
            <button
              className={`nav-bar__button ${isAnalyticsOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleAnalytics}
              aria-label="Toggle scan analytics"
            >
              <span className="nav-bar__btn-text">Analytics</span>
            </button>
            <button
              className={`nav-bar__button ${isCampaignsOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleCampaigns}
              aria-label="Toggle campaign intelligence"
            >
              <span className="nav-bar__btn-text">Campaigns</span>
            </button>
            <button
              className={`nav-bar__button ${isPhaseIIOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onTogglePhaseII}
              aria-label="Toggle Phase II deep analysis"
            >
              <span className="nav-bar__btn-text">Deep Scan</span>
            </button>
            <button
              className={`nav-bar__button ${isGraphOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleGraph}
              aria-label="Toggle threat relationship graph"
            >
              <span className="nav-bar__btn-text">Graph</span>
            </button>
            <button
              className={`nav-bar__button ${isIntelOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleIntel}
              aria-label="Toggle intelligence management"
            >
              <span className="nav-bar__btn-text">Intel</span>
            </button>
            <button
              className={`nav-bar__button ${isEmailOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleEmail}
              aria-label="Toggle email security analysis"
            >
              <span className="nav-bar__btn-text">Email</span>
            </button>
            <button
              className={`nav-bar__button ${isSocOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleSoc}
              aria-label="Toggle SOC workspace"
            >
              <span className="nav-bar__btn-text">SOC</span>
            </button>
            <button
              className={`nav-bar__button ${isInvestigationsOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleInvestigations}
              aria-label="Toggle unified investigations"
            >
              <span className="nav-bar__btn-text">Investigations</span>
            </button>
            <button
              className={`nav-bar__button ${isHuntOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleHunt}
              aria-label="Toggle threat hunting"
            >
              <span className="nav-bar__btn-text">Hunt</span>
            </button>
            <button
              className={`nav-bar__button ${isComplianceOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleCompliance}
              aria-label="Toggle compliance and audit"
            >
              <span className="nav-bar__btn-text">Compliance</span>
            </button>
            <button
              className={`nav-bar__button ${isEarlyWarnOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleEarlyWarn}
              aria-label="Toggle campaign early warning"
            >
              <span className="nav-bar__btn-text">Early Warn</span>
            </button>
            <button
              className={`nav-bar__button ${isDashboardOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleDashboard}
              aria-label="Toggle global dashboard"
            >
              <span className="nav-bar__btn-text">Dashboard</span>
            </button>
            <button
              className={`nav-bar__button ${isEvaluationOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleEvaluation}
              aria-label="Toggle model evaluation center"
            >
              <span className="nav-bar__btn-text">Evaluation</span>
            </button>
            <button
              className={`nav-bar__button ${isRegistryOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleRegistry}
              aria-label="Toggle registry"
            >
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="nav-bar__btn-icon">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
              </svg>
              <span className="nav-bar__btn-text">{t('nav.registry')}</span>
            </button>
            <button
              className={`nav-bar__button ${isHITLOpen ? 'nav-bar__button--active' : ''}`}
              onClick={onToggleHITL}
              aria-label="Toggle HITL panel"
            >
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="nav-bar__btn-icon">
                <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"></path>
                <circle cx="9" cy="7" r="4"></circle>
                <path d="M23 21v-2a4 4 0 0 0-3-3.87"></path>
                <path d="M16 3.13a4 4 0 0 1 0 7.75"></path>
              </svg>
              <span className="nav-bar__btn-text">{t('nav.hitl')}</span>
            </button>
          </div>
        </div>
      )}
    </>
  )
}
