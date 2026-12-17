import { useEffect, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { NAV_GROUPS, NAV_FOOTER_ITEMS, type NavItem } from '../routes'
import './NavigationBar.css'

type Props = {
  path: string
  onNavigate: (to: string) => void
  viewMode: 'basic' | 'advanced'
  onViewModeChange: (mode: 'basic' | 'advanced') => void
  collapsed: boolean
  onCollapsedChange: (collapsed: boolean) => void
  mobileOpen: boolean
  onMobileClose: () => void
}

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
  settings: <><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></>,
  help: <><circle cx="12" cy="12" r="9"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01"/></>,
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
  path, onNavigate, viewMode, onViewModeChange,
  collapsed, onCollapsedChange, mobileOpen, onMobileClose,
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
    return () => { cancelled = true; window.clearInterval(interval) }
  }, [])

  const go = (item: NavItem) => {
    onNavigate(item.to)
    onMobileClose()
  }

  const isActive = (to: string) => (to === '/' ? path === '/' : path === to || path.startsWith(to + '/'))

  const renderItem = (item: NavItem) => {
    const active = isActive(item.to)
    return (
      <button
        key={item.id}
        type="button"
        className={`pg-sidebar__item ${active ? 'pg-sidebar__item--active' : ''}`}
        onClick={() => go(item)}
        aria-current={active ? 'page' : undefined}
        aria-label={collapsed && !mobileOpen ? item.label : undefined}
        title={collapsed && !mobileOpen ? item.label : undefined}
      >
        <span className="pg-sidebar__item-icon"><Icon name={item.icon} /></span>
        {(!collapsed || mobileOpen) && <span className="pg-sidebar__item-label">{item.label}</span>}
      </button>
    )
  }

  return (
    <aside
      className={`pg-sidebar ${collapsed && !mobileOpen ? 'pg-sidebar--collapsed' : ''} ${mobileOpen ? 'pg-sidebar--mobile-open' : ''}`}
      aria-label="Main navigation"
    >
      <div className="pg-sidebar__brand">
        <button
          type="button"
          className="pg-sidebar__logo"
          onClick={() => { onNavigate('/'); onMobileClose() }}
          aria-label="PhishGuard — return to Command Center"
          title="PhishGuard"
        >
          <svg width="22" height="22" viewBox="0 0 48 48" aria-hidden="true">
            <path d="M24 5 L39 11.5 V24 C39 33.2 32.9 40.6 24 43.5 C15.1 40.6 9 33.2 9 24 V11.5 Z" fill="var(--pg-accent)" />
            <path d="M17.5 24.5 L21.5 28.5 L31 18.5" fill="none" stroke="var(--pg-bg-app)" strokeWidth="3.4" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          {(!collapsed || mobileOpen) && <span className="pg-sidebar__logo-text">PhishGuard</span>}
        </button>
        <button
          type="button"
          className="pg-sidebar__collapse"
          onClick={() => onCollapsedChange(!collapsed)}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          aria-expanded={!collapsed}
        >
          {collapsed ? '›' : '‹'}
        </button>
      </div>

      <nav className="pg-sidebar__nav" aria-label="Sections">
        {NAV_GROUPS.map(group => (
          <div className="pg-sidebar__group" key={group.title}>
            {(!collapsed || mobileOpen) && <div className="pg-sidebar__group-title">{group.title}</div>}
            {(collapsed && !mobileOpen) && <div className="pg-sidebar__group-rule" aria-hidden="true" />}
            {group.items.map(renderItem)}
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
          {(!collapsed || mobileOpen) && (
            <span className="pg-sidebar__status-text">
              {t(coreOnline === null ? 'nav.core_checking' : coreOnline ? 'nav.core_online' : 'nav.core_unavailable')}
            </span>
          )}
        </div>
        {NAV_FOOTER_ITEMS.map(item => (
          <div key={item.id} className={item.id === 'settings' ? 'pg-sidebar__footer-item' : undefined}>
            {renderItem(item)}
          </div>
        ))}
      </div>
    </aside>
  )
}
