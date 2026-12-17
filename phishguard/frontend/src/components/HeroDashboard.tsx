import { useEffect, useState } from 'react'
import { navigate } from '../router'
import type { ScanEntry } from '../types/api'
import ThreatBadge from './ThreatBadge'
import './HeroDashboard.css'

interface HeroDashboardProps {
  onStartScan: () => void
  history: ScanEntry[]
  onSelectEntry: (entry: ScanEntry) => void
}

type Stats = { total_scans?: number; threats_blocked?: number; active_engines?: number }
type EngineHealth = { ready?: boolean }
type Health = { engines?: Record<string, EngineHealth> }

const QUICK_LINKS = [
  { to: '/scan', title: 'URL Scanner', desc: 'Check any link for phishing indicators', icon: 'scan' },
  { to: '/analysis/deep-scan', title: 'Deep Scan', desc: 'Multi-engine forensic analysis', icon: 'deep' },
  { to: '/analysis/email', title: 'Email Intelligence', desc: 'Analyze suspicious messages', icon: 'email' },
  { to: '/history', title: 'Scan History', desc: 'Review recent scan results', icon: 'inv' },
  { to: '/help', title: 'Help & About', desc: 'Guides and engine status', icon: 'help' },
] as const

const ENGINE_LABELS: Record<string, string> = {
  url_ml: 'URL ML',
  nlp: 'NLP',
  vision: 'Vision',
  domain: 'Domain',
  xai: 'Explainable AI',
  hitl: 'HITL',
  database: 'Database',
}

function StatCard({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="pg-stat cc-stat">
      <div className="pg-stat__label">{label}</div>
      <div className="pg-stat__value">{value}</div>
      {hint && <div className="pg-stat__hint">{hint}</div>}
    </div>
  )
}

export default function HeroDashboard({ onStartScan, history, onSelectEntry }: HeroDashboardProps) {
  const [stats, setStats] = useState<Stats | null>(null)
  const [statsAvailable, setStatsAvailable] = useState(false)
  const [engines, setEngines] = useState<Record<string, EngineHealth> | null>(null)

  useEffect(() => {
    let cancelled = false
    const load = async () => {
      try {
        const res = await fetch('/api/stats/')
        if (res.ok) {
          const data = await res.json()
          if (!cancelled) { setStats(data); setStatsAvailable(true) }
        }
      } catch { /* stats unavailable — render honest fallback */ }
      try {
        const res = await fetch('/api/health/')
        if (res.ok) {
          const data: Health = await res.json()
          if (!cancelled && data.engines) setEngines(data.engines)
        }
      } catch { /* health unavailable */ }
    }
    void load()
    return () => { cancelled = true }
  }, [])

  const fmt = (n?: number) => (typeof n === 'number' && Number.isFinite(n) ? n.toLocaleString() : '—')
  const readyCount = engines ? Object.values(engines).filter(e => e.ready).length : null
  const recent = history.slice(0, 5)

  return (
    <div className="cc">
      {/* Primary action */}
      <section className="cc-hero pg-card">
        <div className="cc-hero__text">
          <h1 className="cc-hero__title">Phishing threat intelligence, made clear.</h1>
          <p className="cc-hero__sub">
            Scan suspicious links with AI ensemble detection and explainable evidence.
            No account needed for basic scans.
          </p>
          <button type="button" className="pg-btn pg-btn--primary cc-hero__cta" onClick={onStartScan}>
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>
            Scan a URL
          </button>
        </div>
        <div className="cc-hero__meta">
          <span className={`pg-badge ${engines ? 'pg-badge--safe' : 'pg-badge--warning'}`}>
            {engines ? 'Detection engines online' : 'Checking engine status…'}
          </span>
          <span className="cc-hero__hint">Guest scanning is free — sign in for analyst workspaces.</span>
        </div>
      </section>

      {/* Real platform stats */}
      <section className="cc-stats" aria-label="Platform statistics">
        <StatCard
          label="Total scans"
          value={statsAvailable ? fmt(stats?.total_scans) : '—'}
          hint={statsAvailable ? 'All-time recorded scans' : 'Statistics unavailable'}
        />
        <StatCard
          label="Threats flagged"
          value={statsAvailable ? fmt(stats?.threats_blocked) : '—'}
          hint={statsAvailable ? 'Scans classified as risky' : 'Statistics unavailable'}
        />
        <StatCard
          label="Engines ready"
          value={readyCount !== null ? `${readyCount}` : fmt(stats?.active_engines)}
          hint={engines ? 'Reporting healthy' : 'Live engine status'}
        />
      </section>

      <div className="cc-grid">
        {/* Quick actions */}
        <section className="pg-card cc-panel" aria-labelledby="cc-actions">
          <div className="pg-card__header"><h2 className="pg-card__title" id="cc-actions">Quick actions</h2></div>
          <div className="pg-card__body cc-links">
            {QUICK_LINKS.map(link => (
              <button key={link.to} type="button" className="cc-link" onClick={() => navigate(link.to)}>
                <span className="cc-link__icon" aria-hidden="true">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                    {link.icon === 'scan' && <><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></>}
                    {link.icon === 'deep' && <><path d="M12 2 2 7l10 5 10-5-10-5z"/><path d="m2 17 10 5 10-5M2 12l10 5 10-5"/></>}
                    {link.icon === 'email' && <><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 6L2 7"/></>}
                    {link.icon === 'inv' && <><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M9 13h6M9 17h6"/></>}
                    {link.icon === 'help' && <><circle cx="12" cy="12" r="9"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01"/></>}
                  </svg>
                </span>
                <span className="cc-link__text">
                  <span className="cc-link__title">{link.title}</span>
                  <span className="cc-link__desc">{link.desc}</span>
                </span>
                <span className="cc-link__chev" aria-hidden="true">›</span>
              </button>
            ))}
          </div>
        </section>

        {/* Engine readiness */}
        <section className="pg-card cc-panel" aria-labelledby="cc-engines">
          <div className="pg-card__header"><h2 className="pg-card__title" id="cc-engines">Detection engines</h2></div>
          <div className="pg-card__body">
            {engines ? (
              <ul className="cc-engines">
                {Object.entries(engines)
                  .filter(([k]) => k in ENGINE_LABELS)
                  .map(([key, info]) => (
                    <li key={key} className="cc-engine">
                      <span className="cc-engine__name">{ENGINE_LABELS[key]}</span>
                      <span className={`pg-badge ${info.ready ? 'pg-badge--safe' : 'pg-badge--info'}`}>
                        {info.ready ? 'Ready' : 'Limited'}
                      </span>
                    </li>
                  ))}
              </ul>
            ) : (
              <p className="cc-muted">Engine status unavailable — the backend may be starting up.</p>
            )}
            <p className="cc-muted cc-panel__foot">
              Scores are model outputs, not calibrated probabilities. Engines that cannot run
              report their status honestly instead of guessing.
            </p>
          </div>
        </section>
      </div>

      {/* Recent activity */}
      {recent.length > 0 && (
        <section className="pg-card cc-panel" aria-labelledby="cc-recent">
          <div className="pg-card__header">
            <h2 className="pg-card__title" id="cc-recent">Recent scans</h2>
            <button type="button" className="pg-btn pg-btn--ghost" onClick={() => navigate('/history')}>
              View all
            </button>
          </div>
          <div className="pg-card__body cc-recent">
            {recent.map(entry => (
              <button
                key={entry.id}
                type="button"
                className="cc-recent__row"
                onClick={() => onSelectEntry(entry)}
              >
                <span className="cc-recent__url" title={entry.url}>{entry.url}</span>
                <ThreatBadge riskLevel={entry.result.ensemble_risk_level} size="small" />
                <span className="cc-recent__time">
                  {entry.timestamp.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}
                </span>
              </button>
            ))}
          </div>
        </section>
      )}
    </div>
  )
}
