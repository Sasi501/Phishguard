import { useEffect, useState } from 'react'
import { navigate } from '../router'
import './HelpPage.css'
import pkg from '../../package.json'

type HealthInfo = {
  status?: string
  engines?: Record<string, { ready?: boolean; status?: string; detail?: string }>
  [key: string]: unknown
}

export default function HelpPage() {
  const [health, setHealth] = useState<HealthInfo | null>(null)
  const [healthError, setHealthError] = useState(false)

  useEffect(() => {
    let cancelled = false
    fetch('/api/health/')
      .then(r => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
      .then((data: HealthInfo) => { if (!cancelled) setHealth(data) })
      .catch(() => { if (!cancelled) setHealthError(true) })
    return () => { cancelled = true }
  }, [])

  const engines = health?.engines ?? null

  return (
    <div className="pg-help">
      <section className="pg-card pg-help__section">
        <div className="pg-card__header"><h2 className="pg-card__title">About PhishGuard</h2></div>
        <div className="pg-card__body pg-help__body">
          <p className="pg-help__brand">
            <img src="/logo.svg" alt="" width="28" height="28" />
            <span>PhishGuard AI — v{pkg.version}</span>
          </p>
          <p>
            PhishGuard is an AI-assisted phishing detection platform. It combines URL analysis,
            machine-learning classification, and explainable evidence so you can understand
            <em> why </em> a page was flagged — not just whether it was.
          </p>
          <p>
            Public scanning works without an account. Advanced analysis modules, scan history
            persistence, and security-operations workspaces require analyst sign-in.
          </p>
        </div>
      </section>

      <section className="pg-card pg-help__section">
        <div className="pg-card__header"><h2 className="pg-card__title">Getting started</h2></div>
        <div className="pg-card__body pg-help__body">
          <ol className="pg-help__list">
            <li>Open <strong>URL Scanner</strong> from the sidebar or press <em>Start Scan</em> on the Command Center.</li>
            <li>Paste a URL and submit. Basic results show a verdict and score; switch to <strong>Advanced</strong> view for per-engine evidence.</li>
            <li>Use <strong>Scan History</strong> to revisit results from this session.</li>
            <li>Analyst workspaces (SOC, Investigations, Threat Hunting, Compliance, Early Warning, Analyst Dashboard) require sign-in.</li>
          </ol>
        </div>
      </section>

      <section className="pg-card pg-help__section">
        <div className="pg-card__header">
          <h2 className="pg-card__title">Detection engine status</h2>
          {health && <span className={`pg-badge ${health.status === 'ok' || health.status === 'healthy' ? 'pg-badge--safe' : 'pg-badge--warning'}`}>{health.status ?? 'unknown'}</span>}
        </div>
        <div className="pg-card__body">
          {healthError && (
            <p className="pg-help__muted">Backend health endpoint is unreachable — detection services may be offline.</p>
          )}
          {!healthError && !engines && <p className="pg-help__muted">Loading engine status…</p>}
          {engines && (
            <table className="pg-table">
              <thead>
                <tr><th>Engine</th><th>Status</th><th>Detail</th></tr>
              </thead>
              <tbody>
                {Object.entries(engines).map(([name, info]) => {
                  const ready = info.ready ?? (info.status === 'available' || info.status === 'ok')
                  const label = info.ready !== undefined ? (info.ready ? 'ready' : 'limited') : (info.status ?? 'unknown')
                  return (
                    <tr key={name}>
                      <td>{name}</td>
                      <td>
                        <span className={`pg-badge ${ready ? 'pg-badge--safe' : 'pg-badge--info'}`}>
                          {label}
                        </span>
                      </td>
                      <td className="pg-help__muted">{info.detail ?? (ready ? '' : 'Engine not ready — results may be partial')}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>
      </section>

      <section className="pg-card pg-help__section">
        <div className="pg-card__header"><h2 className="pg-card__title">Interpreting results</h2></div>
        <div className="pg-card__body pg-help__body">
          <ul className="pg-help__list">
            <li><span className="pg-badge pg-badge--safe">Safe</span> — no significant phishing indicators detected.</li>
            <li><span className="pg-badge pg-badge--warning">Suspicious</span> — some risk signals present; verify before trusting.</li>
            <li><span className="pg-badge pg-badge--danger">Phishing</span> — strong evidence of a phishing attempt.</li>
            <li>Scores are model outputs, not calibrated probabilities. Unavailable engines are reported honestly rather than treated as safe.</li>
          </ul>
          <p>
            <button type="button" className="pg-btn" onClick={() => navigate('/scan')}>Open URL Scanner</button>
          </p>
        </div>
      </section>
    </div>
  )
}
