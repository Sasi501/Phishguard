import { useState } from 'react'
import './PhaseIIPanel.css'

interface PhaseIIResult {
  url?: string
  campaign_dna?: {
    campaign_id?: string
    match_count?: number
    matches?: { domain?: string; classification?: string; score?: number }[]
  }
  behaviour_change?: {
    is_first_observation?: boolean
    history_depth?: number
    diff?: {
      changed?: boolean
      severity?: string
      changes?: { type?: string; detail?: string; severity?: string }[]
    }
  }
  predictive_intelligence?: {
    prediction?: {
      risk_level?: string
      score?: number
      confidence?: string
      is_prediction?: boolean
      not_confirmed_threat_intelligence?: boolean
      factors?: { signal?: string; weight?: number; detail?: string }[]
    }
    confirmed_intelligence?: Record<string, unknown>
  }
  forensics?: {
    report_id?: string
    overall_assessment?: string
    narrative?: string
    risk_factors?: { signal?: string; severity?: string; detail?: string; source?: string }[]
  }
  engine_evidence?: { errors?: string[] }
}

const SEV_CLASS: Record<string, string> = {
  critical: 'phase2-badge--critical',
  high: 'phase2-badge--high',
  suspicious: 'phase2-badge--high',
  medium: 'phase2-badge--medium',
  moderate: 'phase2-badge--medium',
  low: 'phase2-badge--low',
  clean: 'phase2-badge--low',
  none: 'phase2-badge--low',
}

export default function PhaseIIPanel() {
  const [url, setUrl] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<PhaseIIResult | null>(null)

  const run = async () => {
    const target = url.trim()
    if (!target || loading) return
    setLoading(true)
    setError(null)
    setResult(null)
    try {
      const res = await fetch('/api/phase2/scan/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: target }),
      })
      if (!res.ok) throw new Error(`Request failed: ${res.status}`)
      setResult(await res.json())
    } catch {
      setError('Phase II analysis failed. Check that the backend is running.')
    } finally {
      setLoading(false)
    }
  }

  const pred = result?.predictive_intelligence?.prediction
  const diff = result?.behaviour_change?.diff
  const forensic = result?.forensics

  return (
    <section className="phase2-panel glass-card" aria-labelledby="phase2-panel-heading">
      <header className="phase2-panel__header">
        <div>
          <p className="phase2-panel__eyebrow">DEEP ANALYSIS</p>
          <h2 id="phase2-panel-heading">PHASE II INTELLIGENCE</h2>
          <p>
            Runs Campaign DNA correlation, behaviour-change detection, predictive
            risk assessment and forensic reporting for a URL. Predictions are
            model estimates, not confirmed threat intelligence.
          </p>
        </div>
      </header>

      <div className="phase2-panel__check">
        <input
          type="url"
          value={url}
          onChange={e => setUrl(e.target.value)}
          placeholder="https://suspect-site.example"
          aria-label="URL for Phase II deep analysis"
        />
        <button type="button" onClick={run} disabled={loading || !url.trim()}>
          {loading ? 'Analyzing…' : 'Analyze'}
        </button>
      </div>

      {error && <div className="phase2-panel__empty">{error}</div>}

      {result && (
        <div className="phase2-panel__results">
          <div className="phase2-panel__row">
            <span className="phase2-panel__label">Campaign DNA</span>
            <span>
              {result.campaign_dna?.campaign_id
                ? <code>{result.campaign_dna.campaign_id}</code>
                : 'No campaign recorded'}
              {typeof result.campaign_dna?.match_count === 'number' &&
                ` · ${result.campaign_dna.match_count} link(s)`}
            </span>
          </div>

          <div className="phase2-panel__row">
            <span className="phase2-panel__label">Behaviour change</span>
            <span>
              {result.behaviour_change?.is_first_observation
                ? 'First observation — no baseline'
                : diff?.changed
                  ? <span className={`phase2-badge ${SEV_CLASS[diff.severity ?? ''] ?? ''}`}>{diff.severity}</span>
                  : 'No meaningful change'}
              {typeof result.behaviour_change?.history_depth === 'number' &&
                ` · history depth ${result.behaviour_change.history_depth}`}
            </span>
          </div>

          {diff?.changes && diff.changes.length > 0 && (
            <ul className="phase2-panel__changes">
              {diff.changes.slice(0, 6).map((c, i) => (
                <li key={i}>
                  {c.severity && <strong>[{c.severity}] </strong>}
                  {c.detail || c.type}
                </li>
              ))}
            </ul>
          )}

          <div className="phase2-panel__row">
            <span className="phase2-panel__label">Predictive risk</span>
            <span>
              {pred ? (
                <>
                  <span className={`phase2-badge ${SEV_CLASS[pred.risk_level ?? ''] ?? ''}`}>
                    {pred.risk_level}
                  </span>{' '}
                  score {typeof pred.score === 'number' ? pred.score.toFixed(2) : '—'} ·{' '}
                  confidence {pred.confidence ?? '—'}
                  <span className="phase2-panel__muted"> (prediction, not confirmed intelligence)</span>
                </>
              ) : 'Unavailable'}
            </span>
          </div>

          {pred?.factors && pred.factors.length > 0 && (
            <ul className="phase2-panel__factors">
              {pred.factors.slice(0, 6).map((f, i) => (
                <li key={i}>
                  <code>{f.signal}</code> (+{f.weight}) — {f.detail}
                </li>
              ))}
            </ul>
          )}

          {forensic && (
            <div className="phase2-panel__forensic">
              <div className="phase2-panel__row">
                <span className="phase2-panel__label">Forensic report</span>
                <span>
                  <code>{forensic.report_id}</code>{' '}
                  <span className={`phase2-badge ${SEV_CLASS[forensic.overall_assessment ?? ''] ?? ''}`}>
                    {forensic.overall_assessment}
                  </span>
                </span>
              </div>
              {forensic.narrative && <p className="phase2-panel__narrative">{forensic.narrative}</p>}
              {forensic.risk_factors && forensic.risk_factors.length > 0 && (
                <ul className="phase2-panel__factors">
                  {forensic.risk_factors.slice(0, 6).map((f, i) => (
                    <li key={i}>
                      <span className={`phase2-badge ${SEV_CLASS[f.severity ?? ''] ?? ''}`}>{f.severity}</span>{' '}
                      {f.detail}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {(result.engine_evidence?.errors?.length ?? 0) > 0 && (
            <p className="phase2-panel__muted">
              Partial evidence: {result.engine_evidence!.errors!.join(', ')}
            </p>
          )}
        </div>
      )}
    </section>
  )
}
