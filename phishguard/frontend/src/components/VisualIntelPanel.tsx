import type { VisualIntelResult } from '../types/api'
import './VisualIntelPanel.css'

interface Props {
  intel: VisualIntelResult | null | undefined
}

const CONF_CLASS: Record<string, string> = {
  high: 'visual-intel__conf--high',
  medium: 'visual-intel__conf--medium',
  low: 'visual-intel__conf--low',
}

export default function VisualIntelPanel({ intel }: Props) {
  if (!intel) return null
  const candidates = intel.brand_candidates ?? []
  const metrics = intel.metrics ?? {}

  return (
    <section className="visual-intel glass-card" aria-labelledby="visual-intel-heading">
      <header className="visual-intel__header">
        <h2 id="visual-intel-heading" className="visual-intel__title">Visual Brand Intelligence</h2>
        <p>
          Evidence-only visual similarity findings — corroborated signals, never a phishing verdict.
          Status: <strong>{intel.status ?? 'unknown'}</strong>
          {intel.reason ? ` (${intel.reason})` : ''}
          {typeof metrics.assessment === 'string' ? ` · ${metrics.assessment}` : ''}
        </p>
      </header>

      {intel.summary && <p className="visual-intel__summary">{intel.summary}</p>}

      {candidates.length > 0 ? (
        <div className="visual-intel__candidates">
          {candidates.map((c, i) => (
            <article key={i} className="visual-intel__candidate">
              <div className="visual-intel__candidate-head">
                <strong>{c.brand}</strong>
                <span className={`visual-intel__score`}>{(c.similarity_score * 100).toFixed(0)}%</span>
                <span className={`visual-intel__conf ${CONF_CLASS[c.confidence ?? ''] ?? ''}`}>
                  {c.confidence ?? 'low'} confidence
                </span>
              </div>
              {(c.supporting_signals ?? []).length > 0 && (
                <ul className="visual-intel__signals visual-intel__signals--support">
                  {(c.supporting_signals ?? []).map((s, j) => <li key={j}>{s}</li>)}
                </ul>
              )}
              {(c.contradictory_signals ?? []).length > 0 && (
                <ul className="visual-intel__signals visual-intel__signals--contra">
                  {(c.contradictory_signals ?? []).map((s, j) => <li key={j}>⚠ {s}</li>)}
                </ul>
              )}
            </article>
          ))}
        </div>
      ) : (
        <p className="visual-intel__muted">No brand candidates above reporting threshold.</p>
      )}

      {(intel.limitations ?? []).length > 0 && (
        <p className="visual-intel__limitations">
          {(intel.limitations ?? []).slice(0, 3).join(' ')}
        </p>
      )}
    </section>
  )
}
