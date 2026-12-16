import { useCallback, useEffect, useState } from 'react'
import CopyButton from './CopyButton'
import './CampaignPanel.css'

interface CampaignSummary {
  _id: string
  created_at?: number
  last_seen?: number
  member_urls?: string[]
  member_domains?: string[]
  related_campaign_ids?: string[]
  match_count?: number
  member_count?: number
}

interface MatchEvidence {
  url?: string
  domain?: string
  score?: number
  classification?: string
  dimensions_matched?: number
  dimension_groups?: string[]
  reasons_for?: string[]
  reasons_against?: string[]
  link_type?: string
}

interface CampaignObservation {
  observation_id?: string
  url?: string
  domain?: string
  hostname?: string
  brand_tokens?: string[]
  resolved_ips?: string[]
  ssl_issuer?: string | null
  age_days?: number | null
  ti_hits?: number
  page_hash?: string
  match_evidence?: MatchEvidence[]
  related_campaign_ids?: string[]
  recorded_at?: number
}

interface CampaignDetail extends CampaignSummary {
  observations?: CampaignObservation[]
}

interface ObserveResult {
  campaign_id?: string
  match_count?: number
  matches?: MatchEvidence[]
}

const CLASS_LABEL: Record<string, string> = {
  strong_candidate: 'Strong candidate',
  possible: 'Possible',
  weak: 'Weak',
  insufficient: 'Insufficient',
}

function fmtTime(ts?: number): string {
  if (!ts) return '—'
  const d = new Date(ts * 1000)
  return Number.isFinite(d.getTime()) ? d.toLocaleString() : '—'
}

export default function CampaignPanel() {
  const [campaigns, setCampaigns] = useState<CampaignSummary[]>([])
  const [selected, setSelected] = useState<CampaignDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [checkUrl, setCheckUrl] = useState('')
  const [checking, setChecking] = useState(false)
  const [checkResult, setCheckResult] = useState<ObserveResult | null>(null)

  const loadCampaigns = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await fetch('/api/phase2/campaigns/')
      if (!res.ok) throw new Error(`Request failed: ${res.status}`)
      const data = await res.json()
      setCampaigns(Array.isArray(data.campaigns) ? data.campaigns : [])
    } catch {
      setError('Unable to load campaign intelligence.')
    } finally {
      setLoading(false)
    }
  }, [])

  const loadDetail = useCallback(async (id: string) => {
    try {
      const res = await fetch(`/api/phase2/campaigns/${encodeURIComponent(id)}`)
      if (!res.ok) throw new Error(`Request failed: ${res.status}`)
      setSelected(await res.json())
    } catch {
      setSelected(null)
    }
  }, [])

  useEffect(() => { void loadCampaigns() }, [loadCampaigns])

  const handleCheck = async () => {
    const url = checkUrl.trim()
    if (!url || checking) return
    setChecking(true)
    setCheckResult(null)
    try {
      const res = await fetch('/api/phase2/campaign/observe/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, record: true }),
      })
      if (!res.ok) throw new Error(`Request failed: ${res.status}`)
      const data: ObserveResult = await res.json()
      setCheckResult(data)
      await loadCampaigns()
      if (data.campaign_id) await loadDetail(data.campaign_id)
    } catch {
      setCheckResult({ match_count: -1 } as ObserveResult)
    } finally {
      setChecking(false)
    }
  }

  const topMatch = checkResult?.matches?.[0]

  return (
    <section className="campaign-panel glass-card" aria-labelledby="campaign-panel-heading">
      <header className="campaign-panel__header">
        <div>
          <p className="campaign-panel__eyebrow">CAMPAIGN INTELLIGENCE</p>
          <h2 id="campaign-panel-heading">CAMPAIGN DNA</h2>
          <p>
            Correlates scanned sites by infrastructure, destinations, brand and
            page-structure evidence. Links are heuristic associations, not
            confirmed attribution.
          </p>
        </div>
        <strong className="campaign-panel__total">{campaigns.length}<span>Campaigns</span></strong>
      </header>

      <div className="campaign-panel__check">
        <input
          type="url"
          value={checkUrl}
          onChange={e => setCheckUrl(e.target.value)}
          placeholder="https://suspect-site.example"
          aria-label="URL to check against campaign intelligence"
        />
        <button type="button" onClick={handleCheck} disabled={checking || !checkUrl.trim()}>
          {checking ? 'Checking…' : 'Check URL'}
        </button>
      </div>

      {checkResult && (
        <div className={`campaign-panel__check-result ${checkResult.match_count === -1 ? 'campaign-panel__check-result--error' : ''}`}>
          {checkResult.match_count === -1 ? (
            <p>Campaign check failed. Please try again.</p>
          ) : (
            <>
              <p>
                <strong>{checkResult.match_count ?? 0}</strong> possible campaign link(s) found
                {checkResult.campaign_id ? ` — assigned to ${checkResult.campaign_id}` : ''}
              </p>
              {topMatch && (
                <p className="campaign-panel__muted">
                  Best match: {topMatch.domain} —{' '}
                  {CLASS_LABEL[topMatch.classification ?? ''] ?? topMatch.classification} (
                  {((topMatch.score ?? 0) * 100).toFixed(0)}%,{' '}
                  {topMatch.dimensions_matched ?? 0} evidence dimensions)
                </p>
              )}
            </>
          )}
        </div>
      )}

      {error && <div className="campaign-panel__empty">{error}</div>}
      {loading ? (
        <div className="campaign-panel__empty">Loading campaign intelligence…</div>
      ) : campaigns.length === 0 ? (
        <div className="campaign-panel__empty">
          No campaigns recorded yet. Scan URLs via the Phase II pipeline or use “Check URL” above.
        </div>
      ) : (
        <div className="campaign-panel__grid">
          <ul className="campaign-panel__list">
            {campaigns.map(c => (
              <li key={c._id}>
                <button
                  type="button"
                  className={selected?._id === c._id ? 'campaign-panel__item campaign-panel__item--active' : 'campaign-panel__item'}
                  onClick={() => void loadDetail(c._id)}
                >
                  <code>{c._id}</code>
                  <span>{c.member_count ?? (c.member_domains?.length ?? 0)} domain(s)</span>
                  <small>seen {fmtTime(c.last_seen ?? c.created_at)}</small>
                </button>
              </li>
            ))}
          </ul>

          <div className="campaign-panel__detail">
            {!selected ? (
              <p className="campaign-panel__muted">Select a campaign to inspect members and correlation evidence.</p>
            ) : (
              <>
                <h3>{selected._id}</h3>
                <p className="campaign-panel__muted">
                  Created {fmtTime(selected.created_at)} · Last seen {fmtTime(selected.last_seen)} ·{' '}
                  {(selected.member_domains ?? []).length} domain(s)
                  {(selected.related_campaign_ids?.length ?? 0) > 0 &&
                    ` · ${selected.related_campaign_ids!.length} related campaign(s)`}
                </p>
                <ul className="campaign-panel__members">
                  {(selected.observations ?? []).map(obs => (
                    <li key={obs.observation_id ?? obs.url} className="campaign-panel__member">
                      <div className="campaign-panel__member-head">
                        <code>{obs.domain ?? obs.hostname ?? obs.url}</code>
                        <CopyButton text={String(obs.domain ?? obs.hostname ?? obs.url ?? '')} ariaLabel="Copy domain" />
                        <span>{obs.brand_tokens?.length ? `brands: ${obs.brand_tokens.join(', ')}` : ''}</span>
                      </div>
                      <div className="campaign-panel__member-meta">
                        {obs.resolved_ips?.length ? `IPs: ${obs.resolved_ips.join(', ')}` : 'IPs: unavailable'}
                        {' · '}
                        {obs.age_days != null ? `age ${obs.age_days}d` : 'age unknown'}
                        {' · '}
                        {obs.ti_hits ? `${obs.ti_hits} TI hit(s)` : 'no TI hits'}
                        {' · '}
                        recorded {fmtTime(obs.recorded_at)}
                      </div>
                      {(obs.match_evidence ?? []).slice(0, 2).map((m, i) => (
                        <div key={i} className="campaign-panel__match">
                          <span className={`campaign-panel__badge campaign-panel__badge--${m.classification ?? 'insufficient'}`}>
                            {CLASS_LABEL[m.classification ?? ''] ?? m.classification}
                          </span>{' '}
                          ↔ {m.domain} ({((m.score ?? 0) * 100).toFixed(0)}%)
                          <ul className="campaign-panel__reasons">
                            {(m.reasons_for ?? []).slice(0, 3).map((r, j) => <li key={j}>+ {r}</li>)}
                            {(m.reasons_against ?? []).slice(0, 2).map((r, j) => <li key={`a${j}`}>− {r}</li>)}
                          </ul>
                        </div>
                      ))}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>
        </div>
      )}
    </section>
  )
}
