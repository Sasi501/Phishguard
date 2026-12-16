import { useCallback, useEffect, useState } from 'react'
import './SocPanel.css'
import './GlobalDashboard.css'

/* M55 — Global threat intelligence dashboard.
 * Aggregates /api/dashboard/overview/ — every number is a real count
 * from stored backend data. Sections that are unavailable say so;
 * nothing is mocked. */

type Section = { available: boolean; reason?: string } & Record<string, unknown>
type Overview = {
  generated_at?: number; range?: string; org_id?: string
  detections?: Section & {
    total?: number; by_kind?: Record<string, number>
    risk_distribution?: Record<string, number>
    avg_risk_score?: number | null; email_high_risk?: number
    volume_series?: { bucket_days?: number; counts?: number[] }
  }
  incidents?: Section & {
    in_range?: number; by_state?: Record<string, number>
    by_severity?: Record<string, number>; open_backlog?: number
    recent?: { incident_id?: string; title?: string; state?: string; severity?: string }[]
  }
  campaigns?: Section & {
    observations?: number; distinct_domains?: number
    distinct_campaigns?: number
    top_campaigns?: { campaign_id?: string; observations?: number }[]
  }
  emerging?: Section & {
    total?: number; by_label?: Record<string, number>
    top?: { candidate_id?: string; score?: number; label?: string;
      domains?: number; trajectory?: string }[]
    disclaimer?: string
  }
  infrastructure?: Section & {
    observations?: number; distinct_domains?: number
    change_events?: number; by_collection_status?: Record<string, number>
    geography?: { available?: boolean; inferred?: boolean;
      observed_location_available?: boolean; basis?: string; note?: string;
      by_country?: { country?: string; observations?: number }[] }
  }
  feeds?: Section & {
    summary?: Record<string, number>; index?: Record<string, unknown>
    caveat?: string
  }
}

type IntelSources = {
  sources?: Record<string, {
    runs?: number; received?: number; accepted?: number; invalid?: number
    invalid_ratio?: number; duplicate_ratio?: number
    feed_status?: string; freshness?: string
    entries_indexed?: number | null; last_success?: number | null
    analyst_confirmed_outcomes?: string; label?: string; note?: string
  }>
}
type AttackSurface = {
  watchlists?: number; brands?: string[]
  candidates?: { total?: number; by_status?: Record<string, number>;
    by_brand?: Record<string, number>; stale_count?: number }
  jobs?: { total?: number; active?: number }; scope?: string; note?: string
}

type IntelSummary = {
  indicators_indexed?: number; by_type?: Record<string, number>
  ingestion_runs?: number; scope?: string; schema_version?: string
}

const RANGES = ['24h', '7d', '30d'] as const

function BarRow({ label, value, max }: { label: string; value: number; max: number }) {
  const pct = max > 0 ? Math.max(2, Math.round((value / max) * 100)) : 0
  return (
    <div className="dash-barrow">
      <span className="dash-barrow__label">{label}</span>
      <span className="dash-barrow__track"><span className="dash-barrow__fill" style={{ width: `${pct}%` }} /></span>
      <span className="dash-barrow__val">{value}</span>
    </div>
  )
}

function CountMap({ title, data, empty }: { title: string; data?: Record<string, number>; empty?: string }) {
  const entries = Object.entries(data || {}).sort((a, b) => b[1] - a[1])
  const max = entries.length ? entries[0][1] : 0
  return (
    <div className="dash-block">
      <h4>{title}</h4>
      {entries.length === 0 && <p className="dash-empty">{empty || 'No data in range.'}</p>}
      {entries.map(([k, v]) => <BarRow key={k} label={k} value={v} max={max} />)}
    </div>
  )
}

function Section({ title, children, unavailable }: { title: string; children: React.ReactNode; unavailable?: string }) {
  return (
    <section className="glass-card dash-section">
      <h3>{title}</h3>
      {unavailable ? <p className="dash-empty">Unavailable — {unavailable}</p> : children}
    </section>
  )
}

export default function GlobalDashboard() {
  const [token, setToken] = useState<string | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [authError, setAuthError] = useState<string | null>(null)
  const [range, setRange] = useState<string>('7d')
  const [data, setData] = useState<Overview | null>(null)
  const [intel, setIntel] = useState<{ sources?: IntelSources; summary?: IntelSummary } | null>(null)
  const [surface, setSurface] = useState<AttackSurface | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const api = useCallback(async (path: string) => {
    const res = await fetch(path, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (res.status === 401) { setToken(null); throw new Error('Session expired — sign in again') }
    const body = await res.json().catch(() => ({}))
    if (!res.ok) throw new Error((body as { detail?: string }).detail || `Request failed (${res.status})`)
    return body
  }, [token])

  const login = async () => {
    setAuthError(null)
    const res = await fetch('/api/login/', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: username.trim(), password }),
    })
    if (!res.ok) { setAuthError('Invalid credentials'); return }
    const { token: t } = await res.json()
    setToken(t)
  }

  const load = useCallback(async () => {
    if (!token) return
    setLoading(true); setError(null)
    try {
      const [ov, src, sum, surf] = await Promise.allSettled([
        api(`/api/dashboard/overview/?range=${range}`),
        api('/api/intelligence/sources/'),
        api('/api/intelligence/ingestions/'),
        api('/api/attack-surface/summary/'),
      ])
      if (ov.status === 'fulfilled') setData(ov.value)
      else { setError(ov.reason instanceof Error ? ov.reason.message : 'Load failed'); setData(null) }
      setIntel({
        sources: src.status === 'fulfilled' ? src.value : undefined,
        summary: sum.status === 'fulfilled' ? sum.value : undefined,
      })
      setSurface(surf.status === 'fulfilled' ? surf.value : null)
    } finally { setLoading(false) }
  }, [api, token, range])

  useEffect(() => { void load() }, [load])

  const doExport = async () => {
    try {
      const r = await api(`/api/dashboard/export/?range=${range}`)
      const blob = new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' })
      const a = document.createElement('a')
      a.href = URL.createObjectURL(blob)
      a.download = `phishguard-dashboard-${range}-${new Date().toISOString().slice(0, 10)}.json`
      a.click()
      URL.revokeObjectURL(a.href)
    } catch (e) { setError(e instanceof Error ? e.message : 'Export failed') }
  }

  if (!token) {
    return (
      <section className="soc-panel glass-card">
        <h2>Global Threat Dashboard</h2>
        <p>Sign in with an analyst account to view the unified intelligence overview.</p>
        <div className="soc-login">
          <input value={username} onChange={e => setUsername(e.target.value)} placeholder="Username" />
          <input type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder="Password" />
          <button onClick={login}>Sign in</button>
        </div>
        {authError && <p className="soc-error">{authError}</p>}
      </section>
    )
  }

  const det = data?.detections
  const inc = data?.incidents
  const camp = data?.campaigns
  const em = data?.emerging
  const infra = data?.infrastructure
  const feeds = data?.feeds
  const geo = infra?.geography
  const vol = det?.volume_series?.counts || []
  const volMax = Math.max(1, ...vol)

  return (
    <section className="soc-panel glass-card">
      <div className="dash-header">
        <h2>Global Threat Dashboard</h2>
        <div className="hunt-actions">
          {RANGES.map(r => (
            <button key={r}
                    className={range === r ? 'primary' : ''}
                    onClick={() => setRange(r)}>{r}</button>
          ))}
          <button onClick={doExport} disabled={loading}>Export JSON</button>
        </div>
      </div>
      {data && (
        <p className="soc-muted">
          Generated {new Date((data.generated_at || 0) * 1000).toLocaleString()} ·
          org {data.org_id} · range {data.range} · all counts from stored data
        </p>
      )}
      {loading && <p className="soc-muted">Loading…</p>}
      {error && <p className="soc-error">{error}</p>}

      {data && (
        <>
        <div className="dash-kpis">
          <div className="pg-stat dash-kpi">
            <div className="pg-stat__label">Detections ({data.range})</div>
            <div className="pg-stat__value">{det?.total ?? 0}</div>
            <div className="pg-stat__hint">investigations in range</div>
          </div>
          <div className="pg-stat dash-kpi">
            <div className="pg-stat__label">Open incidents</div>
            <div className="pg-stat__value" style={{ color: (inc?.open_backlog ?? 0) > 0 ? 'var(--pg-warning)' : undefined }}>
              {inc?.open_backlog ?? 0}
            </div>
            <div className="pg-stat__hint">{inc?.in_range ?? 0} created in range</div>
          </div>
          <div className="pg-stat dash-kpi">
            <div className="pg-stat__label">Campaigns</div>
            <div className="pg-stat__value">{camp?.distinct_campaigns ?? 0}</div>
            <div className="pg-stat__hint">{camp?.observations ?? 0} observations</div>
          </div>
          <div className="pg-stat dash-kpi">
            <div className="pg-stat__label">Emerging threats</div>
            <div className="pg-stat__value" style={{ color: (em?.total ?? 0) > 0 ? 'var(--pg-accent)' : undefined }}>
              {em?.total ?? 0}
            </div>
            <div className="pg-stat__hint">candidates under evaluation</div>
          </div>
          <div className="pg-stat dash-kpi">
            <div className="pg-stat__label">Intel indicators</div>
            <div className="pg-stat__value">{intel?.summary?.indicators_indexed ?? '—'}</div>
            <div className="pg-stat__hint">normalized, deduplicated</div>
          </div>
        </div>
        <div className="dash-grid">
          {/* Detections */}
          <Section title="Threat detections" unavailable={det?.available === false ? det.reason : undefined}>
            <p><strong>{det?.total ?? 0}</strong> investigations in range
               {det?.avg_risk_score != null && <> · avg risk {det.avg_risk_score}</>}
               {det?.email_high_risk ? <> · <strong>{det.email_high_risk}</strong> high-risk emails</> : null}
            </p>
            <CountMap title="By modality" data={det?.by_kind} />
            <CountMap title="Risk distribution" data={det?.risk_distribution} />
            {vol.length > 1 && (
              <div className="dash-block">
                <h4>Investigation volume</h4>
                <div className="dash-vol">
                  {vol.map((v, i) => (
                    <div key={i} className="dash-vol__col" title={`${v} in bucket ${i + 1}`}>
                      <div className="dash-vol__bar" style={{ height: `${Math.max(4, (v / volMax) * 80)}px` }} />
                    </div>
                  ))}
                </div>
              </div>
            )}
          </Section>

          {/* SOC incidents */}
          <Section title="SOC incidents" unavailable={inc?.available === false ? inc.reason : undefined}>
            <p><strong>{inc?.in_range ?? 0}</strong> created in range ·
               <strong> {inc?.open_backlog ?? 0}</strong> open backlog</p>
            <CountMap title="By state" data={inc?.by_state} />
            <CountMap title="By severity" data={inc?.by_severity} />
            {(inc?.recent || []).length > 0 && (
              <div className="dash-block">
                <h4>Recent</h4>
                <ul>
                  {(inc?.recent || []).map(i => (
                    <li key={i.incident_id}>{i.title} — {i.state}/{i.severity}</li>
                  ))}
                </ul>
              </div>
            )}
          </Section>

          {/* Campaigns */}
          <Section title="Active campaigns" unavailable={camp?.available === false ? camp.reason : undefined}>
            <p><strong>{camp?.observations ?? 0}</strong> observations ·
               {camp?.distinct_domains ?? 0} domains · {camp?.distinct_campaigns ?? 0} campaigns</p>
            {(camp?.top_campaigns || []).length > 0 && (
              <div className="dash-block">
                <h4>Top campaigns</h4>
                <ul>
                  {(camp?.top_campaigns || []).map(c => (
                    <li key={c.campaign_id}><code>{c.campaign_id}</code> — {c.observations} obs</li>
                  ))}
                </ul>
              </div>
            )}
          </Section>

          {/* Emerging threats */}
          <Section title="Emerging threats" unavailable={em?.available === false ? em.reason : undefined}>
            <p><strong>{em?.total ?? 0}</strong> candidates{em?.disclaimer ? ` — ${em.disclaimer}` : ''}</p>
            <CountMap title="By label" data={em?.by_label} />
            {(em?.top || []).length > 0 && (
              <div className="dash-block">
                <h4>Top candidates</h4>
                <ul>
                  {(em?.top || []).map(c => (
                    <li key={c.candidate_id}>
                      <code>{c.candidate_id}</code> score {c.score?.toFixed?.(2)} — {c.domains} domains ({c.trajectory})
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </Section>

          {/* Infrastructure */}
          <Section title="Infrastructure" unavailable={infra?.available === false ? infra.reason : undefined}>
            <p><strong>{infra?.observations ?? 0}</strong> observations ·
               {infra?.distinct_domains ?? 0} domains ·
               {infra?.change_events ?? 0} change events</p>
            <CountMap title="Collection status" data={infra?.by_collection_status} />
            {geo && (
              <div className="dash-block">
                <h4>Geography (inferred)</h4>
                {geo.available === false || !(geo.by_country || []).length ? (
                  <p className="dash-empty">No geographic data in range.</p>
                ) : (
                  <>
                    <CountMap title="ASN registration country" data={Object.fromEntries((geo.by_country || []).map(c => [c.country || '?', c.observations || 0]))} />
                    <p className="soc-muted">{geo.note}</p>
                  </>
                )}
              </div>
            )}
          </Section>

          {/* Feed health */}
          <Section title="Threat feed health" unavailable={feeds?.available === false ? feeds.reason : undefined}>
            {feeds?.summary && (
              <CountMap title="Source freshness" data={feeds.summary as Record<string, number>} />
            )}
            {feeds?.index && (
              <p className="soc-muted">
                Index: {String((feeds.index as Record<string, unknown>).total_urls ?? '?')} URLs ·{' '}
                {String((feeds.index as Record<string, unknown>).total_domains ?? '?')} domains
              </p>
            )}
            {feeds?.caveat && <p className="soc-muted">{feeds.caveat}</p>}
          </Section>

          {/* M42 — Intelligence fusion */}
          <Section title="Intelligence fusion"
                   unavailable={!intel?.summary && !intel?.sources ? 'fusion endpoints unavailable' : undefined}>
            {intel?.summary && (
              <p className="soc-muted">
                {intel.summary.indicators_indexed ?? 0} normalized indicators ·{' '}
                {intel.summary.ingestion_runs ?? 0} ingestion runs · scope {intel.summary.scope}
              </p>
            )}
            {intel?.summary?.by_type && (
              <CountMap title="Indicators by type"
                        data={intel.summary.by_type as Record<string, number>} />
            )}
            {intel?.sources?.sources && (
              <div className="dash-block">
                <h4>Source reliability (ingestion stats — not accuracy)</h4>
                <ul>
                  {Object.entries(intel.sources.sources).map(([name, s]) => (
                    <li key={name}>
                      <strong>{name}</strong> — {s.label || 'unknown'} ·{' '}
                      {s.feed_status || `${s.accepted ?? 0}/${s.received ?? 0} accepted`}
                      {s.freshness ? ` · ${s.freshness}` : ''}
                      {s.invalid_ratio ? ` · ${(s.invalid_ratio * 100).toFixed(1)}% invalid` : ''}
                      {s.entries_indexed != null ? ` · ${s.entries_indexed} indexed` : ''}
                    </li>
                  ))}
                </ul>
                {Object.values(intel.sources.sources)[0]?.note && (
                  <p className="soc-muted">{Object.values(intel.sources.sources)[0].note}</p>
                )}
              </div>
            )}
          </Section>

          {/* M44 — Attack surface */}
          <Section title="Attack surface (passive)"
                   unavailable={!surface ? 'attack-surface endpoints unavailable' : undefined}>
            {surface && (
              <>
                <p className="soc-muted">
                  {surface.watchlists ?? 0} watchlists · brands:{' '}
                  {(surface.brands || []).join(', ') || '—'} ·{' '}
                  {surface.jobs?.active ?? 0}/{surface.jobs?.total ?? 0} jobs active
                </p>
                <p>
                  <strong>{surface.candidates?.total ?? 0}</strong> brand candidates
                  {surface.candidates?.stale_count ? ` · ${surface.candidates.stale_count} stale` : ''}
                </p>
                {surface.candidates?.by_status && (
                  <CountMap title="Candidates by status"
                            data={surface.candidates.by_status as Record<string, number>} />
                )}
                {surface.note && <p className="soc-muted">{surface.note}</p>}
              </>
            )}
          </Section>
        </div>
        </>
      )}

      {!data && !loading && !error && (
        <p className="dash-empty">No data loaded.</p>
      )}
    </section>
  )
}
