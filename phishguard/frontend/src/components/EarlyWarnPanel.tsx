import { useCallback, useEffect, useState } from 'react'
import './SocPanel.css'

/* M54 — Campaign early-warning dashboard.
 * Talks to /api/earlywarn/* with analyst-token auth.
 * Candidates are EMERGING SUSPICION — never verified threats until
 * analyst-confirmed or incident-linked. */

type Indicator = {
  type: string; weight: number; domains?: string[]; domain_count?: number
  evidence?: Record<string, unknown>; campaign_ids?: string[]; sources?: string[]
}
type Candidate = {
  candidate_id: string; score?: number; label?: string; status?: string
  corroboration?: number; member_domains?: string[]; indicators?: Indicator[]
  growth?: { domains_total?: number; active_24h?: number; trajectory?: string }
  horizon_hours?: number; last_seen?: number; first_seen?: number
  linked_incidents?: string[]
  prediction?: { is_verified_threat?: boolean; claim?: string; horizon_hours?: number }
  my_feedback?: { verdict?: string; note?: string } | null
}
type Dashboard = {
  total_candidates?: number; by_label?: Record<string, number>
  top_candidates?: { candidate_id: string; score?: number; label?: string;
    domains?: number; corroboration?: number; trajectory?: string }[]
  disclaimer?: string
}
type EvalResult = Record<string, unknown>

export default function EarlyWarnPanel() {
  const [token, setToken] = useState<string | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [authError, setAuthError] = useState<string | null>(null)

  const [dash, setDash] = useState<Dashboard | null>(null)
  const [cands, setCands] = useState<Candidate[]>([])
  const [selected, setSelected] = useState<Candidate | null>(null)
  const [evalRes, setEvalRes] = useState<EvalResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const [verdict, setVerdict] = useState('watching')
  const [note, setNote] = useState('')

  const api = useCallback(async (path: string, opts: RequestInit = {}) => {
    const res = await fetch(path, {
      ...opts,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(opts.headers || {}),
      },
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

  const refresh = useCallback(async () => {
    if (!token) return
    try {
      const [d, c] = await Promise.all([
        api('/api/earlywarn/dashboard/'),
        api('/api/earlywarn/candidates/?limit=50'),
      ])
      setDash(d); setCands(c.candidates || [])
    } catch (e) {
      setMessage(e instanceof Error ? e.message : 'Load failed')
    }
  }, [api, token])

  useEffect(() => { void refresh() }, [refresh])

  const runScan = async () => {
    setBusy(true); setMessage(null)
    try {
      const r = await api('/api/earlywarn/scan/', { method: 'POST', body: '{}' })
      setMessage(`Scan complete — ${r.candidates?.length ?? 0} candidates from ${r.clusters ?? 0} clusters`)
      await refresh()
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Scan failed') }
    finally { setBusy(false) }
  }

  const openCandidate = async (cid: string) => {
    setBusy(true); setMessage(null)
    try {
      const r = await api(`/api/earlywarn/candidates/${cid}/`)
      setSelected(r.candidate)
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Load failed') }
    finally { setBusy(false) }
  }

  const submitFeedback = async () => {
    if (!selected) return
    setBusy(true); setMessage(null)
    try {
      await api(`/api/earlywarn/candidates/${selected.candidate_id}/feedback/`, {
        method: 'POST',
        body: JSON.stringify({ verdict, note }),
      })
      setMessage(`Feedback recorded: ${verdict}`)
      await openCandidate(selected.candidate_id)
      await refresh()
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Feedback failed') }
    finally { setBusy(false) }
  }

  const runEval = async () => {
    setBusy(true); setMessage(null)
    try { setEvalRes(await api('/api/earlywarn/evaluate/?max_days=30')) }
    catch (e) { setMessage(e instanceof Error ? e.message : 'Evaluation failed') }
    finally { setBusy(false) }
  }

  if (!token) {
    return (
      <section className="soc-panel glass-card">
        <h2>Campaign Early Warning</h2>
        <p>Sign in with an analyst account to view emerging campaign candidates.</p>
        <div className="soc-login">
          <input value={username} onChange={e => setUsername(e.target.value)} placeholder="Username" />
          <input type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder="Password" />
          <button onClick={login}>Sign in</button>
        </div>
        {authError && <p className="soc-error">{authError}</p>}
      </section>
    )
  }

  return (
    <section className="soc-panel glass-card">
      <h2>Campaign Early Warning</h2>
      <p className="soc-muted">
        Emerging suspicion only — candidates require analyst confirmation
        or incident linkage before being treated as verified threats.
      </p>
      {message && <p className="soc-error">{message}</p>}

      <div className="hunt-actions">
        <button className="primary" disabled={busy} onClick={runScan}>
          {busy ? 'Working…' : 'Run detection scan'}
        </button>
        <button disabled={busy} onClick={runEval}>Historical evaluation</button>
      </div>

      {dash && (
        <div className="hunt-results">
          <p>
            <strong>{dash.total_candidates ?? 0}</strong> candidates ·
            {' '}{Object.entries(dash.by_label || {}).map(([k, v]) => `${k}: ${v}`).join(' · ')}
          </p>
        </div>
      )}

      <h3>Candidates</h3>
      <div className="table-scroll">
      <table className="hunt-table">
        <thead><tr><th>Score</th><th>Label</th><th>Domains</th><th>Corr.</th><th>Trajectory</th><th>Last seen</th><th></th></tr></thead>
        <tbody>
          {cands.map(c => (
            <tr key={c.candidate_id}>
              <td>{(c.score ?? 0).toFixed(2)}</td>
              <td>{c.label}</td>
              <td>{c.member_domains?.length ?? 0}</td>
              <td>{c.corroboration ?? 0}</td>
              <td>{c.growth?.trajectory ?? '—'}</td>
              <td>{c.last_seen ? new Date(c.last_seen * 1000).toLocaleString() : '—'}</td>
              <td><button onClick={() => void openCandidate(c.candidate_id)}>inspect</button></td>
            </tr>
          ))}
          {cands.length === 0 && <tr><td colSpan={7}>No candidates yet — run a detection scan.</td></tr>}
        </tbody>
      </table>
      </div>

      {selected && (
        <div className="hunt-pivot">
          <h3>{selected.candidate_id} — score {(selected.score ?? 0).toFixed(2)}</h3>
          <p>
            Label: <strong>{selected.label}</strong> · Corroboration: {selected.corroboration} ·
            Horizon: {selected.horizon_hours}h ·
            {selected.linked_incidents?.length
              ? ` Linked incidents: ${selected.linked_incidents.join(', ')}` : ''}
          </p>
          <p>Domains ({selected.member_domains?.length ?? 0}):</p>
          <ul>
            {(selected.member_domains || []).slice(0, 20).map(d => <li key={d}><code>{d}</code></li>)}
          </ul>
          <h4>Indicators</h4>
          <table className="hunt-table">
            <thead><tr><th>Type</th><th>Weight</th><th>Domains</th><th>Evidence</th></tr></thead>
            <tbody>
              {(selected.indicators || []).map((ind, i) => (
                <tr key={i}>
                  <td>{ind.type}</td>
                  <td>{ind.weight?.toFixed(2)}</td>
                  <td>{ind.domain_count ?? ind.domains?.length ?? 0}</td>
                  <td><code>{JSON.stringify(ind.evidence || {})}</code></td>
                </tr>
              ))}
            </tbody>
          </table>
          {selected.prediction && (
            <p className="soc-muted">
              Prediction claim: {selected.prediction.claim} within{' '}
              {selected.prediction.horizon_hours}h — verified threat:{' '}
              {String(selected.prediction.is_verified_threat)}
            </p>
          )}
          <div className="hunt-actions">
            <select value={verdict} onChange={e => setVerdict(e.target.value)}>
              <option value="watching">watching</option>
              <option value="confirmed">confirmed</option>
              <option value="dismissed">dismissed</option>
            </select>
            <input value={note} onChange={e => setNote(e.target.value)} placeholder="Analyst note (optional)" />
            <button disabled={busy} onClick={submitFeedback}>Submit feedback</button>
          </div>
          {selected.my_feedback && (
            <p className="soc-muted">Your feedback: {selected.my_feedback.verdict} — {selected.my_feedback.note}</p>
          )}
        </div>
      )}

      {evalRes && (
        <div className="hunt-results">
          <h3>Historical evaluation (exploratory)</h3>
          <p>{evalRes.label_note as string}</p>
          <ul>
            <li>Observations: {String(evalRes.observations)} · Campaigns: {String(evalRes.campaigns_seen)} · Established (proxy): {String(evalRes.established_campaigns)}</li>
            <li>Alert events: {String(evalRes.alert_events)} · TP: {String(evalRes.true_positive_events)} · FP: {String(evalRes.false_positive_events)}</li>
            <li>Precision: {String(evalRes.precision)} · Recall: {String(evalRes.recall)} · False-alert rate: {String(evalRes.false_alert_rate)}</li>
            <li>Median lead time: {String(evalRes.median_lead_time_hours)}h (horizon {String(evalRes.horizon_hours)}h)</li>
          </ul>
        </div>
      )}
    </section>
  )
}
