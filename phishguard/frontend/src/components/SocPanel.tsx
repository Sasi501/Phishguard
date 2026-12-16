import { useCallback, useEffect, useState } from 'react'
import './SocPanel.css'

interface Incident {
  incident_id: string
  title: string
  description?: string
  severity: string
  priority: string
  state: string
  creator: string
  assignee?: string
  url?: string
  campaign_id?: string
  created_at: number
  updated_at: number
  closed_at?: number | null
  involved?: boolean
  can_act?: boolean
  adjudication?: { verdict: string; rationale?: string } | null
}

interface TimelineEvent {
  _id?: string
  ts: number
  actor: string
  action: string
  from?: string
  to?: string
  verdict?: string
  assignee?: string
  reason?: string
}

interface Note {
  note_id: string
  author: string
  kind: string
  body: string
  created_at: number
  updated_at: number
  edit_count: number
}

interface EvidenceRef {
  ref_id: string
  evidence_id?: string | null
  scan_id?: string | null
  kind: string
  note?: string
  added_by: string
  added_at: number
  adjudicated?: { verdict: string } | null
}

interface Overview {
  role: string
  total: number
  by_state: Record<string, number>
  by_severity: Record<string, number>
  open_count: number
  oldest_open_age_seconds?: number | null
  recent?: { incident_id: string; title: string; state: string;
             severity: string; assignee?: string; updated_at: number }[]
}

interface Detail {
  incident: Incident & { evidence_refs?: EvidenceRef[]; forensic_report_id?: string }
  role: string
  involved: boolean
  can_act: boolean
  timeline: TimelineEvent[]
  notes: Note[]
  reports: { report_id: string; generated_at: number }[]
}

const STATES = ['open', 'triaged', 'investigating', 'contained', 'closed', 'false_positive']
const NEXT: Record<string, string[]> = {
  open: ['triaged'],
  triaged: ['investigating'],
  investigating: ['contained'],
  contained: ['closed', 'investigating'],
  closed: ['investigating'],
  false_positive: [],
}
const SEV_CLASS: Record<string, string> = {
  critical: 'soc-sev--critical', high: 'soc-sev--high',
  medium: 'soc-sev--medium', low: 'soc-sev--low',
}
const STATE_CLASS: Record<string, string> = {
  open: 'soc-state--open', triaged: 'soc-state--triaged',
  investigating: 'soc-state--investigating', contained: 'soc-state--contained',
  closed: 'soc-state--closed', false_positive: 'soc-state--fp',
}

function fmtTime(ts?: number | null) {
  if (!ts) return '—'
  return new Date(ts * 1000).toLocaleString()
}

export default function SocPanel() {
  const [token, setToken] = useState<string | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [authError, setAuthError] = useState<string | null>(null)

  const [view, setView] = useState<'overview' | 'list' | 'detail'>('overview')
  const [overview, setOverview] = useState<Overview | null>(null)
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [detail, setDetail] = useState<Detail | null>(null)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [stateFilter, setStateFilter] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)

  // create form
  const [newTitle, setNewTitle] = useState('')
  const [newDesc, setNewDesc] = useState('')
  const [newSev, setNewSev] = useState('medium')
  const [newPri, setNewPri] = useState('p3')
  const [newUrl, setNewUrl] = useState('')

  // action forms
  const [assignTo, setAssignTo] = useState('')
  const [noteBody, setNoteBody] = useState('')
  const [noteKind, setNoteKind] = useState('note')
  const [editNoteId, setEditNoteId] = useState<string | null>(null)
  const [editNoteBody, setEditNoteBody] = useState('')
  const [evScanId, setEvScanId] = useState('')
  const [evEvidenceId, setEvEvidenceId] = useState('')
  const [adjVerdict, setAdjVerdict] = useState('false_positive')
  const [adjRationale, setAdjRationale] = useState('')
  const [report, setReport] = useState<Record<string, unknown> | null>(null)
  const [orch, setOrch] = useState<{ runs: any[]; recs: any[]; approvals: any[] } | null>(null)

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
    if (!res.ok) throw new Error(body.detail || `Request failed (${res.status})`)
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

  const refreshOverview = useCallback(async () => {
    if (!token) return
    try { setOverview(await api('/api/soc/overview/')) } catch { /* keep stale */ }
  }, [api, token])

  const refreshList = useCallback(async () => {
    if (!token) return
    try {
      const q = stateFilter ? `?state=${stateFilter}` : ''
      const r = await api(`/api/soc/incidents/${q}`)
      setIncidents(r.incidents || [])
    } catch { /* keep stale */ }
  }, [api, token, stateFilter])

  const openDetail = useCallback(async (id: string) => {
    if (!token) return
    try {
      setDetail(await api(`/api/soc/incidents/${id}/`))
      setSelectedId(id)
      setView('detail')
      setReport(null)
      try {
        const [runs, recs, aps] = await Promise.all([
          api(`/api/soc/orchestration/runs/?incident_id=${id}`),
          api('/api/soc/orchestration/recommendations/'),
          api('/api/soc/orchestration/approvals/'),
        ])
        setOrch({ runs: runs.runs || [], recs: recs.recommendations || [],
                  approvals: aps.approvals || [] })
      } catch { setOrch(null) }
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Load failed') }
  }, [api, token])

  useEffect(() => { refreshOverview() }, [refreshOverview])
  useEffect(() => { if (view === 'list') refreshList() }, [view, refreshList])

  const act = async (fn: () => Promise<unknown>, ok?: string) => {
    setBusy(true); setMessage(null)
    try {
      await fn()
      if (ok) setMessage(ok)
      await refreshOverview()
      if (view === 'list') await refreshList()
      if (selectedId) await openDetail(selectedId)
    } catch (e) {
      setMessage(e instanceof Error ? e.message : 'Action failed')
    } finally { setBusy(false) }
  }

  const createIncident = () => act(async () => {
    await api('/api/soc/incidents/', {
      method: 'POST',
      body: JSON.stringify({
        title: newTitle, description: newDesc, severity: newSev,
        priority: newPri, url: newUrl || null,
        client_request_id: crypto.randomUUID(),
      }),
    })
    setNewTitle(''); setNewDesc(''); setNewUrl('')
    setView('list')
  }, 'Incident created')

  if (!token) {
    return (
      <section className="soc-panel glass-card">
        <h2>SOC Workspace</h2>
        <p className="soc-sub">Sign in with your analyst account to access incidents.</p>
        <div className="soc-login">
          <input placeholder="Username" value={username}
                 onChange={e => setUsername(e.target.value)} />
          <input placeholder="Password" type="password" value={password}
                 onChange={e => setPassword(e.target.value)}
                 onKeyDown={e => e.key === 'Enter' && login()} />
          <button onClick={login} disabled={!username || !password}>Sign in</button>
        </div>
        {authError && <p className="soc-error">{authError}</p>}
      </section>
    )
  }

  const inc = detail?.incident
  const canAct = detail?.can_act
  const isLead = detail?.role === 'lead'

  return (
    <section className="soc-panel glass-card">
      <header className="soc-header">
        <h2>SOC Workspace</h2>
        <div className="soc-header__right">
          <span className="soc-role">{detail?.role ?? overview?.role ?? 'analyst'}</span>
          <button className="soc-link" onClick={() => setToken(null)}>Sign out</button>
        </div>
      </header>
      {message && <p className="soc-message">{message}</p>}

      <nav className="soc-tabs">
        <button className={view === 'overview' ? 'active' : ''}
                onClick={() => setView('overview')}>Overview</button>
        <button className={view === 'list' ? 'active' : ''}
                onClick={() => setView('list')}>Incidents</button>
        {view === 'detail' && <button className="active">Detail</button>}
      </nav>

      {view === 'overview' && overview && (
        <div className="soc-overview">
          <div className="soc-cards">
            <div className="soc-card"><span className="soc-card__num">{overview.total}</span><span>Total</span></div>
            <div className="soc-card"><span className="soc-card__num">{overview.open_count}</span><span>Open</span></div>
            <div className="soc-card"><span className="soc-card__num">{overview.by_severity?.critical || 0}</span><span>Critical</span></div>
            <div className="soc-card"><span className="soc-card__num">{overview.by_severity?.high || 0}</span><span>High</span></div>
          </div>
          <div className="soc-states">
            {STATES.map(s => (
              <span key={s} className={`soc-badge ${STATE_CLASS[s]}`}>
                {s.replace('_', ' ')}: {overview.by_state?.[s] || 0}
              </span>
            ))}
          </div>
          <h3>Recent incidents</h3>
          <div className="table-scroll">
          <table className="soc-table">
            <tbody>
              {(overview.recent || []).map(r => (
                <tr key={r.incident_id}
                    onClick={() => openDetail(r.incident_id)}
                    onKeyDown={e => { if (e.key === 'Enter') openDetail(r.incident_id) }}
                    tabIndex={0}
                    aria-label={`Open incident ${r.title}`}>
                  <td>{r.title}</td>
                  <td><span className={`soc-sev ${SEV_CLASS[r.severity] || ''}`}>{r.severity}</span></td>
                  <td><span className={`soc-badge ${STATE_CLASS[r.state] || ''}`}>{r.state}</span></td>
                  <td>{r.assignee}</td>
                  <td>{fmtTime(r.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        </div>
      )}

      {view === 'list' && (
        <div className="soc-list">
          <div className="soc-create">
            <h3>New incident</h3>
            <input placeholder="Title" value={newTitle}
                   onChange={e => setNewTitle(e.target.value)} />
            <input placeholder="Description" value={newDesc}
                   onChange={e => setNewDesc(e.target.value)} />
            <input placeholder="URL (optional)" value={newUrl}
                   onChange={e => setNewUrl(e.target.value)} />
            <div className="soc-row">
              <select value={newSev} onChange={e => setNewSev(e.target.value)}>
                {['critical', 'high', 'medium', 'low'].map(s => <option key={s}>{s}</option>)}
              </select>
              <select value={newPri} onChange={e => setNewPri(e.target.value)}>
                {['p1', 'p2', 'p3', 'p4'].map(p => <option key={p}>{p}</option>)}
              </select>
              <button onClick={createIncident} disabled={busy || !newTitle.trim()}>Create</button>
            </div>
          </div>
          <div className="soc-filters">
            <select value={stateFilter} onChange={e => setStateFilter(e.target.value)}>
              <option value="">All states</option>
              {STATES.map(s => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}
            </select>
            <button onClick={refreshList}>Refresh</button>
          </div>
          <div className="table-scroll">
          <table className="soc-table">
            <thead><tr><th>Title</th><th>Sev</th><th>Pri</th><th>State</th><th>Assignee</th><th>Updated</th></tr></thead>
            <tbody>
              {incidents.map(i => (
                <tr key={i.incident_id}
                    onClick={() => openDetail(i.incident_id)}
                    onKeyDown={e => { if (e.key === 'Enter') openDetail(i.incident_id) }}
                    tabIndex={0}
                    aria-label={`Open incident ${i.title}`}>
                  <td>{i.title}</td>
                  <td><span className={`soc-sev ${SEV_CLASS[i.severity] || ''}`}>{i.severity}</span></td>
                  <td>{i.priority}</td>
                  <td><span className={`soc-badge ${STATE_CLASS[i.state] || ''}`}>{i.state}</span></td>
                  <td>{i.assignee}</td>
                  <td>{fmtTime(i.updated_at)}</td>
                </tr>
              ))}
              {!incidents.length && <tr><td colSpan={6}>No incidents.</td></tr>}
            </tbody>
          </table>
          </div>
        </div>
      )}

      {view === 'detail' && detail && inc && (
        <div className="soc-detail">
          <button className="soc-link" onClick={() => { setView('list'); setDetail(null) }}>← Back</button>
          <div className="soc-detail__head">
            <h3>{inc.title}</h3>
            <div className="soc-row">
              <span className={`soc-sev ${SEV_CLASS[inc.severity] || ''}`}>{inc.severity}</span>
              <span className={`soc-badge ${STATE_CLASS[inc.state] || ''}`}>{inc.state}</span>
              <span className="soc-pri">{inc.priority}</span>
            </div>
          </div>
          {inc.description && <p className="soc-desc">{inc.description}</p>}
          <div className="soc-meta">
            <span>Creator: {inc.creator}</span>
            <span>Assignee: {inc.assignee}</span>
            {inc.url && <span>URL: {inc.url}</span>}
            {inc.campaign_id && <span>Campaign: {inc.campaign_id}</span>}
            <span>Created: {fmtTime(inc.created_at)}</span>
          </div>
          {inc.adjudication && (
            <p className="soc-adj">Adjudication: <b>{inc.adjudication.verdict}</b>
              {inc.adjudication.rationale ? ` — ${inc.adjudication.rationale}` : ''}</p>
          )}

          {canAct && (
            <div className="soc-actions">
              <div className="soc-row">
                {(NEXT[inc.state] || []).map(to => (
                  <button key={to} disabled={busy}
                          onClick={() => act(() => api(`/api/soc/incidents/${inc.incident_id}/transition/`, {
                            method: 'POST', body: JSON.stringify({ to_state: to, reason: '' }),
                          }), `→ ${to}`)}>
                    {to === 'investigating' && inc.state === 'closed' ? 'Reopen' : `→ ${to}`}
                  </button>
                ))}
              </div>
              <div className="soc-row">
                <input placeholder="Reassign to…" value={assignTo}
                       onChange={e => setAssignTo(e.target.value)} />
                <button disabled={busy || !assignTo}
                        onClick={() => act(() => api(`/api/soc/incidents/${inc.incident_id}/assign/`, {
                          method: 'POST', body: JSON.stringify({ assignee: assignTo }),
                        }), 'Reassigned')}>Assign</button>
              </div>
              {isLead && !['closed', 'false_positive'].includes(inc.state) && (
                <div className="soc-row">
                  <select value={adjVerdict} onChange={e => setAdjVerdict(e.target.value)}>
                    <option value="false_positive">false positive</option>
                    <option value="confirmed_malicious">confirmed malicious</option>
                    <option value="inconclusive">inconclusive</option>
                  </select>
                  <input placeholder="Rationale" value={adjRationale}
                         onChange={e => setAdjRationale(e.target.value)} />
                  <button disabled={busy}
                          onClick={() => act(() => api(`/api/soc/incidents/${inc.incident_id}/adjudicate/`, {
                            method: 'POST',
                            body: JSON.stringify({ verdict: adjVerdict, rationale: adjRationale }),
                          }), 'Adjudicated')}>Adjudicate</button>
                </div>
              )}
            </div>
          )}
          {!canAct && <p className="soc-note">You are not involved in this incident — view only.</p>}

          <div className="soc-grid">
            <div className="soc-col">
              <h4>Timeline</h4>
              <ul className="soc-timeline">
                {detail.timeline.map((e, i) => (
                  <li key={e._id || i}>
                    <span className="soc-ts">{fmtTime(e.ts)}</span>
                    <b>{e.actor}</b> {e.action}
                    {e.from && e.to ? ` (${e.from} → ${e.to})` : ''}
                    {e.verdict ? ` — ${e.verdict}` : ''}
                    {e.assignee ? ` → ${e.assignee}` : ''}
                  </li>
                ))}
              </ul>

              <h4>Analyst notes</h4>
              <ul className="soc-notes">
                {detail.notes.map(n => (
                  <li key={n.note_id}>
                    {editNoteId === n.note_id ? (
                      <div>
                        <textarea value={editNoteBody}
                                  onChange={e => setEditNoteBody(e.target.value)} />
                        <button onClick={() => act(async () => {
                          await api(`/api/soc/notes/${n.note_id}/`, {
                            method: 'PUT', body: JSON.stringify({ body: editNoteBody }),
                          })
                          setEditNoteId(null)
                        }, 'Note updated')}>Save</button>
                        <button onClick={() => setEditNoteId(null)}>Cancel</button>
                      </div>
                    ) : (
                      <div>
                        <div className="soc-note__meta">
                          <b>{n.author}</b> · {n.kind} · {fmtTime(n.created_at)}
                          {n.edit_count > 0 && ` · edited ×${n.edit_count}`}
                          {(n.author === username || isLead) && (
                            <button className="soc-link"
                                    onClick={() => { setEditNoteId(n.note_id); setEditNoteBody(n.body) }}>edit</button>
                          )}
                        </div>
                        <p>{n.body}</p>
                      </div>
                    )}
                  </li>
                ))}
              </ul>
              <div className="soc-row">
                <select value={noteKind} onChange={e => setNoteKind(e.target.value)}>
                  <option value="note">note</option>
                  <option value="observation">observation</option>
                  <option value="ioc">IOC</option>
                </select>
                <input placeholder="Add note…" value={noteBody}
                       onChange={e => setNoteBody(e.target.value)} />
                <button disabled={busy || !noteBody.trim()}
                        onClick={() => act(async () => {
                          await api(`/api/soc/incidents/${inc.incident_id}/notes/`, {
                            method: 'POST', body: JSON.stringify({ body: noteBody, kind: noteKind }),
                          })
                          setNoteBody('')
                        }, 'Note added')}>Add</button>
              </div>
            </div>

            <div className="soc-col">
              <h4>Evidence</h4>
              <ul className="soc-evidence">
                {(inc.evidence_refs || []).map(r => (
                  <li key={r.ref_id}>
                    <code>{r.evidence_id || r.scan_id || r.ref_id}</code>
                    <span className="soc-note__meta"> {r.kind} · {r.added_by} · {fmtTime(r.added_at)}</span>
                    {r.adjudicated && <span className="soc-badge soc-state--fp">{r.adjudicated.verdict}</span>}
                    {r.note && <p>{r.note}</p>}
                  </li>
                ))}
                {!inc.evidence_refs?.length && <li className="soc-empty">No evidence linked.</li>}
              </ul>
              <div className="soc-row">
                <input placeholder="scan_id" value={evScanId}
                       onChange={e => setEvScanId(e.target.value)} />
                <input placeholder="evidence_id" value={evEvidenceId}
                       onChange={e => setEvEvidenceId(e.target.value)} />
                <button disabled={busy || (!evScanId && !evEvidenceId)}
                        onClick={() => act(() => api(`/api/soc/incidents/${inc.incident_id}/evidence/`, {
                          method: 'POST',
                          body: JSON.stringify({ scan_id: evScanId || null, evidence_id: evEvidenceId || null, kind: 'scan' }),
                        }), 'Evidence linked')}>Link</button>
              </div>

              <h4>Forensic report</h4>
              {detail.reports.length > 0 && (
                <p className="soc-note">Latest: <code>{detail.reports[detail.reports.length - 1].report_id}</code></p>
              )}
              <button disabled={busy}
                      onClick={() => act(async () => {
                        const r = await api(`/api/soc/incidents/${inc.incident_id}/report/`, { method: 'POST' })
                        setReport(r.report)
                      }, 'Report generated')}>Generate report</button>
              {report && (
                <details className="soc-report">
                  <summary>Report {String(report.report_id)}</summary>
                  <pre>{JSON.stringify(report, null, 2).slice(0, 6000)}</pre>
                </details>
              )}

              <h4>Orchestration</h4>
              <button disabled={busy}
                      onClick={() => act(async () => {
                        await api('/api/soc/orchestration/runs/', {
                          method: 'POST',
                          body: JSON.stringify({
                            workflow_id: 'investigation_triage',
                            incident_id: inc.incident_id,
                            client_request_id: crypto.randomUUID(),
                          }),
                        })
                      }, 'Triage run started')}>Run triage</button>
              {(orch?.runs || []).filter(r => r.incident_id === inc.incident_id).map(r => (
                <div key={r.run_id} className="soc-note">
                  <p><b>{r.workflow_id}</b> — {r.status}
                     {r.failure_reason ? ` (${r.failure_reason})` : ''} ·{' '}
                     {fmtTime(r.started_at)}{r.status === 'running' && (
                       <button className="soc-link" onClick={() => act(() =>
                         api(`/api/soc/orchestration/runs/${r.run_id}/cancel/`,
                             { method: 'POST' }), 'Run cancelled')}>cancel</button>
                     )}
                  </p>
                  {(r.findings || []).slice(0, 3).map((f: any, i: number) => (
                    <p key={i} className="soc-muted">• {f.finding} ({f.confidence})</p>
                  ))}
                </div>
              ))}
              {(orch?.recs || []).filter(r =>
                (orch?.runs || []).some(run => run.run_id === r.run_id &&
                  run.incident_id === inc.incident_id)).map(rec => {
                const ap = (orch?.approvals || []).find(a =>
                  a.recommendation_id === rec.recommendation_id &&
                  a.status === 'pending')
                return (
                  <div key={rec.recommendation_id} className="soc-note">
                    <p><b>{rec.kind}</b> — {rec.reason}
                       <span className="soc-badge">{rec.approval_status}</span></p>
                    {rec.action && rec.status === 'pending' && !ap && (
                      <button className="soc-link" disabled={busy}
                              onClick={() => act(() => api(
                                `/api/soc/orchestration/recommendations/${rec.recommendation_id}/request-approval/`,
                                { method: 'POST' }), 'Approval requested')}>request approval</button>
                    )}
                    {ap && (
                      <span>
                        <button className="soc-link" disabled={busy}
                                onClick={() => act(() => api(
                                  `/api/soc/orchestration/approvals/${ap.approval_id}/decide/`,
                                  { method: 'POST',
                                    body: JSON.stringify({ approve: true }) }),
                                  'Approved')}>approve</button>{' '}
                        <button className="soc-link" disabled={busy}
                                onClick={() => act(() => api(
                                  `/api/soc/orchestration/approvals/${ap.approval_id}/decide/`,
                                  { method: 'POST',
                                    body: JSON.stringify({ approve: false }) }),
                                  'Rejected')}>reject</button>
                      </span>
                    )}
                    {rec.status === 'executed' && (
                      <span className="soc-badge soc-state--fp">executed</span>)}
                    {rec.approval_status === 'approved' && rec.status === 'pending' && (
                      <button className="soc-link" disabled={busy}
                              onClick={() => act(() => api(
                                `/api/soc/orchestration/recommendations/${rec.recommendation_id}/execute/`,
                                { method: 'POST' }), 'Executed')}>execute</button>
                    )}
                  </div>
                )
              })}
            </div>
          </div>
        </div>
      )}
    </section>
  )
}
