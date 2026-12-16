import { useState } from 'react'
import DataTable, { type Column } from './DataTable'
import './IntelPanel.css'

interface FeedSource {
  status?: string
  freshness?: string
  last_success?: number | null
  entries_indexed?: number | null
  age_seconds?: number | null
  reason?: string | null
}

interface FeedHealth {
  sources?: Record<string, FeedSource>
  summary?: Record<string, number>
  caveat?: string
}

interface EvidenceRecord {
  _id: string
  scan_id: string
  engine: string
  evidence_type: string
  finding: string
  confidence?: string | null
  timestamp?: number
}

interface FeedbackRecord {
  _id: string
  scan_id: string
  verdict: string
  analyst: string
  review_status?: string
  submitted_at?: number
}

interface FeedRow {
  name: string
  status?: string
  freshness?: string
  entries?: number | null
  age?: number | null
}

const FRESH_CLASS: Record<string, string> = {
  fresh: 'intel-badge--fresh',
  aging: 'intel-badge--aging',
  stale: 'intel-badge--stale',
  empty: 'intel-badge--stale',
  unavailable: 'intel-badge--down',
  never_synced: 'intel-badge--down',
}

export default function IntelPanel() {
  const [feeds, setFeeds] = useState<FeedHealth | null>(null)
  const [feedsError, setFeedsError] = useState<string | null>(null)
  const [scanId, setScanId] = useState('')
  const [evidence, setEvidence] = useState<EvidenceRecord[] | null>(null)
  const [feedback, setFeedback] = useState<FeedbackRecord[] | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [verdict, setVerdict] = useState('false_positive')
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const [token, setToken] = useState<string | null>(null)

  // Evidence and feedback records contain analyst identities — they require
  // a signed analyst token (M24). The token is obtained via /api/login/ and
  // held in component state only (never persisted, never logged).
  const ensureToken = async (): Promise<string | null> => {
    if (token) return token
    if (!username.trim() || !password) return null
    const login = await fetch('/api/login/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: username.trim(), password }),
    })
    if (!login.ok) return null
    const { token: t } = await login.json()
    setToken(t)
    return t as string
  }

  const feedRows: FeedRow[] = feeds?.sources
    ? Object.entries(feeds.sources).map(([name, s]) => ({
        name, status: s.status, freshness: s.freshness,
        entries: s.entries_indexed, age: s.age_seconds,
      }))
    : []

  const feedCols: Column<FeedRow>[] = [
    { key: 'src', header: 'Source', sortable: true, value: r => r.name,
      render: r => <code>{r.name}</code> },
    { key: 'status', header: 'Status', sortable: true, value: r => r.status || '',
      render: r => r.status || '—' },
    { key: 'fresh', header: 'Freshness', sortable: true, value: r => r.freshness || '',
      render: r => r.freshness
        ? <span className={`intel-badge ${FRESH_CLASS[r.freshness] || ''}`}>{r.freshness}</span>
        : '—' },
    { key: 'entries', header: 'Entries', sortable: true, value: r => r.entries ?? -1,
      render: r => r.entries ?? '—' },
    { key: 'age', header: 'Age (s)', sortable: true, value: r => r.age ?? -1,
      render: r => r.age != null ? `${Math.round(r.age)}` : '—' },
  ]

  const authHeaders = (t: string) => ({ Authorization: `Bearer ${t}` })

  const loadFeeds = async () => {
    setBusy(true); setFeedsError(null)
    try {
      const res = await fetch('/api/intel/feeds/')
      if (!res.ok) throw new Error(String(res.status))
      setFeeds(await res.json())
    } catch {
      setFeedsError('Feed health unavailable — is the backend running?')
    } finally { setBusy(false) }
  }

  const loadEvidence = async () => {
    const id = scanId.trim()
    if (!id) return
    setBusy(true); setMessage(null)
    try {
      const t = await ensureToken()
      if (!t) {
        setMessage('Analyst username and password are required to view evidence and feedback.')
        return
      }
      const h = authHeaders(t)
      const [ev, fb] = await Promise.all([
        fetch(`/api/intel/evidence/?scan_id=${encodeURIComponent(id)}`, { headers: h }),
        fetch(`/api/intel/feedback/?scan_id=${encodeURIComponent(id)}`, { headers: h }),
      ])
      if (ev.status === 401 || fb.status === 401) {
        setToken(null)
        setMessage('Session expired — re-enter analyst credentials.')
        return
      }
      if (ev.ok) setEvidence((await ev.json()).records || [])
      if (fb.ok) setFeedback((await fb.json()).feedback || [])
      if (!ev.ok && !fb.ok) setMessage('Evidence lookup failed.')
    } catch {
      setMessage('Evidence lookup failed.')
    } finally { setBusy(false) }
  }

  const submitFeedback = async () => {
    const id = scanId.trim()
    if (!id || !username.trim() || !password) {
      setMessage('Scan ID, username and password are required.')
      return
    }
    setBusy(true); setMessage(null)
    try {
      const t = await ensureToken()
      if (!t) { setMessage('Login failed — check credentials.'); return }
      const res = await fetch('/api/intel/feedback/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${t}` },
        body: JSON.stringify({ scan_id: id, verdict, analyst: username.trim(), note: note || null }),
      })
      const data = await res.json()
      if (!res.ok) { setMessage(data.detail || 'Feedback submission failed.'); return }
      setMessage(data.duplicate
        ? 'Feedback already recorded for this scan/analyst (unchanged).'
        : 'Feedback recorded.')
      loadEvidence()
    } catch {
      setMessage('Feedback submission failed.')
    } finally { setBusy(false) }
  }

  return (
    <section className="intel-panel glass-card" aria-labelledby="intel-panel-heading">
      <header className="intel-panel__header">
        <div>
          <p className="intel-panel__eyebrow">ANALYST OPERATIONS</p>
          <h2 id="intel-panel-heading">INTELLIGENCE MANAGEMENT</h2>
          <p>
            Threat-feed health, scan evidence and analyst feedback.
            Evidence and feedback require analyst login (signed token);
            feedback is stored as an auditable dataset — it never retrains models.
          </p>
        </div>
      </header>

      <div className="intel-panel__section">
        <h3>Threat feed health</h3>
        <button type="button" className="pg-btn" onClick={loadFeeds} disabled={busy}>
          {feeds ? 'Refresh' : 'Load feed status'}
        </button>
        {feedsError && <p className="intel-panel__muted">{feedsError}</p>}
        {feeds?.sources && (
          <DataTable columns={feedCols} rows={feedRows} rowKey={r => r.name}
                     searchable={false} pageSize={20}
                     emptyTitle="No feed sources reported" />
        )}
        {feeds?.caveat && <p className="intel-panel__caveat">{feeds.caveat}</p>}
      </div>

      <div className="intel-panel__section">
        <h3>Evidence &amp; feedback</h3>
        <div className="intel-panel__controls">
          <input
            type="text" value={scanId}
            onChange={e => setScanId(e.target.value)}
            placeholder="Scan ID"
            aria-label="Scan ID"
            className="pg-input"
          />
          <button type="button" className="pg-btn pg-btn--primary" onClick={loadEvidence} disabled={busy || !scanId.trim()}>
            Lookup
          </button>
        </div>

        {evidence && (
          <>
            <h4>Evidence ({evidence.length})</h4>
            {evidence.length === 0 && <p className="intel-panel__muted">No evidence records for this scan.</p>}
            <ul className="intel-panel__list">
              {evidence.slice(0, 25).map(r => (
                <li key={r._id}>
                  <code>{r.engine}</code> · {r.evidence_type} · {r.finding}
                  {r.confidence && <span className="intel-panel__muted"> ({r.confidence})</span>}
                </li>
              ))}
            </ul>
          </>
        )}

        {feedback && feedback.length > 0 && (
          <>
            <h4>Feedback ({feedback.length})</h4>
            <ul className="intel-panel__list">
              {feedback.map(f => (
                <li key={f._id}>
                  <strong>{f.verdict}</strong> by {f.analyst}
                  {f.review_status && <span className="intel-panel__muted"> · {f.review_status}</span>}
                </li>
              ))}
            </ul>
          </>
        )}

        <div className="intel-panel__controls">
          <input type="text" value={username} onChange={e => setUsername(e.target.value)}
            placeholder="Analyst username" aria-label="Analyst username" className="pg-input" />
          <input type="password" value={password} onChange={e => setPassword(e.target.value)}
            placeholder="Password" aria-label="Analyst password" className="pg-input" />
          <select value={verdict} onChange={e => setVerdict(e.target.value)} aria-label="Verdict" className="pg-input">
            <option value="false_positive">False positive</option>
            <option value="confirmed_phishing">Confirmed phishing</option>
            <option value="uncertain">Uncertain</option>
          </select>
          <input type="text" value={note} onChange={e => setNote(e.target.value)}
            placeholder="Note (optional)" aria-label="Feedback note" className="pg-input" />
          <button type="button" className="pg-btn pg-btn--primary" onClick={submitFeedback} disabled={busy}>
            Submit feedback
          </button>
        </div>
        {message && <p className="intel-panel__muted">{message}</p>}
      </div>
    </section>
  )
}
