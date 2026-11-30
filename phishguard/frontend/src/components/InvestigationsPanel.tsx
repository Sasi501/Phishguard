import { useCallback, useEffect, useRef, useState } from 'react'
import './InvestigationsPanel.css'

type Kind = 'url' | 'email' | 'document' | 'qr'

interface Investigation {
  investigation_id: string
  kind: string
  client: string
  target: string
  filename?: string
  status: string
  risk: { score: number | null; level: string | null; index: number | null }
  summary: Record<string, unknown>
  modality_ref?: string | null
  soc_incident_id?: string | null
  created_at: number
}

interface Detail extends Investigation {
  report?: Record<string, unknown> | null
}

const KIND_LABELS: Record<string, string> = {
  url: 'URL / Text', email: 'Email (.eml)', document: 'Document',
  image: 'Image', qr: 'QR image', text: 'Text',
}

const RISK_CLASS: Record<string, string> = {
  phishing: 'inv-risk--phishing', high: 'inv-risk--high',
  suspicious: 'inv-risk--suspicious', medium: 'inv-risk--medium',
  safe: 'inv-risk--safe', low: 'inv-risk--safe', inconclusive: 'inv-risk--none',
}

function riskClass(level: string | null | undefined): string {
  return RISK_CLASS[(level || '').toLowerCase()] || 'inv-risk--none'
}

function fmtTime(ts: number): string {
  return ts ? new Date(ts * 1000).toLocaleString() : '—'
}

export default function InvestigationsPanel() {
  const [token, setToken] = useState<string | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [authError, setAuthError] = useState<string | null>(null)

  const [kind, setKind] = useState<Kind>('url')
  const [url, setUrl] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)

  const [items, setItems] = useState<Investigation[]>([])
  const [detail, setDetail] = useState<Detail | null>(null)
  const [incidentTitle, setIncidentTitle] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)

  const api = useCallback(async (path: string, opts: RequestInit = {}, json = false) => {
    const res = await fetch(path, {
      ...opts,
      headers: {
        ...(json ? { 'Content-Type': 'application/json' } : {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    })
    if (res.status === 401) { setToken(null); throw new Error('Session expired — sign in again') }
    const body = await res.json().catch(() => ({}))
    if (!res.ok) throw new Error((body as Record<string, string>).detail || `Request failed (${res.status})`)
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
      const r = await api('/api/investigations/?limit=100')
      setItems(r.investigations || [])
    } catch { /* keep stale */ }
  }, [api, token])

  useEffect(() => { refresh() }, [refresh])

  const submit = async () => {
    setBusy(true); setMessage(null); setDetail(null)
    try {
      const form = new FormData()
      form.append('client', 'web')
      if (kind === 'url') {
        form.append('kind', 'url')
        form.append('url', url.trim())
      } else {
        if (!file) throw new Error('Choose a file to submit')
        form.append('kind', kind === 'qr' ? 'qr' : kind === 'email' ? 'email' : 'document')
        form.append('file', file)
      }
      const res = await fetch('/api/investigations/', {
        method: 'POST',
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        body: form,
      })
      if (res.status === 401) { setToken(null); throw new Error('Session expired — sign in again') }
      const body = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error((body as Record<string, string>).detail || `Submit failed (${res.status})`)
      const inv = (body as { investigation: Detail }).investigation
      setDetail(inv)
      setMessage(`Investigation ${inv.investigation_id} recorded`)
      setUrl(''); setFile(null)
      if (fileRef.current) fileRef.current.value = ''
      await refresh()
    } catch (e) {
      setMessage(e instanceof Error ? e.message : 'Submit failed')
    } finally { setBusy(false) }
  }

  const openDetail = async (id: string) => {
    try {
      const r = await api(`/api/investigations/${id}/`)
      setDetail(r.investigation)
      setIncidentTitle('')
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Load failed') }
  }

  const linkIncident = async () => {
    if (!detail) return
    setBusy(true); setMessage(null)
    try {
      const r = await api(`/api/investigations/${detail.investigation_id}/incident/`, {
        method: 'POST',
        body: JSON.stringify({ title: incidentTitle }),
      }, true)
      setMessage(`SOC incident ${r.incident_id} linked`)
      await openDetail(detail.investigation_id)
      await refresh()
    } catch (e) {
      setMessage(e instanceof Error ? e.message : 'Link failed')
    } finally { setBusy(false) }
  }

  if (!token) {
    return (
      <section className="inv-panel glass-card">
        <h2>Unified Investigations</h2>
        <p className="inv-panel__hint">
          Submit URLs, emails, documents and QR images for normalized
          investigation tracking. Sign in with an analyst account.
        </p>
        <div className="inv-auth">
          <input placeholder="Username" value={username}
                 onChange={e => setUsername(e.target.value)} />
          <input placeholder="Password" type="password" value={password}
                 onChange={e => setPassword(e.target.value)}
                 onKeyDown={e => e.key === 'Enter' && login()} />
          <button onClick={login}>Sign in</button>
          {authError && <span className="inv-error">{authError}</span>}
        </div>
      </section>
    )
  }

  const summary = detail?.summary || {}
  const report = (detail?.report || {}) as Record<string, unknown>
  const fusion = (report.fusion || {}) as Record<string, unknown>
  const narrative = (report.narrative || summary.narrative || '') as string
  const factors = (fusion.factors || summary.top_factors || []) as Array<Record<string, unknown>>

  return (
    <section className="inv-panel glass-card">
      <header className="inv-panel__header">
        <h2>Unified Investigations</h2>
        <button className="inv-panel__signout" onClick={() => setToken(null)}>Sign out</button>
      </header>

      <div className="inv-submit">
        <div className="inv-kinds" role="tablist">
          {(['url', 'email', 'document', 'qr'] as Kind[]).map(k => (
            <button key={k} role="tab" aria-selected={kind === k}
                    className={`inv-kind ${kind === k ? 'inv-kind--active' : ''}`}
                    onClick={() => { setKind(k); setFile(null); setMessage(null) }}>
              {KIND_LABELS[k]}
            </button>
          ))}
        </div>

        {kind === 'url' ? (
          <div className="inv-url-row">
            <input placeholder="https://suspect.example/login"
                   value={url} onChange={e => setUrl(e.target.value)}
                   onKeyDown={e => e.key === 'Enter' && submit()} />
            <button onClick={submit} disabled={busy || !url.trim()}>
              {busy ? 'Analyzing…' : 'Investigate'}
            </button>
          </div>
        ) : (
          <div className="inv-file-row">
            <input ref={fileRef} type="file"
                   accept={kind === 'email' ? '.eml,.msg' :
                           kind === 'qr' ? 'image/*' :
                           '.pdf,.docx,.xlsx,.png,.jpg,.jpeg,.gif,.bmp,.webp,.txt,.html'}
                   onChange={e => setFile(e.target.files?.[0] || null)} />
            <button onClick={submit} disabled={busy || !file}>
              {busy ? 'Analyzing…' : 'Investigate'}
            </button>
          </div>
        )}
        {message && <p className="inv-message">{message}</p>}
      </div>

      <div className="inv-body">
        <div className="inv-list">
          <h3>History ({items.length})</h3>
          {items.length === 0 && <p className="inv-empty">No investigations yet.</p>}
          {items.map(it => (
            <button key={it.investigation_id}
                    className={`inv-item ${detail?.investigation_id === it.investigation_id ? 'inv-item--active' : ''}`}
                    onClick={() => openDetail(it.investigation_id)}>
              <span className={`inv-risk ${riskClass(it.risk.level)}`}>
                {it.risk.level || 'unknown'}
              </span>
              <span className="inv-item__kind">{KIND_LABELS[it.kind] || it.kind}</span>
              <span className="inv-item__target">
                {it.target || it.filename || it.investigation_id}
              </span>
              <span className="inv-item__id">{it.investigation_id}</span>
              <span className="inv-item__time">{fmtTime(it.created_at)}</span>
            </button>
          ))}
        </div>

        {detail && (
          <div className="inv-detail">
            <h3>
              {KIND_LABELS[detail.kind] || detail.kind}
              <span className={`inv-risk ${riskClass(detail.risk.level)}`}>
                {detail.risk.level || 'unknown'}
                {detail.risk.score != null ? ` · ${detail.risk.score}%` : ''}
              </span>
            </h3>
            <dl className="inv-meta">
              <div><dt>ID</dt><dd>{detail.investigation_id}</dd></div>
              <div><dt>Client</dt><dd>{detail.client}</dd></div>
              <div><dt>Status</dt><dd>{detail.status}</dd></div>
              {detail.modality_ref && <div><dt>Module ref</dt><dd>{detail.modality_ref}</dd></div>}
              {detail.soc_incident_id && <div><dt>SOC incident</dt><dd>{detail.soc_incident_id}</dd></div>}
            </dl>

            {Boolean(summary.subject || summary.sender) && (
              <p className="inv-subject">
                {String(summary.subject || '')}
                {summary.sender ? ` — ${String(summary.sender)}` : ''}
              </p>
            )}
            {narrative && <p className="inv-narrative">{narrative}</p>}

            {Array.isArray(summary.top_reasons) && (summary.top_reasons as string[]).length > 0 && (
              <div className="inv-section">
                <h4>Reasons</h4>
                <ul>{(summary.top_reasons as string[]).map((r, i) => <li key={i}>{r}</li>)}</ul>
              </div>
            )}
            {factors.length > 0 && (
              <div className="inv-section">
                <h4>Risk factors</h4>
                <ul>
                  {factors.map((f, i) => (
                    <li key={i}>
                      <strong>{String(f.name || f.factor || 'factor')}</strong>
                      {f.weight != null ? ` (${String(f.weight)})` : ''}
                      {f.detail ? ` — ${String(f.detail)}` : ''}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {Array.isArray(summary.urls_classified) && (summary.urls_classified as Array<Record<string, unknown>>).length > 0 && (
              <div className="inv-section">
                <h4>Classified URLs</h4>
                <ul>
                  {(summary.urls_classified as Array<Record<string, unknown>>).map((u, i) => (
                    <li key={i}>{String(u.url)} — {String(u.classification)}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="inv-soc-link">
              <h4>SOC</h4>
              {detail.soc_incident_id ? (
                <p className="inv-linked">Linked to incident <code>{detail.soc_incident_id}</code></p>
              ) : (
                <div className="inv-soc-form">
                  <input placeholder="Incident title (optional)"
                         value={incidentTitle}
                         onChange={e => setIncidentTitle(e.target.value)} />
                  <button onClick={linkIncident} disabled={busy}>
                    Create SOC incident
                  </button>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  )
}
