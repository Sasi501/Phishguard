import { useCallback, useEffect, useRef, useState } from 'react'
import DataTable, { type Column } from './DataTable'
import CopyButton from './CopyButton'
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

const RISK_BADGE: Record<string, string> = {
  phishing: 'pg-badge--danger', high: 'pg-badge--danger',
  suspicious: 'pg-badge--warning', medium: 'pg-badge--warning',
  safe: 'pg-badge--safe', low: 'pg-badge--safe',
  inconclusive: '',
}

function fmtTime(ts: number): string {
  return ts ? new Date(ts * 1000).toLocaleString() : '—'
}

function RiskBadge({ level, score }: { level?: string | null; score?: number | null }) {
  const cls = RISK_BADGE[(level || '').toLowerCase()] ?? ''
  return (
    <span className={`pg-badge ${cls}`}>
      {(level || 'unknown').toUpperCase()}
      {score != null ? ` ${score}%` : ''}
    </span>
  )
}

function JsonBlock({ title, data }: { title: string; data: unknown }) {
  const [open, setOpen] = useState(false)
  if (data == null) return null
  const text = typeof data === 'string' ? data : JSON.stringify(data, null, 2)
  if (!text || text === '{}' || text === '[]') return null
  return (
    <div className="inv-evidence">
      <button type="button" className="inv-evidence__toggle" onClick={() => setOpen(o => !o)}
              aria-expanded={open}>
        {open ? '▾' : '▸'} {title}
      </button>
      {open && <pre className="inv-evidence__body">{text}</pre>}
    </div>
  )
}

const columns: Column<Investigation>[] = [
  {
    key: 'risk', header: 'Risk', width: '110px',
    sortable: true, value: r => r.risk.level || '',
    render: r => <RiskBadge level={r.risk.level} score={r.risk.score} />,
  },
  {
    key: 'kind', header: 'Type', width: '110px',
    sortable: true, value: r => KIND_LABELS[r.kind] || r.kind,
    render: r => <span className="inv-kind-tag">{KIND_LABELS[r.kind] || r.kind}</span>,
  },
  {
    key: 'target', header: 'Target / Subject',
    sortable: true, value: r => r.target || r.filename || r.investigation_id,
    render: r => (
      <span className="inv-target" title={r.target || r.filename || ''}>
        {r.target || r.filename || r.investigation_id}
      </span>
    ),
  },
  {
    key: 'client', header: 'Client', width: '90px', sortable: true, value: r => r.client,
  },
  {
    key: 'status', header: 'Status', width: '100px', sortable: true, value: r => r.status,
    render: r => <span className={`pg-badge ${r.status === 'completed' ? 'pg-badge--info' : ''}`}>{r.status}</span>,
  },
  {
    key: 'soc', header: 'SOC', width: '80px', sortable: false,
    render: r => r.soc_incident_id
      ? <span className="pg-badge pg-badge--info" title={r.soc_incident_id}>linked</span>
      : <span className="inv-muted">—</span>,
  },
  {
    key: 'time', header: 'Created', width: '170px',
    sortable: true, value: r => r.created_at,
    render: r => <span className="inv-time">{fmtTime(r.created_at)}</span>,
  },
]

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
  const [listLoading, setListLoading] = useState(false)
  const [detail, setDetail] = useState<Detail | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)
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
    setListLoading(true)
    try {
      const r = await api('/api/investigations/?limit=100')
      setItems(r.investigations || [])
    } catch { /* keep stale */ } finally { setListLoading(false) }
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
    setDetailLoading(true)
    try {
      const r = await api(`/api/investigations/${id}/`)
      setDetail(r.investigation)
      setIncidentTitle('')
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Load failed') }
    finally { setDetailLoading(false) }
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
      <section className="inv-panel pg-card">
        <div className="inv-auth-card">
          <div className="inv-auth-card__icon" aria-hidden="true">◈</div>
          <h2 className="inv-auth-card__title">Unified Investigations</h2>
          <p className="inv-panel__hint">
            Submit URLs, emails, documents and QR images for normalized
            investigation tracking. Sign in with an analyst account.
          </p>
          <div className="inv-auth">
            <input className="pg-input" placeholder="Username" aria-label="Username"
                   value={username} onChange={e => setUsername(e.target.value)} />
            <input className="pg-input" placeholder="Password" type="password" aria-label="Password"
                   value={password} onChange={e => setPassword(e.target.value)}
                   onKeyDown={e => e.key === 'Enter' && login()} />
            <button className="pg-btn pg-btn--primary" onClick={login}>Sign in</button>
          </div>
          {authError && <p className="inv-error" role="alert">{authError}</p>}
        </div>
      </section>
    )
  }

  const stats = {
    total: items.length,
    high: items.filter(i => ['phishing', 'high', 'suspicious'].includes((i.risk.level || '').toLowerCase())).length,
    linked: items.filter(i => i.soc_incident_id).length,
  }

  const summary = detail?.summary || {}
  const report = (detail?.report || {}) as Record<string, unknown>
  const fusion = (report.fusion || {}) as Record<string, unknown>
  const narrative = (report.narrative || summary.narrative || '') as string
  const factors = (fusion.factors || summary.top_factors || []) as Array<Record<string, unknown>>
  const reasons = (summary.top_reasons || []) as string[]
  const urlsClassified = (summary.urls_classified || []) as Array<Record<string, unknown>>

  return (
    <section className="inv-panel">
      <div className="pg-page-header">
        <div>
          <h2 className="pg-page-header__title">Investigations</h2>
          <p className="pg-page-header__subtitle">
            Unified intake across URL, email, document and QR submissions
          </p>
        </div>
        <button className="pg-btn pg-btn--ghost" onClick={() => setToken(null)}>Sign out</button>
      </div>

      <div className="inv-stats">
        <div className="pg-stat"><div className="pg-stat__label">Total</div><div className="pg-stat__value">{stats.total}</div></div>
        <div className="pg-stat"><div className="pg-stat__label">High risk</div><div className="pg-stat__value" style={{ color: stats.high ? 'var(--pg-danger)' : undefined }}>{stats.high}</div></div>
        <div className="pg-stat"><div className="pg-stat__label">SOC linked</div><div className="pg-stat__value">{stats.linked}</div></div>
      </div>

      <div className="inv-submit pg-card">
        <div className="inv-submit__body">
          <div className="inv-kinds" role="tablist" aria-label="Submission type">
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
              <input className="pg-input" placeholder="https://suspect.example/login"
                     aria-label="URL to investigate" value={url}
                     onChange={e => setUrl(e.target.value)}
                     onKeyDown={e => e.key === 'Enter' && submit()} />
              <button className="pg-btn pg-btn--primary" onClick={submit}
                      disabled={busy || !url.trim()}>
                {busy ? 'Analyzing…' : 'Investigate'}
              </button>
            </div>
          ) : (
            <div className="inv-file-row">
              <input ref={fileRef} type="file" className="inv-file-input"
                     aria-label="File to investigate"
                     accept={kind === 'email' ? '.eml,.msg' :
                             kind === 'qr' ? 'image/*' :
                             '.pdf,.docx,.xlsx,.png,.jpg,.jpeg,.gif,.bmp,.webp,.txt,.html'}
                     onChange={e => setFile(e.target.files?.[0] || null)} />
              <button className="pg-btn pg-btn--primary" onClick={submit}
                      disabled={busy || !file}>
                {busy ? 'Analyzing…' : 'Investigate'}
              </button>
            </div>
          )}
          {message && <p className="inv-message" role="status">{message}</p>}
        </div>
      </div>

      <div className="inv-layout">
        <div className="inv-list pg-card">
          <DataTable
            columns={columns}
            rows={items}
            rowKey={r => r.investigation_id}
            loading={listLoading}
            searchText={r => `${r.target || ''} ${r.filename || ''} ${r.investigation_id} ${r.kind} ${r.client} ${r.risk.level || ''}`}
            pageSize={15}
            emptyTitle="No investigations yet"
            emptyHint="Submissions from this workspace, the extension and Android appear here."
            onRowClick={r => openDetail(r.investigation_id)}
            selectedKey={detail?.investigation_id ?? null}
          />
        </div>

        {detailLoading && (
          <div className="inv-detail pg-card"><div className="pg-skeleton" style={{ height: 120 }} /></div>
        )}

        {detail && !detailLoading && (
          <div className="inv-detail pg-card">
            <div className="inv-detail__header">
              <div>
                <h3 className="inv-detail__title">
                  {KIND_LABELS[detail.kind] || detail.kind}
                </h3>
                <RiskBadge level={detail.risk.level} score={detail.risk.score} />
              </div>
              <button className="pg-btn pg-btn--ghost" onClick={() => setDetail(null)} aria-label="Close detail">✕</button>
            </div>

            <dl className="inv-meta">
              <div><dt>Investigation</dt><dd><code>{detail.investigation_id}</code> <CopyButton text={detail.investigation_id} ariaLabel="Copy investigation ID" /></dd></div>
              <div><dt>Client</dt><dd>{detail.client}</dd></div>
              <div><dt>Status</dt><dd>{detail.status}</dd></div>
              <div><dt>Created</dt><dd>{fmtTime(detail.created_at)}</dd></div>
              {detail.modality_ref && <div><dt>Module ref</dt><dd><code>{detail.modality_ref}</code></dd></div>}
            </dl>

            {Boolean(summary.subject || summary.sender) && (
              <p className="inv-subject">
                {String(summary.subject || '')}
                {summary.sender ? ` — ${String(summary.sender)}` : ''}
              </p>
            )}
            {narrative && <p className="inv-narrative">{narrative}</p>}

            {reasons.length > 0 && (
              <div className="inv-section">
                <h4 className="inv-section__title">Top reasons</h4>
                <ul className="inv-reasons">{reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
              </div>
            )}

            {factors.length > 0 && (
              <div className="inv-section">
                <h4 className="inv-section__title">Risk factors</h4>
                <ul className="inv-factors">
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

            {urlsClassified.length > 0 && (
              <div className="inv-section">
                <h4 className="inv-section__title">Classified URLs</h4>
                <ul className="inv-urls">
                  {urlsClassified.map((u, i) => (
                    <li key={i}>
                      <code>{String(u.url)}</code> — {String(u.classification)}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <JsonBlock title="Full summary (technical)" data={summary} />
            <JsonBlock title="Forensic report" data={report} />

            <div className="inv-soc pg-card">
              <h4 className="inv-section__title">SOC handoff</h4>
              {detail.soc_incident_id ? (
                <p className="inv-linked">Linked to incident <code>{detail.soc_incident_id}</code></p>
              ) : (
                <div className="inv-soc-form">
                  <input className="pg-input" placeholder="Incident title (optional)"
                         aria-label="Incident title" value={incidentTitle}
                         onChange={e => setIncidentTitle(e.target.value)} />
                  <button className="pg-btn" onClick={linkIncident} disabled={busy}>
                    Create SOC incident
                  </button>
                </div>
              )}
            </div>
          </div>
        )}

        {!detail && !detailLoading && (
          <div className="inv-detail inv-detail--empty pg-card">
            <div className="pg-empty">
              <div className="pg-empty__icon">◈</div>
              <div className="pg-empty__title">Select an investigation</div>
              <div className="pg-empty__hint">
                Choose a row to inspect evidence, risk factors and SOC linkage.
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  )
}
