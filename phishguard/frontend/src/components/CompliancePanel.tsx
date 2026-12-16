import { useCallback, useEffect, useState } from 'react'
import CopyButton from './CopyButton'
import './SocPanel.css'

/* M52 — Enterprise compliance & audit intelligence dashboard.
 * Read-mostly: posture, audit activity, controls map, retention, exports. */

type Posture = {
  org_id?: string; generated_at?: number; disclaimer?: string
  identity?: { members?: number; roles?: Record<string, number>; admin_count?: number }
  credentials?: { api_keys?: Record<string, number> }
  integrations?: { webhooks_active?: number; webhooks_total?: number; siem_configured?: boolean }
  incidents?: { total?: number; open?: number; open_by_severity?: Record<string, number> }
  audit?: { records_total?: number; records_30d?: number; actions_30d?: Record<string, number> }
  monitoring?: { snapshots?: number; last_snapshot_at?: number | null }
  playbooks?: { total?: number; by_status?: Record<string, number> }
}
type AuditRec = { audit_id?: string; ts?: number; actor?: string; action?: string; target?: string }
type Control = { id: string; title: string; status: string; soc2?: string[]; iso27001?: string[]; notes?: string }
type Policy = { policy_id: string; collection: string; retain_days: number; enabled: boolean; last_run_count?: number }
type ExportRow = { export_id: string; kind: string; item_count: number; generated_at: number; sha256: string }

const CATEGORIES = ['', 'member', 'role', 'api_key', 'webhook', 'playbook', 'siem', 'monitoring', 'org']
const ARCHIVABLE = ['webhook_deliveries', 'siem_exports', 'monitoring_snapshots', 'hunt_searches']

export default function CompliancePanel() {
  const [token, setToken] = useState<string | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [authError, setAuthError] = useState<string | null>(null)

  const [tab, setTab] = useState<'posture' | 'activity' | 'controls' | 'retention' | 'exports'>('posture')
  const [posture, setPosture] = useState<Posture | null>(null)
  const [activity, setActivity] = useState<AuditRec[]>([])
  const [category, setCategory] = useState('')
  const [controlsData, setControlsData] = useState<{ version?: string; disclaimer?: string; counts?: Record<string, number>; controls?: Control[] } | null>(null)
  const [policies, setPolicies] = useState<Policy[]>([])
  const [exports, setExports] = useState<ExportRow[]>([])
  const [verifyResult, setVerifyResult] = useState<Record<string, unknown> | null>(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)

  const [newColl, setNewColl] = useState(ARCHIVABLE[0])
  const [newDays, setNewDays] = useState(90)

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

  const load = useCallback(async () => {
    try {
      const [p, a, c, r, e] = await Promise.all([
        api('/api/compliance/posture/'),
        api('/api/compliance/activity/?days=90&limit=50'),
        api('/api/compliance/controls/'),
        api('/api/compliance/retention/'),
        api('/api/compliance/exports/'),
      ])
      setPosture(p); setActivity(a.records || []); setControlsData(c)
      setPolicies(r.policies || []); setExports(e.exports || [])
    } catch (err) { setMessage(err instanceof Error ? err.message : 'Load failed') }
  }, [api])

  useEffect(() => { if (token) void load() }, [token, load])

  const refreshActivity = async () => {
    try {
      const q = category ? `?category=${category}&days=365&limit=200` : '?days=90&limit=100'
      const a = await api(`/api/compliance/activity/${q}`)
      setActivity(a.records || [])
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Failed') }
  }

  const createPolicy = async () => {
    setBusy(true)
    try {
      await api('/api/compliance/retention/', {
        method: 'POST',
        body: JSON.stringify({ collection: newColl, retain_days: newDays, enabled: true }),
      })
      const r = await api('/api/compliance/retention/')
      setPolicies(r.policies || [])
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Failed') }
    finally { setBusy(false) }
  }

  const applyPolicy = async (pid: string) => {
    setBusy(true)
    try {
      const res = await api(`/api/compliance/retention/${pid}/apply/`, { method: 'POST' })
      setMessage(`Archived ${res.archived} record(s) from ${res.collection} (0 deleted)`)
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Failed') }
    finally { setBusy(false) }
  }

  const archivePolicy = async (pid: string) => {
    try { await api(`/api/compliance/retention/${pid}/`, { method: 'DELETE' }); await load() }
    catch (e) { setMessage(e instanceof Error ? e.message : 'Failed') }
  }

  const makeExport = async (kind: string) => {
    setBusy(true)
    try {
      const r = await api('/api/compliance/exports/', {
        method: 'POST', body: JSON.stringify({ kind, days: 365, limit: 200 }),
      })
      setMessage(`Export ${r.export.export_id}: ${r.export.item_count} items, sha256=${String(r.export.sha256).slice(0, 16)}…`)
      const e = await api('/api/compliance/exports/')
      setExports(e.exports || [])
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Failed') }
    finally { setBusy(false) }
  }

  const verify = async (eid: string) => {
    try { setVerifyResult(await api(`/api/compliance/exports/${eid}/verify/`, { method: 'POST' })) }
    catch (e) { setMessage(e instanceof Error ? e.message : 'Failed') }
  }

  if (!token) {
    return (
      <section className="soc-panel glass-card">
        <h2>Compliance & Audit</h2>
        <p>Sign in with an org member account to view posture, audit history and controls.</p>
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
      <h2>Compliance & Audit — {posture?.org_id}</h2>
      {message && <p className="soc-note">{message}</p>}
      <div className="hunt-actions">
        {(['posture', 'activity', 'controls', 'retention', 'exports'] as const).map(t => (
          <button key={t} className={tab === t ? 'primary' : ''} onClick={() => setTab(t)}>{t}</button>
        ))}
      </div>

      {tab === 'posture' && posture && (
        <div className="hunt-results">
          <p className="soc-note">{posture.disclaimer}</p>
          <div className="hunt-form">
            <div><strong>Members</strong><br />{posture.identity?.members} ({Object.entries(posture.identity?.roles || {}).map(([k, v]) => `${k}:${v}`).join(', ')})</div>
            <div><strong>API keys</strong><br />active {posture.credentials?.api_keys?.active ?? 0} · expired {posture.credentials?.api_keys?.expired ?? 0} · revoked {posture.credentials?.api_keys?.revoked ?? 0}</div>
            <div><strong>Integrations</strong><br />webhooks {posture.integrations?.webhooks_active}/{posture.integrations?.webhooks_total} · SIEM {posture.integrations?.siem_configured ? 'configured' : 'not configured'}</div>
            <div><strong>Incidents</strong><br />{posture.incidents?.open} open / {posture.incidents?.total} total · {Object.entries(posture.incidents?.open_by_severity || {}).map(([k, v]) => `${k}:${v}`).join(', ')}</div>
            <div><strong>Audit</strong><br />{posture.audit?.records_30d} events (30d) of {posture.audit?.records_total} total</div>
            <div><strong>Monitoring</strong><br />{posture.monitoring?.snapshots} snapshots · last {posture.monitoring?.last_snapshot_at ? new Date(posture.monitoring.last_snapshot_at * 1000).toLocaleString() : 'never'}</div>
          </div>
        </div>
      )}

      {tab === 'activity' && (
        <div className="hunt-results">
          <div className="hunt-actions">
            <select value={category} onChange={e => setCategory(e.target.value)}>
              {CATEGORIES.map(c => <option key={c} value={c}>{c || 'all'}</option>)}
            </select>
            <button onClick={() => void refreshActivity()}>Filter</button>
          </div>
          <table className="hunt-table">
            <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th></tr></thead>
            <tbody>
              {activity.map((r, i) => (
                <tr key={i}>
                  <td>{r.ts ? new Date(r.ts * 1000).toLocaleString() : '—'}</td>
                  <td>{r.actor}</td><td>{r.action}</td><td>{r.target}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'controls' && controlsData && (
        <div className="hunt-results">
          <p className="soc-note">{controlsData.disclaimer}</p>
          <p>{controlsData.counts?.implemented} implemented · {controlsData.counts?.partial} partial · v{controlsData.version}</p>
          <table className="hunt-table">
            <thead><tr><th>ID</th><th>Control</th><th>Status</th><th>SOC 2</th><th>ISO 27001</th></tr></thead>
            <tbody>
              {(controlsData.controls || []).map(c => (
                <tr key={c.id}>
                  <td>{c.id}</td><td>{c.title}<br /><small>{c.notes}</small></td>
                  <td>{c.status}</td>
                  <td>{(c.soc2 || []).join(', ')}</td>
                  <td>{(c.iso27001 || []).join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'retention' && (
        <div className="hunt-results">
          <p className="soc-note">Retention archives eligible records to &lt;collection&gt;_archive and flags originals — nothing is deleted. Audit/evidence collections cannot be targeted.</p>
          <div className="hunt-actions">
            <select value={newColl} onChange={e => setNewColl(e.target.value)}>
              {ARCHIVABLE.map(c => <option key={c} value={c}>{c}</option>)}
            </select>
            <input type="number" min={1} max={3650} value={newDays} onChange={e => setNewDays(Number(e.target.value))} />
            <span>days</span>
            <button disabled={busy} onClick={() => void createPolicy()}>Add policy</button>
          </div>
          <ul>
            {policies.map(p => (
              <li key={p.policy_id}>
                <code>{p.collection}</code> retain {p.retain_days}d · enabled={String(p.enabled)} · archived={p.last_run_count ?? 0}
                {' '}<button onClick={() => void applyPolicy(p.policy_id)}>apply</button>
                {' '}<button onClick={() => void archivePolicy(p.policy_id)}>remove</button>
              </li>
            ))}
            {policies.length === 0 && <li>No retention policies.</li>}
          </ul>
        </div>
      )}

      {tab === 'exports' && (
        <div className="hunt-results">
          <div className="hunt-actions">
            <button disabled={busy} onClick={() => void makeExport('incidents')}>Export incidents (365d)</button>
            <button disabled={busy} onClick={() => void makeExport('audit')}>Export audit log</button>
          </div>
          {verifyResult && (
            <p className={verifyResult.intact ? 'soc-note' : 'soc-error'}>
              Verify {String(verifyResult.export_id)}: {verifyResult.intact ? 'INTACT' : 'TAMPERED'} · sha256={String(verifyResult.stored_sha256).slice(0, 16)}…
            </p>
          )}
          <table className="hunt-table">
            <thead><tr><th>ID</th><th>Kind</th><th>Items</th><th>Generated</th><th>SHA-256</th><th></th></tr></thead>
            <tbody>
              {exports.map(e => (
                <tr key={e.export_id}>
                  <td>{e.export_id} <CopyButton text={e.export_id} ariaLabel="Copy export ID" /></td><td>{e.kind}</td><td>{e.item_count}</td>
                  <td>{new Date(e.generated_at * 1000).toLocaleString()}</td>
                  <td><code>{e.sha256.slice(0, 12)}…</code></td>
                  <td><button onClick={() => void verify(e.export_id)}>verify</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
