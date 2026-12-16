import { useCallback, useEffect, useState } from 'react'
import CopyButton from './CopyButton'
import './SocPanel.css'

/* M51 — Threat hunting & advanced search dashboard.
 * Talks to /api/hunt/* with the same analyst-token auth as SOC. */

type Hit = Record<string, unknown> & { collection?: string; matched_entity?: string }
type LegStatus = { collection: string; status: string; count: number }
type SearchResult = {
  entity?: string; total?: number; offset?: number; limit?: number
  results?: Hit[]; legs?: LegStatus[]; partial?: boolean
}
type SavedSearch = {
  search_id: string; name: string; spec_summary?: string; run_count?: number
}
type PivotItem = { kind: string; ref: string; source: string; detail?: string }
type PivotResult = { entity?: { type: string; value: string }; related?: PivotItem[]; count?: number }

type FilterRow = { field: string; op: string; value: string }

const ENTITIES = [
  'any', 'url', 'domain', 'ip', 'hash', 'campaign', 'brand', 'email',
  'infra', 'investigation', 'incident',
]
const OPS = ['eq', 'contains', 'in', 'ne', 'gte', 'lte', 'exists']
const FIELDS_BY_ENTITY: Record<string, string[]> = {
  any: ['id', 'target', 'title', 'url', 'domain', 'campaign', 'value', 'type', 'host', 'severity', 'state'],
  url: ['id', 'target', 'kind', 'title', 'url', 'domain', 'campaign'],
  domain: ['id', 'value', 'domain', 'host', 'status', 'asn', 'ip', 'cert', 'ns', 'mx', 'target', 'kind', 'campaign'],
  ip: ['id', 'value', 'ip', 'domain', 'asn'],
  hash: ['id', 'hash', 'scan', 'engine', 'type'],
  campaign: ['id', 'campaign', 'domain', 'url', 'title'],
  brand: ['id', 'value'],
  email: ['id', 'target', 'filename', 'incident'],
  infra: ['id', 'domain', 'host', 'status', 'asn', 'ip', 'cert', 'ns', 'mx'],
  investigation: ['id', 'target', 'kind', 'filename', 'client', 'incident'],
  incident: ['id', 'title', 'url', 'severity', 'state', 'priority', 'campaign', 'assignee'],
}

export default function HuntPanel() {
  const [token, setToken] = useState<string | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [authError, setAuthError] = useState<string | null>(null)

  const [entity, setEntity] = useState('domain')
  const [q, setQ] = useState('')
  const [filters, setFilters] = useState<FilterRow[]>([])
  const [limit, setLimit] = useState(25)
  const [offset, setOffset] = useState(0)
  const [result, setResult] = useState<SearchResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)

  const [saved, setSaved] = useState<SavedSearch[]>([])
  const [saveName, setSaveName] = useState('')
  const [pivot, setPivot] = useState<PivotResult | null>(null)
  const [pivotBusy, setPivotBusy] = useState(false)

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

  const refreshSaved = useCallback(async () => {
    if (!token) return
    try {
      const r = await api('/api/hunt/searches/')
      setSaved(r.searches || [])
    } catch { /* keep stale */ }
  }, [api, token])

  useEffect(() => { void refreshSaved() }, [refreshSaved])

  const buildSpec = () => {
    const spec: Record<string, unknown> = { entity, limit, offset }
    if (q.trim()) spec.q = q.trim()
    const fs = filters
      .filter(f => f.field && f.value !== '')
      .map(f => ({
        field: f.field, op: f.op,
        value: f.op === 'in' ? f.value.split(',').map(s => s.trim()).filter(Boolean) : f.value,
      }))
    if (fs.length) spec.filters = fs
    return spec
  }

  const runSearch = async () => {
    setBusy(true); setMessage(null); setPivot(null)
    try {
      setResult(await api('/api/hunt/search/', {
        method: 'POST', body: JSON.stringify({ spec: buildSpec() }),
      }))
    } catch (e) {
      setMessage(e instanceof Error ? e.message : 'Search failed')
      setResult(null)
    } finally { setBusy(false) }
  }

  const runSavedSearch = async (sid: string) => {
    setBusy(true); setMessage(null)
    try { setResult(await api(`/api/hunt/searches/${sid}/run/`, { method: 'POST' })) }
    catch (e) { setMessage(e instanceof Error ? e.message : 'Run failed') }
    finally { setBusy(false) }
  }

  const saveCurrent = async () => {
    if (!saveName.trim()) { setMessage('Name required'); return }
    setBusy(true)
    try {
      await api('/api/hunt/searches/', {
        method: 'POST',
        body: JSON.stringify({ name: saveName.trim(), spec: buildSpec() }),
      })
      setSaveName('')
      await refreshSaved()
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Save failed') }
    finally { setBusy(false) }
  }

  const deleteSaved = async (sid: string) => {
    try { await api(`/api/hunt/searches/${sid}/`, { method: 'DELETE' }); await refreshSaved() }
    catch (e) { setMessage(e instanceof Error ? e.message : 'Delete failed') }
  }

  const doPivot = async (h: Hit) => {
    setPivotBusy(true); setPivot(null)
    const et = (h.matched_entity as string) || entity
    const val = String(h.value ?? h.target ?? h.url ?? h.title ?? h._id ?? '')
    try {
      setPivot(await api('/api/hunt/pivot/', {
        method: 'POST',
        body: JSON.stringify({ entity_type: et, value: val }),
      }))
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Pivot failed') }
    finally { setPivotBusy(false) }
  }

  if (!token) {
    return (
      <section className="soc-panel glass-card">
        <h2>Threat Hunting</h2>
        <p>Sign in with an analyst account to run structured hunts across intelligence stores.</p>
        <div className="soc-login">
          <input value={username} onChange={e => setUsername(e.target.value)} placeholder="Username" />
          <input type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder="Password" />
          <button onClick={login}>Sign in</button>
        </div>
        {authError && <p className="soc-error">{authError}</p>}
      </section>
    )
  }

  const fields = FIELDS_BY_ENTITY[entity] || FIELDS_BY_ENTITY.any

  return (
    <section className="soc-panel glass-card">
      <h2>Threat Hunting</h2>
      {message && <p className="soc-error">{message}</p>}

      <div className="hunt-form">
        <label>Entity
          <select value={entity} onChange={e => { setEntity(e.target.value); setFilters([]) }}>
            {ENTITIES.map(en => <option key={en} value={en}>{en}</option>)}
          </select>
        </label>
        <label>Free text (q)
          <input value={q} onChange={e => setQ(e.target.value)} placeholder="e.g. evil.example or a SHA-256" />
        </label>
        <label>Limit
          <input type="number" min={1} max={200} value={limit}
                 onChange={e => setLimit(Math.max(1, Math.min(200, Number(e.target.value) || 25)))} />
        </label>
      </div>

      {filters.map((f, i) => (
        <div className="hunt-filter-row" key={i}>
          <select value={f.field} onChange={e => setFilters(fs => fs.map((x, j) => j === i ? { ...x, field: e.target.value } : x))}>
            {fields.map(fl => <option key={fl} value={fl}>{fl}</option>)}
          </select>
          <select value={f.op} onChange={e => setFilters(fs => fs.map((x, j) => j === i ? { ...x, op: e.target.value } : x))}>
            {OPS.map(o => <option key={o} value={o}>{o}</option>)}
          </select>
          <input value={f.value} placeholder="value (comma-sep for 'in')"
                 onChange={e => setFilters(fs => fs.map((x, j) => j === i ? { ...x, value: e.target.value } : x))} />
          <button onClick={() => setFilters(fs => fs.filter((_, j) => j !== i))}>×</button>
        </div>
      ))}

      <div className="hunt-actions">
        <button onClick={() => setFilters(fs => [...fs, { field: fields[0], op: 'eq', value: '' }])}>+ filter</button>
        <button className="primary" disabled={busy} onClick={runSearch}>{busy ? 'Running…' : 'Run hunt'}</button>
        <input value={saveName} onChange={e => setSaveName(e.target.value)} placeholder="Save as…" />
        <button disabled={busy} onClick={saveCurrent}>Save</button>
      </div>

      {result && (
        <div className="hunt-results">
          <p>
            <strong>{result.total ?? 0}</strong> hits · entity={result.entity}
            {result.partial ? ' · ⚠ partial (some stores timed out)' : ''}
          </p>
          {(result.legs || []).map((l, i) => (
            <span key={i} className={`hunt-leg hunt-leg--${l.status === 'ok' ? 'ok' : 'bad'}`}>
              {l.collection}:{l.status}:{l.count}
            </span>
          ))}
          <table className="hunt-table">
            <thead><tr><th>Collection</th><th>ID / ref</th><th>Key fields</th><th></th></tr></thead>
            <tbody>
              {(result.results || []).map((h, i) => (
                <tr key={i}>
                  <td>{h.collection}</td>
                  <td>{String(h._id ?? h.incident_id ?? h.investigation_id ?? h.campaign_id ?? '')}</td>
                  <td>
                    {[h.target, h.title, h.url, h.domain, h.value, h.hostname,
                      h.scan_id, h.severity, h.state, h.kind]
                      .filter(Boolean).map(String).join(' · ')}
                  </td>
                  <td><button onClick={() => void doPivot(h)} disabled={pivotBusy}>pivot</button></td>
                </tr>
              ))}
            </tbody>
          </table>
          {(result.total ?? 0) > limit && (
            <div className="hunt-pager">
              <button disabled={offset === 0}
                      onClick={() => { const o = Math.max(0, offset - limit); setOffset(o); void runSearchWith(o) }}>← prev</button>
              <span>offset {offset}</span>
              <button disabled={(result.results || []).length < limit}
                      onClick={() => { const o = offset + limit; setOffset(o); void runSearchWith(o) }}>next →</button>
            </div>
          )}
        </div>
      )}

      {pivot && (
        <div className="hunt-pivot">
          <h3>Pivot: {pivot.entity?.type} = {pivot.entity?.value} ({pivot.count ?? 0})</h3>
          <ul>
            {(pivot.related || []).map((p, i) => (
              <li key={i}><code>{p.kind}</code> {p.ref} <CopyButton text={p.ref} ariaLabel="Copy indicator" /> <em>via {p.source}</em> {p.detail}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="hunt-saved">
        <h3>Saved searches</h3>
        {saved.length === 0 && <p>No saved searches yet.</p>}
        <ul>
          {saved.map(s => (
            <li key={s.search_id}>
              <button onClick={() => void runSavedSearch(s.search_id)}>{s.name}</button>
              <span className="hunt-saved__meta">{s.spec_summary} · runs={s.run_count ?? 0}</span>
              <button onClick={() => void deleteSaved(s.search_id)}>archive</button>
            </li>
          ))}
        </ul>
      </div>
    </section>
  )

  async function runSearchWith(o: number) {
    setBusy(true)
    try {
      const spec = { ...buildSpec(), offset: o }
      setResult(await api('/api/hunt/search/', {
        method: 'POST', body: JSON.stringify({ spec }),
      }))
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Search failed') }
    finally { setBusy(false) }
  }
}
