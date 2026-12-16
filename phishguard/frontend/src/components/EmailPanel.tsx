import { useRef, useState } from 'react'
import './EmailPanel.css'

interface EmailSignal {
  id: string
  severity: string
  detail: string
}

interface EmailDetectorResult {
  status?: string
  reason?: string | null
  signals?: EmailSignal[]
  metrics?: Record<string, unknown>
  limitations?: string[]
}

interface EmailReport {
  investigation_id?: string
  parse_status?: string
  parse_warnings?: string[]
  subject?: string
  sender?: string
  sender_domain?: string
  date?: string | null
  headers?: Record<string, unknown>
  authentication?: EmailDetectorResult & {
    methods?: Record<string, { state?: string; raw_result?: string }>
    dns?: Record<string, unknown>
  }
  header_forensics?: EmailDetectorResult
  bec?: EmailDetectorResult
  urls?: EmailDetectorResult & { url_entries?: Record<string, unknown>[] }
  attachments?: EmailDetectorResult & { attachments?: Record<string, unknown>[] }
  attachment_content?: {
    status?: string
    reason?: string | null
    signals?: EmailSignal[]
    limitations?: string[]
    metrics?: Record<string, unknown>
    attachments?: {
      attachment_index?: number
      filename?: string
      content_type?: string
      size_bytes?: number
      inspection_status?: string
      detected_format?: string
      signature_confidence?: string
      declared_type_check?: string
      extraction_method?: string
      ocr_mean_score?: number | null
      page_count?: number | null
      urls?: string[]
      sha256?: string
      qr_payloads?: { payload?: string; scheme?: string; classification?: string }[]
      signals?: EmailSignal[]
      text_excerpt?: string
      limitations?: string[]
      provenance?: Record<string, unknown>
    }[]
  }
  correlation?: EmailDetectorResult
  fusion?: {
    risk_level?: string
    risk_index?: number
    confidence?: string
    verdict_note?: string
    category_scores?: Record<string, number>
    factors?: { signal?: string; severity?: string; detail?: string; category?: string }[]
    auth_failure_uncorroborated?: boolean
  }
  narrative?: string
  limitations?: string[]
  elapsed_ms?: number
}

const SEV_CLASS: Record<string, string> = {
  critical: 'email-badge--critical',
  high: 'email-badge--high',
  phishing: 'email-badge--critical',
  suspicious: 'email-badge--high',
  medium: 'email-badge--medium',
  moderate: 'email-badge--medium',
  low: 'email-badge--low',
  safe: 'email-badge--low',
  inconclusive: 'email-badge--low',
  info: 'email-badge--info',
}

function SignalList({ signals, limit = 12 }: { signals?: EmailSignal[]; limit?: number }) {
  if (!signals || signals.length === 0) return null
  return (
    <ul className="email-panel__signals">
      {signals.slice(0, limit).map((s, i) => (
        <li key={i} className="email-panel__signal">
          <span className={`email-badge ${SEV_CLASS[s.severity] ?? 'email-badge--info'}`}>{s.severity}</span>
          <span className="email-panel__signal-text">{s.detail}</span>
        </li>
      ))}
      {signals.length > limit && <li className="email-panel__signal-more">… {signals.length - limit} more</li>}
    </ul>
  )
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="email-panel__section">
      <h3 className="email-panel__section-title">{title}</h3>
      {children}
    </div>
  )
}

export default function EmailPanel() {
  const fileRef = useRef<HTMLInputElement>(null)
  const [file, setFile] = useState<File | null>(null)
  const [doDns, setDoDns] = useState(true)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [report, setReport] = useState<EmailReport | null>(null)

  const analyze = async () => {
    if (!file || loading) return
    setLoading(true)
    setError(null)
    setReport(null)
    try {
      const form = new FormData()
      form.append('file', file)
      form.append('do_dns', String(doDns))
      const res = await fetch('/api/email/analyze/', { method: 'POST', body: form })
      if (!res.ok) {
        const body = await res.json().catch(() => ({}))
        throw new Error(body?.detail || `Request failed: ${res.status}`)
      }
      setReport(await res.json())
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Email analysis failed.')
    } finally {
      setLoading(false)
    }
  }

  const fusion = report?.fusion
  const auth = report?.authentication
  const methods = auth?.methods ?? {}

  return (
    <section className="email-panel glass-card" aria-labelledby="email-panel-heading">
      <header className="email-panel__header">
        <p className="email-panel__eyebrow">EMAIL SECURITY</p>
        <h2 id="email-panel-heading">EMAIL PHISHING &amp; BEC ANALYSIS</h2>
        <p>
          Upload a raw <code>.eml</code> message for header forensics, SPF/DKIM/DMARC
          evaluation, BEC detection, URL analysis and bounded static inspection of
          supported attachments (PDF, images via OCR/QR, HTML, DOCX, text).
          Attachments are never executed, unpacked or fetched; message bodies are not retained.
          <code>.msg</code> files are not supported.
        </p>
      </header>

      <div className="email-panel__controls">
        <input
          ref={fileRef}
          type="file"
          className="pg-input"
          accept=".eml,.msg"
          onChange={e => setFile(e.target.files?.[0] ?? null)}
          aria-label="Email file to analyze"
        />
        <label className="email-panel__dns" style={{ cursor: 'pointer' }}>
          <input type="checkbox" checked={doDns} onChange={e => setDoDns(e.target.checked)} />
          Live DNS checks (SPF/DMARC record presence)
        </label>
        <button type="button" className="pg-btn pg-btn--primary" onClick={analyze} disabled={!file || loading}>
          {loading ? 'Analyzing…' : 'Analyze Email'}
        </button>
      </div>

      {error && <div className="email-panel__empty">{error}</div>}

      {report && (
        <div className="email-panel__results">
          <div className="email-panel__verdict">
            <span className={`email-badge email-badge--xl ${SEV_CLASS[fusion?.risk_level ?? ''] ?? ''}`}>
              {fusion?.risk_level?.toUpperCase() ?? 'UNKNOWN'}
            </span>
            <div className="email-panel__verdict-meta">
              <div><strong>Index:</strong> {fusion?.risk_index?.toFixed(2)} (heuristic, not a probability)</div>
              <div><strong>Confidence:</strong> {fusion?.confidence} · <strong>Parse:</strong> {report.parse_status}</div>
              <div className="email-panel__verdict-note">{fusion?.verdict_note}</div>
              {fusion?.auth_failure_uncorroborated && (
                <div className="email-panel__note">Authentication failed without corroborating evidence — suspicious, not confirmed phishing.</div>
              )}
            </div>
          </div>

          <div className="email-panel__grid">
            <Section title="Message">
              <div className="email-panel__row"><span className="email-panel__label">Subject</span><span>{report.subject || '(none)'}</span></div>
              <div className="email-panel__row"><span className="email-panel__label">From</span><span>{report.sender || '(unknown)'}{report.sender_domain ? ` · ${report.sender_domain}` : ''}</span></div>
              <div className="email-panel__row"><span className="email-panel__label">Investigation</span><span><code>{report.investigation_id}</code> · {report.elapsed_ms}ms</span></div>
              {(report.parse_warnings ?? []).length > 0 && (
                <div className="email-panel__note">Parse warnings: {report.parse_warnings!.join(', ')}</div>
              )}
            </Section>

            <Section title="Authentication (SPF / DKIM / DMARC)">
              <table className="email-panel__table">
                <thead><tr><th>Mechanism</th><th>Result</th><th>Detail</th></tr></thead>
                <tbody>
                  {(['spf', 'dkim', 'dmarc'] as const).map(m => {
                    const e = methods[m]
                    return (
                      <tr key={m}>
                        <td>{m.toUpperCase()}</td>
                        <td><span className={`email-badge ${SEV_CLASS[e?.state ?? 'unavailable'] ?? 'email-badge--info'}`}>{e?.state ?? 'not evaluated'}</span></td>
                        <td className="email-panel__muted">{e?.raw_result ?? '—'}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
              <SignalList signals={auth?.signals} limit={6} />
            </Section>

            <Section title="Header Forensics">
              <SignalList signals={report.header_forensics?.signals} />
              {!report.header_forensics?.signals?.length && <div className="email-panel__muted">No header anomalies.</div>}
            </Section>

            <Section title="BEC / Impersonation">
              <SignalList signals={report.bec?.signals} />
              {!report.bec?.signals?.length && <div className="email-panel__muted">No BEC patterns detected.</div>}
            </Section>

            <Section title={`URLs (${report.urls?.metrics?.unique_url_count ?? 0} unique)`}>
              {(report.urls?.url_entries ?? []).length > 0 ? (
                <table className="email-panel__table">
                  <thead><tr><th>Host</th><th>Signals</th></tr></thead>
                  <tbody>
                    {(report.urls?.url_entries ?? []).slice(0, 10).map((u, i) => (
                      <tr key={i}>
                        <td><code>{String(u.host ?? '')}</code></td>
                        <td>{((u.signals as EmailSignal[]) ?? []).map(s => s.id).join(', ') || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : <div className="email-panel__muted">No URLs found.</div>}
            </Section>

            <Section title={`Attachments (${report.attachments?.metrics?.attachment_count ?? 0})`}>
              {(report.attachments?.attachments ?? []).length > 0 ? (
                <table className="email-panel__table">
                  <thead><tr><th>File</th><th>Type</th><th>Risk</th></tr></thead>
                  <tbody>
                    {(report.attachments?.attachments ?? []).slice(0, 10).map((a, i) => (
                      <tr key={i}>
                        <td>{String(a.filename ?? '(unnamed)')}</td>
                        <td className="email-panel__muted">{String(a.content_type ?? '')}</td>
                        <td>{((a.risk_signals as string[]) ?? []).join(', ') || 'benign metadata'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : <div className="email-panel__muted">No attachments.</div>}
              <div className="email-panel__note">Contents statically inspected where supported — never executed.</div>
            </Section>

            {report.attachment_content && report.attachment_content.status !== 'disabled' && (
              <Section title={`Attachment Content Inspection (${report.attachment_content.metrics?.inspected ?? 0} inspected)`}>
                <div className="email-panel__row">
                  <span className="email-panel__label">Status</span>
                  <span><span className={`email-badge ${SEV_CLASS[report.attachment_content.status ?? ''] ?? 'email-badge--info'}`}>{report.attachment_content.status}</span>
                  {report.attachment_content.reason ? ` · ${report.attachment_content.reason}` : ''}</span>
                </div>
                {(report.attachment_content.attachments ?? []).length > 0 ? (
                  <table className="email-panel__table">
                    <thead><tr><th>File</th><th>Status</th><th>Detected</th><th>URLs</th><th>QR</th><th>OCR conf.</th></tr></thead>
                    <tbody>
                      {(report.attachment_content.attachments ?? []).map((a, i) => (
                        <tr key={i}>
                          <td title={a.sha256 ? `sha256:${a.sha256}` : undefined}>{String(a.filename ?? '(unnamed)')}</td>
                          <td><span className={`email-badge ${a.inspection_status === 'completed' ? 'email-badge--low' : a.inspection_status === 'failed' || a.inspection_status === 'rejected' ? 'email-badge--high' : 'email-badge--info'}`}>{a.inspection_status}</span></td>
                          <td className="email-panel__muted">{String(a.detected_format ?? '?')}{a.declared_type_check === 'mismatch' ? ' ⚠ declared≠detected' : ''}</td>
                          <td>{(a.urls ?? []).length > 0 ? (
                            <ul className="email-panel__signals">
                              {(a.urls ?? []).slice(0, 5).map((u, j) => <li key={j} className="email-panel__signal-text"><code>{u.length > 80 ? u.slice(0, 80) + '…' : u}</code></li>)}
                              {(a.urls ?? []).length > 5 && <li className="email-panel__signal-more">… {(a.urls ?? []).length - 5} more</li>}
                            </ul>
                          ) : '—'}</td>
                          <td>{(a.qr_payloads ?? []).length > 0 ? (
                            <ul className="email-panel__signals">
                              {(a.qr_payloads ?? []).slice(0, 3).map((q, j) => (
                                <li key={j} className="email-panel__signal-text"><span className={`email-badge ${SEV_CLASS[q.classification === 'dangerous_scheme' ? 'high' : 'info'] ?? 'email-badge--info'}`}>{q.classification}</span> {(q.payload ?? '').slice(0, 60)}{(q.payload ?? '').length > 60 ? '…' : ''}</li>
                              ))}
                            </ul>
                          ) : '—'}</td>
                          <td className="email-panel__muted">{a.ocr_mean_score != null ? a.ocr_mean_score.toFixed(2) : '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : <div className="email-panel__muted">No attachment payloads available for inspection.</div>}
                {(report.attachment_content.attachments ?? []).flatMap(a => a.signals ?? []).length > 0 && (
                  <SignalList signals={(report.attachment_content.attachments ?? []).flatMap(a => (a.signals ?? []).map(s => ({ ...s, detail: `[${a.filename}] ${s.detail}` })))} limit={10} />
                )}
                {(report.attachment_content.limitations ?? []).length > 0 && (
                  <div className="email-panel__note">{report.attachment_content.limitations!.slice(0, 3).join(' ')}</div>
                )}
              </Section>
            )}

            <Section title="Evidence Factors">
              {(fusion?.factors ?? []).length > 0 ? (
                <ul className="email-panel__factors">
                  {(fusion?.factors ?? []).slice(0, 15).map((f, i) => (
                    <li key={i}>
                      <span className={`email-badge ${SEV_CLASS[f.severity ?? ''] ?? 'email-badge--info'}`}>{f.severity}</span>
                      <span className="email-panel__signal-text">[{f.category}] {f.detail}</span>
                    </li>
                  ))}
                </ul>
              ) : <div className="email-panel__muted">No evidence factors recorded.</div>}
            </Section>
          </div>

          {report.narrative && <p className="email-panel__narrative">{report.narrative}</p>}
        </div>
      )}
    </section>
  )
}
