import { useState } from 'react'
import CopyButton from './CopyButton'
import './GraphPanel.css'

interface GraphNode {
  _id: string
  type: string
  value: string
  data_availability?: string
}

interface GraphEdge {
  _id: string
  src: string
  rel: string
  dst: string
  evidence?: Record<string, unknown>
  confidence?: string
  confidence_kind?: string
  source?: string
}

interface Investigation {
  domain?: string
  center_found?: boolean
  relationship_counts?: Record<string, number>
  similar_domains?: string[]
  node_count?: number
  edge_count?: number
  truncated?: boolean
  caveat?: string
  graph?: { nodes: GraphNode[]; edges: GraphEdge[]; truncated?: boolean }
}

const CONF_CLASS: Record<string, string> = {
  observed: 'graph-badge--observed',
  heuristic: 'graph-badge--heuristic',
  weak_candidate: 'graph-badge--weak',
}

function edgeLabel(e: GraphEdge): string {
  const ev = e.evidence || {}
  const bits: string[] = []
  if (typeof ev.score === 'number') bits.push(`score ${ev.score.toFixed(2)}`)
  if (typeof ev.classification === 'string') bits.push(ev.classification.replace(/_/g, ' '))
  if (Array.isArray(ev.reasons_for) && ev.reasons_for.length) {
    bits.push(String(ev.reasons_for[0]))
  }
  return bits.join(' · ')
}

export default function GraphPanel() {
  const [domain, setDomain] = useState('')
  const [campaignId, setCampaignId] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [investigation, setInvestigation] = useState<Investigation | null>(null)

  const nodeLabel = (id: string) => id.split(':').slice(1).join(':')

  const runInvestigation = async () => {
    const target = domain.trim().toLowerCase()
    if (!target || loading) return
    setLoading(true); setError(null); setInvestigation(null)
    try {
      const res = await fetch(`/api/graph/investigation/${encodeURIComponent(target)}`)
      if (!res.ok) throw new Error(`Request failed: ${res.status}`)
      setInvestigation(await res.json())
    } catch {
      setError('Graph investigation failed. Check that the backend is running.')
    } finally {
      setLoading(false)
    }
  }

  const runCampaign = async () => {
    const cid = campaignId.trim()
    if (!cid || loading) return
    setLoading(true); setError(null); setInvestigation(null)
    try {
      const res = await fetch(`/api/graph/campaign/${encodeURIComponent(cid)}`)
      if (!res.ok) throw new Error(`Request failed: ${res.status}`)
      const data = await res.json()
      setInvestigation({
        domain: cid,
        center_found: true,
        relationship_counts: {},
        similar_domains: data.member_domains || [],
        graph: data.graph,
        caveat: 'Campaign view: member domains and shared infrastructure edges.',
      })
    } catch {
      setError('Campaign graph lookup failed.')
    } finally {
      setLoading(false)
    }
  }

  const edges = investigation?.graph?.edges || []
  const grouped = edges.reduce<Record<string, GraphEdge[]>>((acc, e) => {
    (acc[e.rel] = acc[e.rel] || []).push(e)
    return acc
  }, {})

  return (
    <section className="graph-panel glass-card" aria-labelledby="graph-panel-heading">
      <header className="graph-panel__header">
        <div>
          <p className="graph-panel__eyebrow">THREAT INTELLIGENCE</p>
          <h2 id="graph-panel-heading">RELATIONSHIP GRAPH</h2>
          <p>
            Evidence-backed infrastructure and similarity relationships.
            Shared hosting never proves common attribution — confidence labels
            distinguish observed facts from heuristic candidates.
          </p>
        </div>
      </header>

      <div className="graph-panel__controls">
        <input
          type="text"
          value={domain}
          onChange={e => setDomain(e.target.value)}
          placeholder="Domain to investigate (e.g. evil.example.com)"
          aria-label="Domain for graph investigation"
          onKeyDown={e => e.key === 'Enter' && runInvestigation()}
        />
        <button type="button" onClick={runInvestigation} disabled={loading || !domain.trim()}>
          {loading ? 'Loading…' : 'Investigate'}
        </button>
        <input
          type="text"
          value={campaignId}
          onChange={e => setCampaignId(e.target.value)}
          placeholder="Campaign ID (optional)"
          aria-label="Campaign ID for graph view"
          onKeyDown={e => e.key === 'Enter' && runCampaign()}
        />
        <button type="button" onClick={runCampaign} disabled={loading || !campaignId.trim()}>
          Campaign
        </button>
      </div>

      {error && <div className="graph-panel__empty">{error}</div>}

      {investigation && (
        <div className="graph-panel__results" aria-live="polite">
          {!investigation.center_found && (
            <div className="graph-panel__empty">
              No graph data for this entity yet — run a Deep Scan first to ingest observations.
            </div>
          )}

          {investigation.center_found && (
            <>
              <div className="graph-panel__summary">
                <span><strong>{investigation.domain}</strong></span>
                <span>{investigation.node_count ?? 0} entities · {investigation.edge_count ?? edges.length} relationships</span>
                {(investigation.truncated || investigation.graph?.truncated) && (
                  <span className="graph-panel__muted">(graph truncated at safety limit)</span>
                )}
              </div>

              {investigation.relationship_counts && Object.keys(investigation.relationship_counts).length > 0 && (
                <div className="graph-panel__counts">
                  {Object.entries(investigation.relationship_counts).map(([rel, count]) => (
                    <span key={rel} className="graph-badge graph-badge--count">
                      {rel.replace(/_/g, ' ')}: {count}
                    </span>
                  ))}
                </div>
              )}

              {(investigation.similar_domains?.length ?? 0) > 0 && (
                <p className="graph-panel__muted">
                  Similar domains: {investigation.similar_domains!.join(', ')}
                </p>
              )}

              {Object.entries(grouped).map(([rel, relEdges]) => (
                <div key={rel} className="graph-panel__relgroup">
                  <h3 className="graph-panel__reltitle">{rel.replace(/_/g, ' ')}</h3>
                  <ul>
                    {relEdges.slice(0, 25).map(e => (
                      <li key={e._id}>
                        <code>{nodeLabel(e.src)}</code>
                        <CopyButton text={nodeLabel(e.src)} ariaLabel={`Copy ${nodeLabel(e.src)}`} />
                        <span className="graph-panel__arrow"> → </span>
                        <code>{nodeLabel(e.dst)}</code>
                        <CopyButton text={nodeLabel(e.dst)} ariaLabel={`Copy ${nodeLabel(e.dst)}`} />
                        <span className={`graph-badge ${CONF_CLASS[e.confidence || ''] || ''}`}>
                          {e.confidence || 'unknown'}
                        </span>
                        {edgeLabel(e) && <span className="graph-panel__muted"> {edgeLabel(e)}</span>}
                      </li>
                    ))}
                    {relEdges.length > 25 && (
                      <li className="graph-panel__muted">
                        … {relEdges.length - 25} more {rel} relationship{relEdges.length - 25 === 1 ? '' : 's'} not shown
                      </li>
                    )}
                  </ul>
                </div>
              ))}

              {investigation.caveat && (
                <p className="graph-panel__caveat">{investigation.caveat}</p>
              )}
            </>
          )}
        </div>
      )}
    </section>
  )
}
