# M51 — Searchable Entity Inventory

## Collections searched by the hunt engine

| Collection | Module | Org-scoped | Searchable fields (user-facing) | Date field |
|---|---|---|---|---|
| `investigations` | investigation_module | yes (`org_id`) | id, target, kind, filename, client, incident | `created_at` |
| `soc_incidents` | soc_module | yes (`org_id`) | id, title, url, severity, state, priority, campaign, assignee | `created_at` |
| `campaign_observations` | campaign_module | no | id, campaign, domain, url | `recorded_at` |
| `campaigns` | campaign_module | no | id | `created_at` |
| `graph_entities` | graph_module | no | id, value, type | `last_seen` |
| `infra_observations` | infra_module | no | id, domain, host, status, asn, ip, cert, ns, mx | `observed_at` |
| `intel_evidence` | intelligence_module | no | id, scan, engine, type, source, hash (`finding.sha256`) | `timestamp` |

## Entity → leg mapping

| Entity | Legs |
|---|---|
| `url` | investigations.target · soc_incidents.url/title · campaign_observations.url/domain |
| `domain` | graph_entities(type=domain) · infra_observations · campaign_observations · investigations.target |
| `ip` | infra_observations.signature.ips · graph_entities(type=ip) |
| `hash` | intel_evidence.finding.sha256 |
| `campaign` | campaigns · campaign_observations · soc_incidents.campaign_id |
| `brand` | graph_entities(type=brand) |
| `email` | investigations(kind=email) |
| `infra` | infra_observations (all signature fields) |
| `investigation` | investigations |
| `incident` | soc_incidents |
| `any` | curated fan-out across all stores (requires `q` or `filters`) |

## Not directly searchable (documented gaps)

- `soc_notes`, `copilot_responses`, `analyst_feedback` — not exposed as hunt entities this milestone.
- `email_module` raw messages — only investigation-level metadata is searchable; MIME body content is not indexed for hunt queries.
- `forensic_reports` — reachable via investigation/incident pivots, not a first-class entity.
- `admin_audit` — intentionally excluded from analyst-facing search.
