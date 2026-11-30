# M51 — Index Requirements

## Recommended MongoDB indexes

| Collection | Index | Serves |
|---|---|---|
| `investigations` | `{org_id:1, created_at:-1}` | org-scoped list + date sorts |
| `investigations` | `{org_id:1, kind:1, target:1}` | kind filters, target contains |
| `soc_incidents` | `{org_id:1, created_at:-1}` | incident hunts |
| `soc_incidents` | `{org_id:1, severity:1, state:1}` | severity/state filters |
| `soc_incidents` | `{campaign_id:1}` | campaign pivots |
| `infra_observations` | `{registrable_domain:1, observed_at:-1}` | domain hunts |
| `infra_observations` | `{"signature.ips":1}` | IP hunts (multikey) |
| `infra_observations` | `{"signature.cert_fingerprint":1}` | cert reuse hunts |
| `campaign_observations` | `{campaign_id:1, recorded_at:-1}` | campaign hunts |
| `campaign_observations` | `{domain:1}` | domain→campaign pivot |
| `graph_entities` | `{type:1, value:1}` | entity lookups (unique in practice) |
| `intel_evidence` | `{"finding.sha256":1}` | hash hunts |
| `intel_evidence` | `{scan_id:1, timestamp:-1}` | evidence-by-scan |
| `hunt_searches` | `{org_id:1, updated_at:-1}` | saved-search list |
| `hunt_audit` | `{org_id:1, ts:-1}` | audit review; TTL index on `ts` (e.g. 90 d) recommended |

## Notes

- Regex `contains`/`q` searches are case-insensitive substring matches —
  they cannot use indexes efficiently. Acceptable at current store sizes;
  if collections grow large, add a dedicated text index or pre-normalised
  `search_text` field per collection.
- The per-leg fetch cap (≤500) bounds memory regardless of index coverage.
- `hunt_audit` should get a TTL index (`ts`, ~90 days) in production —
  not created automatically to avoid surprising schema changes.
- In-memory fallback has no indexes; performance tests reflect that
  worst case and still complete in single-digit ms at ~600 docs.
