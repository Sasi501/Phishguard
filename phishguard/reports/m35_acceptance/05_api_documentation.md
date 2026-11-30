# M35 — API Documentation

**Machine-readable spec:** `openapi.json` (generated from `main.app.openapi()` — 90 paths, FastAPI auto-docs at `/docs` when served).

## Authentication model

| Credential | Issued by | Used for | Storage |
|---|---|---|---|
| Analyst Bearer token | `POST /api/login/`, `POST /api/register/` | SOC, investigations submit/list, intel evidence/feedback, predictive drift | HMAC-SHA256 signed, 1 h expiry, stateless |
| `X-ADMIN-KEY` | env `ADMIN_API_KEY` | TI refresh, feed sync, HITL admin, registry promote/artifact, org creation, audit-all, monitoring | Shared secret, deny-by-default when unset |
| `pgk_…` API key | `POST /api/keys/` (org_admin) | `GET /api/integrations/incidents/`, `GET /api/integrations/siem/events/` | SHA-256+salt hash at rest; scopes enforced |

Tenant context (`org_id`) is **always derived server-side** from the credential — never from request bodies/params.

## Endpoint groups (90 paths)

### Public analysis (rate-limited, no auth)
`GET /api/health/` · `GET /api/stats/` · `GET /api/ti/status/`
`POST /api/scan/` (multipart `url`, opt `record_investigation`)
`POST /api/analyze-ensemble/` · `POST /api/analyze-text/` · `POST /api/analyze-domain/` (GET+POST) · `POST /api/analyze-vision/` · `POST /api/screenshot/` · `POST /api/unwrap-redirect/` · `POST /api/discovery/analyze/`
`POST /api/email/analyze/` (multipart `.eml`, opt `record_investigation`)
`POST /api/documents/analyze/` (multipart file, opt `record_investigation`)
`POST /api/phase2/scan/` (JSON `{url, record_investigation}`) · `GET /api/phase2/behavior/history/`
`POST /api/phase2/campaign/fingerprint|observe|match/` · `GET /api/phase2/campaigns[/{id}]`
`POST /api/phase2/forensics/` · `GET /api/phase2/forensics/{id}`
`POST /api/graph/neighbors/` · `GET /api/graph/` · `GET /api/graph/investigation/{domain}` · `GET /api/graph/campaign/{id}`
`GET /api/intel/feeds/` · `POST /api/intel/calibrate/` (pure compute)
`POST /api/infra/analyze/` · `POST /api/predictive/evaluate/`
`GET /api/registry/models*` (metadata public; artifact/promote admin)

### Analyst Bearer (`require_analyst`)
`GET /api/intel/evidence/` + `POST` · `GET /api/intel/feedback/` + `POST` · `POST /api/intel/feedback/{id}/review/` is **admin** (review transition only)
`POST /api/hitl/submit/` · `GET /api/predictive/drift/`

**Investigations (M34):**
- `POST /api/investigations/` — multipart: `kind` (url|text|email|document|image|qr), `url`, `text`, `client`, `client_request_id`, `file` → `{investigation{…,report}, duplicate}`; returns `unified_investigation_id` lineage; idempotent per `client_request_id`
- `GET /api/investigations/?kind&limit` · `GET /api/investigations/{id}/` · `POST /api/investigations/{id}/incident/` → links/creates SOC incident, returns `soc_incident_id`

**SOC (M32):** `GET /api/soc/overview/` · `POST|GET /api/soc/incidents/` · `GET /api/soc/incidents/{id}/` · `GET …/audit/` · `POST …/transition|assign|notes|evidence|adjudicate|report/` · `PUT /api/soc/notes/{id}/` · `GET /api/soc/reports/{id}/`

### Org admin (`org_admin` of that org)
`GET /api/orgs/mine/` · `GET|POST /api/orgs/{id}/members/` · `POST …/members/{u}/role/` · `DELETE …/members/{u}` · `POST|GET /api/keys/` · `POST /api/keys/{id}/revoke|rotate/` · `POST|GET|DELETE /api/webhooks/` · `GET /api/webhooks/deliveries/` · `POST /api/siem/configure/` · `GET /api/siem/status|exports/` · `POST /api/siem/export/` · playbooks CRUD-lite + `/run/` + `/executions/{id}/decide/` · `GET /api/audit/admin/`

### Platform admin (`X-ADMIN-KEY`)
`POST /api/orgs/` · `GET /api/audit/admin/all/` · `POST /api/monitoring/run/` · `GET /api/monitoring/latest/` · `POST /api/ti/refresh/` · `POST /api/intel/feeds/sync/` · HITL admin · registry artifact/promote

### Integration API (`pgk_` key + scope)
`GET /api/integrations/incidents/` (`incidents:read`) · `GET /api/integrations/siem/events/` (`events:export`)

## Unified investigation identity

Every analysis surface can return `unified_investigation_id` (`inv-…`):
- Opt-in flag `record_investigation=1|true` on `/api/scan/`, `/api/analyze-ensemble/`, `/api/email/analyze/`, `/api/documents/analyze/`, `/api/phase2/scan/` (JSON bool).
- Always on `POST /api/investigations/`.
- The ID is stable across clients (web/extension/Android) and links to `soc_incident_id` (`inc-…`) via the incident endpoint — this is the cross-platform join key required by M34.
