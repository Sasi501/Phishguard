# M72→M73 Backend Acceptance (live, :8000, Mongo connected)

| Check | Result |
|---|---|
| `GET /api/health/` | 200, ~0.39s |
| `GET /api/stats/` | 200 |
| `GET /api/ti/status/` | 200 |
| `POST /api/login/` (valid) | 200 + JWT |
| `POST /api/login/` malformed JSON | 422 |
| `POST /api/scan/` url=example.com | 200, `ensemble_score_percent:2.65`, `risk_level:safe`, `analysis_status:complete`, per-engine `engine_status` |
| `POST /api/scan/` url=not-a-url | 400 |
| `GET /api/investigations/` (auth) | 200, org-scoped rows |
| `GET /api/hitl/pending/` unauthenticated | 403 |
| `GET /api/soc/incidents/` no token / garbage token | 401 / 401 |
| `GET /api/hitl/pending/` analyst token (admin-only) | 403 |
| Endpoint surface | ~90 routes: scan, investigations, SOC (incidents/orchestration/copilot), hunt, campaigns, graph, intel feeds, compliance, HITL, orgs, API keys, webhooks |

Rate limiting: not observed as a distinct middleware in this pass; abuse control appears to be auth+RBAC scoped. Tenant isolation: `org_id` field present and filtered on reads.
