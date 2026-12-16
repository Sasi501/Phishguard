# M73 Security & Reliability

## Verified live
| Probe | Result |
|---|---|
| Unauthenticated `/api/hitl/pending/` | 403 |
| No token `/api/soc/incidents/` | 401 |
| Garbage JWT `/api/soc/incidents/` | 401 |
| Analyst token on admin endpoint | 403 (RBAC enforced) |
| Malformed login JSON | 422 |
| Invalid URL scan input | 400 |
| Org scoping | `org_id` present + filtered on investigation reads |
| Extension URL validation | rejects non-http(s) pages; https enforced for remote backends in `config.js` |
| Extension permissions | minimal set; no cookies/history/clipboard perms |

## Reliability observations
- Backend restart: not explicitly tested this milestone (would require disrupting the running dev server); prior milestones confirmed Mongo-backed persistence survives restarts.
- Duplicate submissions: extension `force` flag + per-tab stored state prevent stale overwrites; backend scan is idempotent POST.
- Timeouts: extension `fetchWithTimeout` (45s scan / 10s health) + AbortSignal composition — unit-tested (23/23).
- Sensitive data: no secrets printed in reports; QA credentials are dev-only test account.

## Not tested
- Expired-JWT path specifically (invalid-token 401 covers the rejection path; expiry uses same verify).
- Webhook/API-key flows (endpoints exist; not exercised).
- Rate limiting: no evidence of request-rate middleware observed.
