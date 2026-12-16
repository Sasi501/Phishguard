# REVIEW 1 — RBAC & Admin Workflow Verification

**Date:** 2026-10-02 · Backend :8000 (MongoDB Atlas) · All status codes from live HTTP calls · Tokens minted via the app's own `_issue_auth_token` HMAC scheme (same as `/api/login/`); **no credentials, keys, or tokens appear in this report**.

## Role model (from source)

| Layer | Mechanism | Grants |
|---|---|---|
| `require_admin` | `X-ADMIN-KEY` header == `ADMIN_API_KEY` env | HITL queue/resolve/audit, TI refresh, model registry, feed sync, monitoring run, org creation (also needs analyst token) |
| `require_analyst` | signed Bearer token (`/api/login/`, 1h expiry) | investigations, SOC, realtime, compliance reads, hunt, org self-view |
| `require_org_role` | `org_members` record → `org_admin`/`analyst`/`viewer` | member/key/webhook-delete/SIEM-config/retention-admin = org_admin only; webhook-subscribe/siem-export/playbooks = org_admin+analyst |
| SOC role | `SOC_LEAD_USERS` env → `lead` | adjudicate, reopen, assign_any, close_any |
| Tenant | `org_id` resolved server-side from membership only | all queries org-scoped; explicit cross-org checks → 403 |

**Accounts used:** `review1auditor` + `rbacprobe2` (fresh signed tokens; both resolve to `default` org, `org_role=analyst`, `soc_role=analyst` — `SOC_LEAD_USERS` unset, `org_members` collection empty). `X-ADMIN-KEY` from `.env`.

## Role × permission matrix (live HTTP)

### Unauthenticated
| Endpoint | Result |
|---|---|
| GET `/api/investigations/`, `/api/soc/incidents/`, `/api/realtime/events/`, `/api/compliance/posture/`, `/api/hunt/searches/`, `/api/orgs/mine/`, `/api/keys/` | **401** ×7 |
| POST `/api/soc/incidents/` | **401** |
| GET `/api/hitl/pending/` (no key) | **403** |
| GET `/api/hitl/pending/` (wrong key) | **403** |

### Admin key (`X-ADMIN-KEY`)
| Operation | Result |
|---|---|
| GET `/api/hitl/pending/` valid key | **200** |
| GET `/api/hitl/audit-logs/` valid key | **200** |
| POST `/api/orgs/` admin key but **no analyst token** | **401** (dual-auth enforced) |
| POST `/api/orgs/` analyst token but **no admin key** | **403** |
| POST `/api/intel/feeds/sync/` analyst token, no key | **403** |

### Analyst — allowed (all **200**)
GET investigations, soc/incidents, compliance/posture, compliance/controls, orgs/mine, hunt/searches, playbooks, realtime/events, webhooks, siem/status · POST webhook subscribe (created `hook-b9bb7c56c83f`, later deactivated) · POST `/api/siem/export/` · SOC: create incident `inc-a465a792f011`, add note, transition open→triaged.

### Analyst — correctly denied (**403**)
| Operation | Detail |
|---|---|
| POST/GET `/api/keys/` | org_admin required |
| POST `/api/orgs/default/members/` | org_admin required |
| POST `/api/compliance/retention/` | org_admin required |
| POST `/api/siem/configure/` (valid body) | `requires org role in ('org_admin',), have analyst` |
| GET `/api/orgs/org-other/members/` | `cross-org access denied` |
| POST `/api/orgs/org-other/members/` | 403 |
| POST `/api/soc/incidents/{id}/adjudicate/` | `adjudication requires the lead role` |
| POST assign by **non-involved** analyst (`rbacprobe2`) | `only the creator, current assignee or a lead may reassign` |
| GET `/api/hitl/pending/`, feeds sync (no admin key) | 403 |

### Same-org vs cross-user (default org)
- Second analyst reads org incidents → **200** (org-scoped read is intended)
- Non-involved analyst reassign → **403**; add note → **200** (collaborative notes are org-scoped by design)
- `GET /api/orgs/mine/` → `role: analyst, soc_role: analyst`, 0 members

## NOT VERIFIED — honest gaps

- **org_admin success path**: `org_members` is empty and no authorized org_admin account exists; bootstrap requires direct DB membership insert, which was not performed (would be an undocumented privilege grant). All org_admin operations verified as *correctly rejected* for analyst; success path relies on unit tests (`test_enterprise_module.py` — passed in suite).
- **SOC lead success path**: `SOC_LEAD_USERS` unset → no lead account; lead-only actions verified as rejected for analyst.
- **viewer role**: no viewer accounts exist.
- **True cross-org data isolation**: only the `default` org has data; verified via explicit org-id checks (403) + org-scoped queries in code + multi-org unit tests, not a live second-tenant dataset.
- **Admin org creation** (`POST /api/orgs/` with key+token → 200) not executed to avoid permanent test orgs (no delete endpoint).

## Regression evidence

RBAC suites passed in the full run: `test_enterprise_module.py`, `test_m24_auth_hardening.py`, `test_m56_contracts.py`, `test_realtime.py` (multi-org cases) — all within **1318 passed / 0 failed**.

## Cleanup

Probe webhook `hook-b9bb7c56c83f` deactivated (`active=false, disabled=true` — the app's own soft-delete semantics; analyst lacks DELETE permission by design). Probe incident `inc-a465a792f011` and SIEM export record left as legitimate audit/SOC data. Minted tokens expire ≤2h. Nothing staged, committed, or pushed.

## Verdict: **PASS WITH LIMITATIONS**

Unauthenticated, analyst, and admin-key layers fully verified live with correct allow/deny behavior. org_admin/viewer/lead success paths are **NOT VERIFIED** — no authorized accounts exist and creating them would violate the no-backdoor rule.
