# M52 — Control Inventory

Audit of existing governance surfaces (M33 enterprise module, M32 SOC,
M50 copilot, M51 hunt) plus new M52 surfaces.

## Existing controls (verified in code)

| Area | Implementation | Audit coverage |
|---|---|---|
| Tenant context | `enterprise_module/context.py` — org_id from membership only | n/a |
| RBAC | `org_admin`/`analyst`/`viewer` + SOC roles; `require_org_role` | member.*, org.* |
| Admin audit | `enterprise_module/audit.py` — append-only `admin_audit`, no update/delete path | self |
| API keys | salted SHA-256, show-once, scopes, revoke/rotate | api_key.created/revoked/rotated |
| Webhooks | HMAC-signed deliveries, SSRF re-validation, idempotent | webhook.created/disabled |
| SIEM | NDJSON export + config | siem.configured/export |
| Playbooks | approval workflow | playbook.* |
| SOC | incidents, notes, timeline, evidence refs | soc events + `_audit` |
| Hunt | structured queries | `hunt_audit` per search |
| Copilot | read-only, grounded, injection-safe | `copilot_responses`/`copilot_feedback` |

## New M52 controls

| Control | Implementation |
|---|---|
| Org posture dashboard | `compliance_module/posture.py` → `GET /api/compliance/posture/` |
| Admin activity history | `history.py::admin_activity` → `/api/compliance/activity/` |
| Role-change history | `history.py::role_history` → `/api/compliance/role-history/` |
| API-key lifecycle view | `history.py::key_lifecycle` → `/api/compliance/key-lifecycle/` |
| Webhook audit view | `history.py::webhook_audit` → `/api/compliance/webhook-audit/` |
| Retention policies | `retention.py` — archive-only, immutable blocklist |
| Exports + integrity | `exports.py` — canonical SHA-256 manifests + verify |
| Control mapping | `controls.py` — 18 controls, versioned `controls-1.0.0` |

## Gaps found during audit (documented, not hidden)

- `set_member_role`/`remove_member` do not record the *previous* role in
  audit detail — history shows the new role only.
- Webhook secret rotation has no dedicated endpoint (delete+recreate only).
- SIEM token stored in config doc (needed for operation); encryption-at-
  rest is deployment-dependent → control PG-C-15 marked `partial`.
- No application-level backup/DR → PG-C-16 `partial`.
- No vuln scanning/patch management → PG-C-17 `partial`.
- No privacy notice/consent workflows → PG-C-18 `partial`.
