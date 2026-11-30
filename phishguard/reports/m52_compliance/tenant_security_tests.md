# M52 — Tenant Security Tests

Covered across `tests/test_compliance.py` (19 tests total).

## Isolation proofs

| Test | Proves |
|---|---|
| `test_posture_tenant_isolation` | orgB posture sees only its own members/incidents/audit |
| `test_activity_category_filter` (orgB record check) | Alice's activity never includes orgB `member.removed` |
| `test_activity_actor_and_days_filters` | actor filter can't reach other tenants' actors |
| `test_retention_tenant_isolation` | apply/archive of orgA policy by orgB → `LookupError` |
| `test_export_tenant_isolation` | cross-tenant export list/get/verify denied; orgB export is orgB-only |
| `test_incident_export_with_notes_and_verify` | export only returns the requested org's incident + notes |

## Mechanism

- Every compliance read injects `{"org_id": ctx.org_id}` where `org_id`
  comes from `resolve_principal` (membership record — never client
  input).
- Mutations additionally require `org_admin` via `require_org_role`.
- `get_export`/`verify_export`/`apply`/`archive_policy` all verify
  `doc.org_id == ctx.org_id` and raise `LookupError` otherwise.

## Immutability proofs

- `test_immutable_collections_rejected` — 6 representative immutable
  collections rejected at policy creation.
- `test_evaluate_then_apply_archives_not_deletes` — after apply: both
  originals still present, one flagged `retention_state="archived"`,
  archive copy exists, `deleted == 0`, audit record written, second
  apply is a no-op.
- `admin_audit` itself has no update/delete code path (verified by
  inspection — `enterprise_module/audit.py` exposes only `record` and
  `history`).

## Auth notes

- All endpoints sit behind `_ent_actor` (`require_analyst` token);
  retention mutations require `org_admin` role.
- API-key-authenticated callers (`require_api_key`) are not granted
  compliance endpoints — compliance is an interactive-analyst surface.
