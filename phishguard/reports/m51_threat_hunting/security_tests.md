# M51 — Security Tests

26 tests in `backend/tests/test_hunt_module.py`, all passing. Coverage map:

## Injection & validation

| Test | Proves |
|---|---|
| `test_operator_injection_value_rejected` | `{"$where": ...}`-style values rejected |
| `test_operator_injection_q_rejected` | `$`-prefixed free text rejected |
| `test_unknown_filter_field_rejected` | arbitrary field names rejected (allowlist) |
| `test_bad_operator_rejected` | operators outside the 7-op whitelist rejected |
| `test_dict_value_rejected` | nested operator objects in values rejected |
| `test_limit_bounds` / `test_date_order` / `test_or_nesting_bounded` | resource bounds enforced |

Design guarantees behind the tests:

- Field names resolve only through the per-leg `fields` whitelist — user
  input can never reach Mongo as a key.
- `contains`/`q` are `re.escape`d → literal substring semantics, no regex
  injection (e.g. `.*` or catastrophic patterns are inert).
- `in` accepts ≤50 scalar values; scalars are truncated to 500 chars.

## Tenant isolation

| Test | Proves |
|---|---|
| `test_tenant_isolation` | orgA never sees orgB incidents/investigations; orgB sees only its own |
| `test_email_entity_scoped` | `kind=email` investigations invisible cross-tenant |
| `test_saved_search_validates_spec` + run/archive checks | saved searches are org-scoped; cross-tenant run/archive → `LookupError` |
| `test_campaign_pivot_tenant_scoped` | pivot on another tenant's campaign yields no incident refs |

Isolation mechanism: legs marked `org` inject `org_id` equality from the
resolved analyst actor — the same `_get_scoped` path as SOC reads.
Org-less stores (graph, infra, campaigns, evidence) expose only shared
infrastructure indicators, never org-scoped document contents.

## Audit

`test_audit_record_written` — every executed search appends a
`hunt_audit` record with org, actor, entity, filter *field names* (not
values — limits sensitive-data exposure), result count and partial flag.

## Bounded execution

Per-leg fetch ≤ 500, merged pagination, per-leg + overall timeouts with
`partial` flag surfaced to the caller rather than silent failure.
