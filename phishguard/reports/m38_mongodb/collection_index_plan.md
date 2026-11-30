# M38 — Collection & Index Plan

## Uniqueness model (implemented)

| Collection | Constraint | Rationale |
|---|---|---|
| `users.username` | UNIQUE | login identity; register was find-then-act |
| `org_members.username` | UNIQUE | one-org-per-user (membership() reads single doc) |
| `orgs.org_id`, `orgs.name` | UNIQUE | tenant id + create_org name check |
| `investigations` `(org_id, creator, client_request_id)` | UNIQUE, partial `client_request_id: {$type:"string"}` | idempotent submission — matches actual dedup query (includes creator, unlike the looser spec suggestion; enforced atomically now) |
| `soc_incidents` `(org_id, creator, client_request_id)` | UNIQUE, same partial | idempotent incident creation |
| `webhook_deliveries` `(delivery_id, hook_id)` | UNIQUE | deterministic delivery id — prevents double-send race. Compound because the same delivery_id legitimately fans out to multiple hooks |
| `api_keys.key_hash`, `api_keys.key_id` | UNIQUE | verification lookup integrity |
| `investigations.investigation_id`, `soc_incidents.incident_id` | UNIQUE | public identifiers |
| `siem_configs.org_id` | UNIQUE | one config per org (configure() replaces) |

Deviation note: the spec suggested `(org_id, client_request_id)` for
investigations; the app's dedup semantics are `(org_id, creator,
client_request_id)` — two creators in one org may legitimately reuse a
client-supplied key. The implemented index matches actual semantics exactly;
`record_investigation`/`create_incident` now catch `DuplicateKeyError` and
return the winning record (`duplicate: True`) instead of relying on the
pre-check alone.

## Non-unique index plan (34 indexes, applied live)

Justified by actual query patterns — tenant-scoped filters, queue scans,
timelines, idempotency lookups, prefix searches. Full list in
`db.NON_UNIQUE_INDEXES` and `scripts/create_indexes.py` output.

Deliberately NOT indexed (write-cost > read-benefit at current scale):
- `admin_audit.action`/`actor` — history() only filters org_id+sorts ts.
- `soc_events` org_id alone — always queried via incident_id.
- `intel_evidence.finding` — never queried by content.
- `webhook_deliveries.status` alone — always compound with hook_id/org.
- TTL indexes: NOT created — audit/evidence collections are immutable;
  retention is a policy decision (see runbook), not an auto-expiry.

## Application

- `db.ensure_indexes()` creates the 34 non-unique indexes idempotently at
  startup (`init_db`) — safe regardless of duplicates.
- Unique indexes are created ONLY by `scripts/create_indexes.py --apply`
  after the duplicate audit passes. Verified live: audit CLEAN → all 12
  created on the Atlas `phishguard` DB, 0 errors.
