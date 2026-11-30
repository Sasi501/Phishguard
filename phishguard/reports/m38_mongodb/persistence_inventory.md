# M38 — Persistence Architecture Inventory

Two persistence tiers exist (confirmed by source inspection):

- **Tier A — `phase2_store`**: async key/value + collection helpers with
  Mongo→memory fallback. Used by ~17 modules.
- **Tier B — direct `db.*` (Motor)**: `main.py` (users, stats) and
  `detector/hitl_service.py` (hitl_queue, hitl_audit). No fallback — hard
  failure when Mongo is down (503 / exception).

## Collection inventory

| Collection | Module | Backend | Fallback | Write paths | Read paths |
|---|---|---|---|---|---|
| `users` | main.py auth | direct db | none (503) | register insert_one | login/register find_one |
| `stats` | main.py | direct db | none (try/except → zeros) | scan endpoints update_one $inc | api_stats find_one |
| `hitl_queue` | hitl_service | direct db | none (**was: AttributeError 500 → now PersistenceUnavailable→503**) | submit_url insert_one, resolve/set_case find_one_and_update upsert | pending find, check_hitl_override find_one |
| `hitl_audit` | hitl_service | direct db | none | _write_audit insert_one | get_audit_logs find |
| `orgs` | enterprise/context | phase2 | memory | create_org, ensure_default_org insert_doc | get_org find_one |
| `org_members` | enterprise/context | phase2 | memory | add_member insert_doc, set/remove update/delete | membership find_one (every request!), list_members |
| `api_keys` | enterprise/api_keys | phase2 | memory | create_key insert_doc, revoke/rotate update_one | resolve_key find_many (every API-key auth), list_keys |
| `investigations` | investigation/service | phase2 | memory | record_investigation insert_doc (**now DuplicateKeyError-aware**), link update_one | list/get find_*, idempotency find_one |
| `soc_incidents` | soc/service | phase2 | memory | create_incident insert_doc (**dup-aware**), transitions/assign/adjudicate update_one | list/get/find_one, _actor_ctx |
| `soc_events` | soc/service | phase2 | memory | _audit insert_doc per action | timeline find_many |
| `soc_notes` | soc/service | phase2 | memory | add_note insert_doc, update_one | find_many |
| `soc_reports` | soc/service | phase2 | memory | insert_doc | find_one |
| `intel_evidence` | intelligence/evidence, soc | phase2 | memory | record_evidence insert_doc (**immutable**), feedback insert/update | find_many, find_one |
| `analyst_feedback` | intelligence/evidence | phase2 | memory | insert_doc, update_one | find_one/find_many |
| `webhook_subscriptions` | enterprise/webhooks | phase2 | memory | subscribe insert_doc, update_one | emit_event find_many, find_one |
| `webhook_deliveries` | enterprise/webhooks, monitoring | phase2 | memory | emit_event insert_doc (**dup-aware**), redeliver update_one | find_one/find_many |
| `siem_configs` | enterprise/siem | phase2 | memory | configure delete_many+insert_doc | find_one per export |
| `siem_exports` | enterprise/siem, monitoring | phase2 | memory | insert_doc per export | find_many |
| `admin_audit` | enterprise/audit | phase2 | memory | record insert_doc (**append-only**) | history find_many |
| `response_playbooks` | enterprise/playbooks | phase2 | memory | insert_doc, update_one | find_one/find_many |
| `playbook_executions` | enterprise/playbooks | phase2 | memory | insert_doc, update_one | find_one/find_many |
| `monitoring_snapshots` | enterprise/monitoring | phase2 | memory | insert_doc, delete_many (bounded history) | find_many |
| `campaigns`, `campaign_observations` | campaign/service | phase2 | memory | insert_doc, update_one, delete_many | find_* (had 4 pre-existing indexes) |
| `graph_entities`, `graph_edges` | graph/service | phase2 | memory | insert_doc, update_one | find_many |
| `site_snapshots` | behavior/service | phase2 | memory | insert_doc, delete_many | find_many |
| `forensic_reports` | forensic/service | phase2 | memory | insert_doc | find_one |
| `infra_observations` | infra/service | phase2 | memory | insert_doc | find_many |

## Pre-M38 defects confirmed

1. `get_db()` returns a lazy Motor handle — it does NOT verify connectivity.
   `phase2_store` therefore only discovers outages at operation time and
   silently degraded **every** failed write to memory while callers saw
   normal success responses (false persistence-success).
2. `hitl_service` used `db.hitl_queue` with no None-guard → `AttributeError`
   → HTTP 500 when Mongo was down.
3. All idempotency was find-then-act — racy under concurrency; no unique
   indexes existed anywhere (verified: 0 unique indexes repo-wide pre-M38).
4. `DuplicateKeyError` (had it ever occurred) would have been swallowed into
   the memory fallback — a uniqueness violation masquerading as a write.
5. Memory fallback was invisible: no counters, no health signal, no
   response marker; stale memory state could diverge silently from Mongo.
