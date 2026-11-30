# M38 — Duplicate Audit (LIVE — MongoDB Atlas)

Environment: MongoDB Atlas cluster from `backend/.env` `MONGODB_URI`
(database `phishguard`), audited 2025 via `scripts/create_indexes.py`
(audit mode, then `--apply` after CLEAN result).

## Result: ZERO duplicate groups across all 12 unique candidates

| Index | Collection.Keys | Audit | Applied |
|---|---|---|---|
| uq_users_username | users.username | CLEAN | ✅ created |
| uq_org_members_username | org_members.username | CLEAN | ✅ created |
| uq_orgs_org_id | orgs.org_id | CLEAN | ✅ created |
| uq_orgs_name | orgs.name | CLEAN | ✅ created |
| uq_investigations_idem | investigations.(org_id,creator,client_request_id) partial-string | CLEAN | ✅ created |
| uq_soc_incidents_idem | soc_incidents.(org_id,creator,client_request_id) partial-string | CLEAN | ✅ created |
| uq_webhook_deliveries_id | webhook_deliveries.(delivery_id,hook_id) | CLEAN | ✅ created |
| uq_api_keys_hash | api_keys.key_hash | CLEAN | ✅ created |
| uq_api_keys_id | api_keys.key_id | CLEAN | ✅ created |
| uq_investigations_public_id | investigations.investigation_id | CLEAN | ✅ created |
| uq_soc_incidents_public_id | soc_incidents.incident_id | CLEAN | ✅ created |
| uq_siem_configs_org | siem_configs.org_id | CLEAN | ✅ created |

Post-apply verification (`index_information()`): all unique indexes present;
34 non-unique indexes also created. Zero errors.

## If duplicates had existed

The script would have printed each group (key + count, capped at 50) and
marked the index BLOCKED — it never deletes records. Remediation procedure:

1. Export affected collections (`mongodump --collection=<name>`).
2. Identify canonical record per group (earliest `created_at`, or manual
   review for audit-adjacent data — NEVER auto-pick for `admin_audit`,
   `intel_evidence`, `hitl_audit`, `soc_events`).
3. Rename/remove duplicates manually with a reviewed script; re-run audit.
4. Only then `--apply`.

## Live race-condition proof (disposable test DB)

`tests/test_mongodb_live.py::test_concurrent_idempotency_race` — 8 threads
inserting the same `(org_id, creator, client_request_id)` against a unique
partial index: exactly **1 inserted, 7 DuplicateKeyError, 1 document**.
Proves the constraint converts the racy find-then-act into atomic semantics.
