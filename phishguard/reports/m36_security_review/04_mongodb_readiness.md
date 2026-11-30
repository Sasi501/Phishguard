# PC-ONLY AUDIT 4 — MongoDB Persistence & Enterprise Readiness

**Environment reality:** No MongoDB available — no `mongod`/`mongo`/`mongosh`/`docker` on PATH, nothing listening on 127.0.0.1:27017 (connect timed out), `backend/.env` has `MONGODB_URI` set but points at the absent localhost instance. **All live persistence checks are NOT TESTED** — this is source-level analysis only. No MongoDB acceptance is claimed.

## Architecture: two persistence tiers (asymmetric failure modes)

**Tier 1 — `phase2_store` (silent fallback):** used by behavior, campaign, forensic, graph, infra, intelligence/evidence, investigation, soc, and all enterprise modules (~20 collections). Every op: try Motor → on *any* exception log-warning → write/read process-local `_MEM` dict. Never raises.

**Tier 2 — direct `db.*` (hard fail):** `detector/hitl_service` (`hitl_queue`, `hitl_audit`), `users` (login/register), `stats`. These call `get_db()` and use the Motor handle directly — no memory fallback. `login`/`register` check `db is None` → 503; other paths let Motor exceptions propagate (→ 500 via handler). `hitl_service.submit_case` does `db.hitl_queue` with **no None-check** → AttributeError → 500 when DB absent.

`db.get_db()`: lazy Motor client, `serverSelectionTimeoutMS=500`, 30 s retry backoff (`DB_RETRY_INTERVAL_SECONDS`), TLS validation on by default (`MONGODB_TLS_ALLOW_INVALID_CERTIFICATES` escape hatch warns loudly). `init_db` seeds `stats._id=global`, deletes demo user — only when DB reachable.

## Collection & index inventory

| Collections (constants verified in source) | Indexes | Notes |
|---|---|---|
| `site_snapshots`, `campaign_observations`, `campaigns` | `campaign_id`, `domain`, `url`, `last_seen` — created by `campaign_module._ensure_indexes()` | **non-unique only** |
| `soc_incidents`, `soc_events`, `soc_notes`, `soc_reports`, `intel_evidence` | **none** | org_id equality filters |
| `investigations` | **none** | `client_request_id` idempotency is find-then-insert — **race window, no unique index** |
| `orgs`, `org_members` | **none** | one-org-per-user enforced in app code only (`add_member` check-then-insert — racy) |
| `api_keys`, `admin_audit`, `webhook_subscriptions`, `webhook_deliveries`, `siem_configs`, `siem_exports`, `response_playbooks`, `playbook_executions`, `monitoring_snapshots`, `forensic_reports`, `graph_entities`, `graph_edges`, `infra_observations`, `analyst_feedback` | **none** | all auto-created on first write |
| `users`, `stats`, `hitl_queue`, `hitl_audit` | **none** | direct-Motor tier; `users.username` uniqueness app-level only — concurrent register can duplicate |

**Zero unique indexes exist in the entire codebase** (`create_index`/`ensure_index` grep: only campaign_module's 4 non-unique indexes).

## Tenant-isolation evidence (source-verified)

All scoped queries filter `{"org_id": ctx["org_id"], ...}` where `org_id` comes from `resolve_principal` (membership record or `default`) — equality semantics are identical on both backends, so tenant isolation is backend-agnostic and was test-verified in Audit 3 (179 tests incl. cross-tenant IDOR → 404). Memory `_mem_find_*` implements equality-only matching — sufficient for all current phase2_store queries (verified: no `$in`/`$ne`/`$or`/`$regex` operator queries reach phase2_store; the only operator query, `hitl_queue` `$in`, uses direct Motor).

## Memory-fallback risk analysis — CONFIRMED RISKS

1. **False persistence-success responses (YES, confirmed):** `insert_doc`/`update_one`/`delete_many` return normally after memory fallback; callers return ordinary success payloads ("investigation recorded", "incident created"). **No response field, header, or log-at-request-time indicates degraded persistence.** An operator cannot distinguish durable from volatile writes via the API.
2. **Split-brain on flaky connections:** Motor ops that fail mid-window write to `_MEM`; after recovery, reads hit Mongo only → memory-resident docs become invisible yet still "exist" until process restart (then lost). No reconciliation.
3. **Semantic divergence:** `_mem_update_one` upserts `dict(query)` literally and supports only `$set/$inc/$push/$addToSet`; `_mem_find_*` is equality-only with no sort. Current callers stay within these limits today, but any future operator query silently returns wrong (empty) results on the fallback path — a latent correctness trap.
4. **Per-process memory:** multi-worker deployments each hold divergent `_MEM`.
5. **Idempotency races:** `client_request_id`, `users.username`, `org_members.username`, webhook `delivery_id` dedup are all find-then-act with **no unique-index backstop** — concurrent duplicates possible on either backend.

## Restart & recovery

- **Process restart (Mongo up):** durable data persists (source-implied; Motor + standard collections). Memory-only data lost — silent.
- **Process restart (Mongo down):** everything since last durable write is gone; `get_db` retries after 30 s backoff — recovery is automatic but unverified live.
- **Connection loss mid-run:** per-op fallback (risk #2 above). `serverSelectionTimeoutMS=500` bounds the stall.

## Sensitive-data handling

- `users.password`: PBKDF2-HMAC-SHA256, 200k iterations, per-user salt, `compare_digest` verify ✓
- `api_keys`: SHA-256+salt hash only; raw shown once; `key_hash`/`salt` stripped from list responses ✓
- `admin_audit`: append-only, no mutation path ✓
- **Plaintext at rest:** webhook `secret` (needed for HMAC signing), SIEM connector tokens, `org_members`/`api_keys` metadata — no field-level encryption; relies on DB/network security. Documented, acceptable for prototype, flag for enterprise.
- No evidence of credentials in logs (warning logs include exception text only).

## Missing operational controls

- No backup/restore tooling, no dump/restore scripts, no retention/TTL indexes anywhere.
- No unique constraints (see above) — integrity is app-level only.
- No degraded-persistence signal (health endpoint reports Mongo ping but not fallback state).
- No index coverage except campaigns — every other query is a collection scan (fine at prototype scale, will not scale).
- No change-stream/watch or oplog usage; no transaction usage (multi-doc invariants like playbook approve→execute are not atomic).
- No sharding/replica-set assumptions documented; single-node URI only.

## Per-check verdicts

| Check | Verdict |
|---|---|
| Mongo init & failure behavior (source) | **PASS** — lazy client, bounded backoff, TLS default-on, graceful degradation |
| Collection/index inventory | **PARTIAL** — ~25 collections identified; only 4 non-unique indexes exist |
| Unique indexes & duplicate handling | **FAIL** — zero unique indexes; all dedup is racy app-level check-then-act |
| Tenant-scoped queries | **PASS** (source + memory-backend tests; live Mongo NOT TESTED) |
| Incident/investigation/campaign/evidence persistence | **NOT TESTED** live; source paths correct |
| Append-only audit | **PASS** (source: no mutation API; live NOT TESTED) |
| Restart persistence | **NOT TESTED** |
| Connection loss/recovery | **PARTIAL** — bounded backoff exists; split-brain fallback risk confirmed by code |
| Silent memory fallback | **FAIL as designed risk** — confirmed: no degraded-mode signal, false success possible, split-brain possible |
| Concurrency/duplicate submission | **PARTIAL** — idempotency keys exist but unenforced at DB level |
| Backup/restore/retention | **FAIL** — nothing exists |
| Sensitive fields | **PARTIAL** — passwords/keys hashed; webhook+SIEM secrets plaintext |
| Live Mongo acceptance | **NOT TESTED** — no instance available |

## Bottom line

**MongoDB is NOT verified as an enterprise backend.** The code is Mongo-shaped and tenant-correct, but: (a) zero live verification was possible; (b) the silent memory fallback can return success for volatile writes with no degraded signal; (c) no unique indexes means integrity depends entirely on app-level races; (d) no backup/retention/ops tooling exists. Recommended before any production claim: stand up Mongo, run the full suite against it, add unique indexes (`users.username`, `(org_id, client_request_id)`, `(org_id, delivery_id, hook_id)`), surface a degraded-persistence flag, and add ops runbooks.
