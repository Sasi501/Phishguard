# M52 — Retention Design

## Policy model (`retention_policies`, org-scoped)

```json
{"policy_id", "org_id", "collection", "retain_days": 1–3650,
 "mode": "archive", "enabled": true, "created_by", "created_at",
 "last_run_at", "last_run_count", "archived": false}
```

## Hard rules

1. **Immutable blocklist** — `IMMUTABLE_COLLECTIONS` includes
   `admin_audit`, `hunt_audit`, `intel_evidence`, `forensic_reports`,
   `soc_incidents`, `soc_notes`, `investigations`, `org_members`,
   `orgs`, `api_keys`, `webhook_subscriptions`, `siem_configs`,
   `response_playbooks`, `playbook_executions`, `copilot_*`,
   `analyst_feedback`, `campaigns`, `infra_observations`,
   `graph_entities`, `graph_edges`. Policy creation targeting these is
   rejected with `ValueError`.
2. **Archivable whitelist** — only `webhook_deliveries`, `siem_exports`,
   `monitoring_snapshots`, `hunt_searches`.
3. **Archive ≠ delete** — `apply` copies each eligible record into
   `<collection>_archive` (with `archive_of`, `archived_at`,
   `policy_id`) and sets `retention_state="archived"` + `archived_at` on
   the original. `deleted: 0` is always returned. There is **no delete
   path** in the module.
4. **Eligibility** — record's date field (`created_at`/`exported_at`/
   `started_at`/`updated_at`) older than `now − retain_days`, and not
   already archived.
5. **Audit** — policy create/archive/apply each write `admin_audit`
   records (`retention.policy_created`, `.policy_archived`,
   `.applied` with counts).
6. **Bounds** — ≤50 active policies/org, ≤1000 docs per apply,
   `evaluate` is read-only and reports `truncated` if the scan hit the
   cap.

## Operational notes

- `apply` is invoked manually via API (or scheduled externally hitting
  the endpoint) — deterministic, no background threads.
- Physical deletion, if ever required by a retention schedule, is a
  deployment/DBA decision outside this module — the application never
  performs it silently.
- `hunt_searches` archival moves saved searches out of the active list;
  they remain recoverable from `hunt_searches_archive`.
