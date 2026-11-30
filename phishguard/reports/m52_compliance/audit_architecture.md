# M52 — Audit Architecture

## Collections

| Collection | Writer | Mutability | Purpose |
|---|---|---|---|
| `admin_audit` | `enterprise_module/audit.py::record` + M52 exports/retention | append-only (no update/delete API) | org/member/key/webhook/playbook/SIEM/monitoring/compliance events |
| `soc_events` (per-incident) | `soc_module/service.py::_audit` | append-only | incident lifecycle timeline |
| `hunt_audit` | `hunt_module/engine.py` | append-only | sensitive search records (actor, fields, counts — not values) |
| `copilot_responses` / `copilot_feedback` | `soc_module/copilot.py` | append-only | AI Q&A audit + analyst feedback |
| `compliance_exports` | `compliance_module/exports.py` | append-only | export manifests + item payloads + sha256 |
| `retention_policies` | `compliance_module/retention.py` | mutable config | per-org retention rules |
| `*_archive` (e.g. `webhook_deliveries_archive`) | `retention.py::apply` | append-only | archived copies |

## Properties

- **No silent mutation**: `admin_audit` has no update/delete code path;
  retention `apply` copies to `*_archive` and *flags* originals
  (`retention_state="archived"`) — originals are never removed.
- **Tenant scoping**: every read view injects `org_id` from the resolved
  actor; cross-tenant reads return empty/404.
- **Integrity**: exports hash canonical item JSON (SHA-256); `verify`
  recomputes — tampering detected (tested).
- **Sensitive-data minimisation**: `hunt_audit` stores filter *field
  names*, not values; API-key audit stores `key_id`, never raw keys
  (tested); `_scrub` strips `_`-prefixed internals on export.

## Read APIs (all `_ent_actor`, org-scoped)

`/api/compliance/activity/` · `/role-history/` · `/key-lifecycle/` ·
`/webhook-audit/` · `/posture/` · `/controls/` · `/retention/` ·
`/exports/` (+`/{id}/`, `/{id}/verify/`)

Mutations (`retention` create/apply/archive) require `org_admin`.
