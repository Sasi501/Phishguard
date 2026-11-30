# M43 — Approval Design

Extends the M33 approval *model* with stronger guarantees:

| Guarantee | Mechanism |
|---|---|
| Role authorization | `required_role` per recommendation; `_role_ok` enforces org_admin for executable actions server-side |
| Tenant scope | approval/recommendation/run lookups all check `org_id`; cross-org = 404 |
| Expiry | `expires_at = created + 3600s`; expired approvals cannot decide or execute; lazy-expire on access |
| Replay protection | `executed` flag + unique `execution_id`; second execute returns `duplicate:true` |
| Separation of duties | `separate_approver` (default true) — requester cannot approve own request |
| Immutable decisions | status transitions `pending→approved|rejected|expired` only; second decision raises |
| Precondition revalidation | `_revalidate()` re-fetches incident via `_get_scoped` and checks org + rec status + action match *immediately before* execution |
| Idempotent execution | watchlist dedup_key upsert; execute is single-shot |
| No self-approval by copilot | copilot has no approve/execute path; `explain_run` is read-only |

Missing/expired approval → `PermissionError` before any side-effect.
Execution without approval → `PermissionError("no approved approval")`.
