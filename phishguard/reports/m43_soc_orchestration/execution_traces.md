# M43 — Execution Traces (representative)

## Happy path

```
POST /api/soc/orchestration/runs/ {incident_id: inc-…}
→ run-… status=running → 6 read-only steps → status=completed
→ rec-… kind=add_watchlist approval_status=pending
POST …/request-approval/ → ap-… pending, expires_at=+3600
POST …/approvals/ap-…/decide/ {approve:true} (admin2 ≠ requester)
→ approved
POST …/recommendations/rec-…/execute/
→ _revalidate(incident org/state, rec pending, action match)
→ soc_watchlist upsert (dedup_key) → status=executed
→ audit: orchestration.recommendation_executed
```

## Denied paths (all verified)

- execute w/o approval → `PermissionError: no approved approval`
- self-approve → `PermissionError: separation of duties`
- analyst decide → `PermissionError: approval requires role org_admin`
- expired → `PermissionError: approval expired before execution`
- incident deleted post-approval → `LookupError` from `_get_scoped`
- second execute → `{duplicate: true}` no side-effect
- cross-tenant any-resource → `LookupError` (404-equivalent)

## Audit events emitted

`orchestration.workflow_registered`, `.run_completed`, `.run_failed`,
`.run_cancelled`, `.approval_requested`, `.approval_approved`,
`.approval_rejected`, `.recommendation_executed` — all via
`enterprise_module.audit` with org_id.
