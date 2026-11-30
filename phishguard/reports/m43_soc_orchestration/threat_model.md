# M43 — Threat Model

| Threat | Mitigation | Test |
|---|---|---|
| Cross-tenant run/approval/recommendation access | org_id on every doc; scoped lookups | `test_cross_tenant_*` (3 tests) |
| Unauthorized approval (analyst) | `_role_ok` role gate | `test_analyst_cannot_approve` |
| Self-approval | `separate_approver` default true | `test_full_approval_flow` |
| Expired approval execution | expires_at checked at decide AND execute | `test_expired_approval_cannot_execute` |
| Replay / double execution | executed flag + dedup | same test asserts duplicate |
| Prompt injection in incident notes | notes are inert strings in timeline; no instruction channel to workflow; injection test produces zero approvals | `test_prompt_injection_in_notes_is_inert` |
| Malicious event loops | workflows emit-only on M53 bus; no subscription; no recursive triggers | design + emit-only verified |
| Duplicate workflow launches | active-run guard per subject + client_request_id idempotency + ≤5 running/org | `test_duplicate_active_run_rejected`, `test_idempotent_start` |
| Workflow timeout | deadline check per task; status=failed/timeout | budget enforced (30s cap) |
| Partial failure | per-step try; run marked failed with reason; steps_out preserved | `failure_reason` recorded |
| Store outage | phase2_store fallback; `_emit`/`_audit` best-effort never raise | emit_safe/audit wrapped |
| Preconditions change post-approval | `_revalidate` re-checks incident existence+org, rec status, action | `test_precondition_revalidation_blocks_execution` |
| Destructive action smuggling | EXECUTABLE_ACTIONS whitelist; custom defs restricted to read-only vocabulary | `test_no_destructive_actions_exist` |
| Immutable decision tampering | decision fields set once; second decide fails | `test_decision_is_immutable` |
