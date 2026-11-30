# M43 — Test Results

Suite: `tests/test_soc_orchestration.py` — 16 tests, in-memory store.

| Area | Tests | Result |
|---|---|---|
| Read-only run lifecycle | completes with findings/recs, tasks_completed, run_id, org | PASS |
| Idempotency | client_request_id dedup; active-run guard; ≤5/org cap | PASS |
| Tenant isolation | cross-tenant incident start denied; run get/cancel/approval/explain denied | PASS (4 tests) |
| Cancellation | running→cancelled; second cancel fails | PASS |
| Prompt injection | malicious note text → completed run, zero approvals | PASS |
| Approval gate | no-approval execute denied; full flow w/ watchlist side-effect; replay duplicate | PASS |
| Role enforcement | analyst cannot approve; org_admin required | PASS |
| Expiry | expired approval cannot execute | PASS |
| Immutability | second decision rejected | PASS |
| Separation of duties | requester≠approver | PASS |
| Precondition revalidation | incident deletion post-approval blocks execution | PASS |
| No destructive actions | banned actions absent; custom def with destructive task rejected | PASS |
| Copilot explain | evidence-grounded, read-only, cross-tenant denied | PASS |

Targeted regression: `test_soc_orchestration + test_soc_module +
test_soc_copilot + test_enterprise_module + test_intel_fusion` =
**121 passed** — existing SOC state machine, copilot, playbooks and
fusion behavior unchanged.

Full regression: see M43_FINAL_REPORT.md.
