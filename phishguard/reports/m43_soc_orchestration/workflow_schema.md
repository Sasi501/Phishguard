# M43 — Workflow Schema

## Definition (`orch_workflow_defs` / built-in `WORKFLOW_DEFS`)

```
workflow_id, version, scope(global|org), description,
trigger: "manual",
read_only_tasks: [subset of 6-name vocabulary],
max_tasks (≤12), timeout_seconds (≤30),
separate_approver: bool, required_approver_role,
evidence_requirements, completion criteria
```

## Run (`orch_runs`)

```
run_id, workflow_id, workflow_version, org_id, actor, actor_role,
incident_id, investigation_id, client_request_id (idempotency),
input{}, status(running|completed|failed|cancelled),
failure_reason, tasks_completed,
budget{max_tasks, timeout_seconds},
started_at, ended_at, steps_out{}, findings[],
recommendation_ids[]
```

Guards: unique active run per (org, workflow, subject); ≤5 running
runs/org; `client_request_id` dedup per (org, actor).

## Recommendation (`orch_recommendations`)

```
recommendation_id, run_id, org_id, incident_id,
kind, action (NULL for non-executable),
reason, evidence[] (IDs only), confidence,
expected_impact, reversible, required_role,
approval_status(not_required|pending|requested|approved|rejected),
status(pending|executed), execution_id, execution_result
```

## Approval (`orch_approvals`)

```
approval_id, recommendation_id, run_id, org_id, action,
requested_by, required_role, separate_approver,
status(pending|approved|rejected|expired),
expires_at (created+3600s),
precondition{incident_id, incident_org, rec_status},
decided_by, decided_at, decision_note (≤500 chars),
executed, execution_id, executed_by, executed_at
```
