# M43 — Architecture

## Reused (not duplicated)

| Existing | Reused for |
|---|---|
| M32 `soc_module.service` | incident store, `_get_scoped` tenant enforcement, notes/evidence |
| M33 `enterprise_module.playbooks` | approval *pattern* reference — orchestration has its own stricter approval records (expiry, separation, replay) |
| M33 `enterprise_module.audit` | immutable audit trail for every mutation |
| M42 `intelligence_module.fusion` | read-only indicator lookup in `gather_indicators` |
| M51 hunt / M54 earlywarn / M55 dashboard | data sources remain queryable; workflows reference them via evidence IDs |
| M53 `realtime_module.bus.emit_safe` | emit-only notifications (`soc.orchestration.*`); workflows never subscribe → no event loops |
| M50 `soc_module.copilot` | `explain_run()` produces evidence-grounded text copilot can summarize; copilot cannot approve/execute |

## New: `soc_module/orchestration.py`

Collections: `orch_runs`, `orch_recommendations`, `orch_approvals`,
`soc_watchlist`, `orch_workflow_defs` (org custom).

Pipeline (all read-only store queries, no network):
`collect_evidence → gather_indicators → related_incidents →
build_timeline → generate_findings → recommend`

Built-in workflow `investigation_triage` v1.0.0; org admins may
register custom defs restricted to the same read-only task vocabulary
and `max_tasks ≤ 12`, `timeout ≤ 30s`.

## Hard safety boundary

`EXECUTABLE_ACTIONS = {add_watchlist, create_followup,
notify_soc_channel, escalate_review}` — every side-effect is a
recorded, reversible store write or internal event.  No
`block_domain`/`disable_account`/external-send path exists anywhere
in the module; custom workflows cannot define one.
