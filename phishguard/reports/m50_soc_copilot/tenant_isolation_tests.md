# M50 — Tenant Isolation Tests

## Isolation model

| Data | Isolation mechanism |
|---|---|
| `soc_incidents` (+ notes, events, evidence_refs) | `soc_service._get_scoped` — org_id must match actor's resolved org; cross-org ⇒ LookupError ⇒ HTTP 404 (no IDOR oracle) |
| `intel_evidence` | **No org field exists.** Reachable ONLY via `scan_id`s present in the authorized incident's `evidence_refs` — the copilot never accepts a raw scan_id/evidence_id from the caller |
| `investigations` | Explicit `{"soc_incident_id": X, "org_id": actor_org}` query — double-filtered |
| `copilot_responses` / `copilot_feedback` | `org_id` stamped at write; feedback lookup verifies `resp.org_id == actor.org_id` before accepting |
| `soc_notes` / `soc_events` | Queried by `incident_id` of the already-authorized incident |

## Test evidence

| Test | Result |
|---|---|
| `test_cross_org_incident_invisible` — orgB actor asks about orgA incident | PASS — LookupError (404 semantics) |
| `test_cross_org_feedback_rejected` — orgB rates orgA's response | PASS — LookupError; no feedback row written |
| `test_linked_investigations_org_filtered` — forged `orgB` investigation pointing at orgA's incident_id | PASS — `foreign.example`/`inv-foreign` absent from bundle |
| `test_evidence_only_via_authorized_refs` — orgA evidence attached to orgA incident; orgB asks its own incident | PASS — `orgA-data`/`scan-secret` absent from orgB answer and citations |

## Notes & caveats

- `intel_evidence` lacks `org_id` — isolation rests entirely on the
  reference-graph path (evidence → authorized incident). This is sound
  *for the copilot* because callers cannot name evidence directly, but
  it is a known schema limitation documented for future hardening
  (adding `org_id`/`tenant` to evidence records at write time).
- The `_soc_actor` dependency resolves `org_id` server-side from
  membership (`resolve_principal`) — client input cannot select a tenant.
- Anonymous/public scans land in the `public` pseudo-org and are only
  visible to actors resolving to that org.
