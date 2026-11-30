# M44 — Test Evidence

Suite: `tests/test_attack_surface.py` — 14 tests, in-memory store.

| Requirement | Test(s) | Result |
|---|---|---|
| Tenant watchlist isolation | create/list scoping, cross-tenant candidate decide denied | PASS |
| Legitimate brand domains | official domain never becomes candidate | PASS |
| True typosquat | `paypa.com` → typosquat_edit_distance candidate w/ evidence | PASS |
| Confusable/homoglyph | fold-collapsed label → homoglyph_confusable | PASS |
| Unrelated domains | no candidate | PASS |
| Dedup | second discover → updated not created | PASS |
| Candidate lifecycle | confirm/dismiss + invalid decision rejected | PASS |
| Lifecycle honesty | registration/expiry null + explanatory note | PASS |
| Timeline/relations | events + edges incl. shared-infra caveat | PASS |
| Job bounds | interval floor 300s, dedup, run-once reschedule, cancel | PASS |
| Summary | counts/by_status/by_brand/scope=tenant | PASS |

Note: a test-helper bug (missing `_id` on memory-store inserts causing
silent overwrite) was found and fixed during development — the second
`_infra` doc was shadowing the first.

Targeted regression: attack_surface + dashboard + discovery + infra
module suites — see M44_FINAL_REPORT.md.
