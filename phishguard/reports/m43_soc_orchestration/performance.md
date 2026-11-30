# M43 — Performance

All workflow steps are bounded store reads — no network I/O, no
external calls, no model inference.

| Operation | Bound | Typical (memory store) |
|---|---|---|
| start_run | ≤12 tasks, ≤30s deadline | <100ms for seeded incident |
| gather_indicators | ≤6 lookups, ≤10 results | ~10–50ms |
| related_incidents | ≤100 incident scan | ~5ms |
| build_timeline | ≤50 notes | ~5ms |
| decide/execute | single-doc reads + 1 write | <10ms |

Caps: MAX_TASKS=12, RUN_TIMEOUT=30s, MAX_ACTIVE_RUNS=5/org,
MAX_RECS_PER_RUN=10, MAX_FINDINGS=25, approvals list ≤200,
executions history ≤100.

Synchronous execution inside the request is intentional: pipelines are
bounded store reads; long-running/async orchestration is out of scope
and would need a job queue (documented residual).
