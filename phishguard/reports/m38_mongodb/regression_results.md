# M38 — Regression Results

## Full backend regression — REAL MongoDB (Atlas)

Command:

```bash
cd backend
export MONGODB_URI="<atlas-uri-with-db=pg_m38_regression>"   # disposable DB
../venv_win/Scripts/python.exe -m pytest tests/ -x -q
```

| Metric | M37 baseline | M38 actual | Delta |
|---|---|---|---|
| Passed | 1011 | **1011** | 0 |
| Skipped | 3 | 12 | +9 |
| Failed | 0 | 0 | 0 |
| Duration | 487.7 s | **177.3 s** | −310 s (Atlas latency < localhost-timeout fallback path) |

Skip delta explained: `tests/test_mongodb_live.py` adds 9 tests, all skipped
without `MONGODB_TEST_URI` (3 baseline skips + 9 = 12). ✓

**Important context:** the pre-M38 baseline implicitly ran against the same
reachable Atlas `phishguard` DB (main.py `load_dotenv()` loads the URI).
M38 regression used a disposable scratch DB on the same cluster — same
engine semantics, zero prod-DB test writes. All 1011 tests pass on the
Mongo-backed path, meaning SOC lifecycle, enterprise RBAC, investigation
history, audit, webhooks and idempotency all work against real MongoDB.

## Dead-Mongo run (memory-fallback path)

`MONGODB_URI=mongodb://127.0.0.1:1` → 723 passed then `test_hitl_submit_with_analyst_token`
failed: HITL endpoints (direct-db tier, no fallback by design) surface
`ServerSelectionTimeoutError` → HTTP 500 — **identical pre-M38 behavior**
(the test only ever passed because Atlas was reachable). Not a regression;
documented as residual (HITL could map PyMongo errors → 503 in future work).

## Live MongoDB suite

`tests/test_mongodb_live.py` with `MONGODB_TEST_URI=<atlas>/pg_m38_test`:
**8 passed, 1 skipped** (mongodump absent). See live_mongodb_test_results.md.

## Other platforms

- Frontend/extension/Android: unchanged by M38 (backend persistence only).
  No API contract breaks — additive `persistence` health block +
  `X-PhishGuard-Persistence` header only.
