# M50 — Regression Results

## New suite

`tests/test_soc_copilot.py` — **18/18 passed** (~97 s incl. store setup).

## Targeted regression

`test_soc_copilot.py` + `test_soc_module.py` — **47 passed** — all
pre-existing SOC lifecycle/RBAC/audit/evidence tests unaffected.

## Full backend regression

`pytest tests/ -q` — **1142 passed / 12 skipped / 1 failed** (450 s).

The single failure, `test_m24_auth_hardening.py::
test_hitl_submit_with_analyst_token`, was a **transient infrastructure
flake**: `pymongo ServerSelectionTimeoutError` — the test reached the
configured Atlas cluster during a replica-set primary election
(`ReplicaSetNoPrimary`, 0.5 s timeout). It is unrelated to M50 (the
copilot touches no HITL/persistence paths) and **passed on immediate
retry** (11 s). No M50-attributable failures.

## Compatibility

- Three new endpoints added; no existing endpoint signatures changed.
- New collections `copilot_responses`, `copilot_feedback` — additive;
  no schema changes to existing collections.
- `soc_module/copilot.py` imports `soc_module.service` read helpers only;
  SOC service itself untouched.
- No scoring, fusion, auth or persistence-contract changes.
- `main.py` imports cleanly (`import main` verified).
