# PhishGuard Phase I — Bugs and Fixes

**Audit date:** 2026-11-19

## Defects corrected

| ID | Priority | Original defect | Correction | Verification |
|---|---|---|---|---|
| F1 | P0 | The actual admin API key appeared in HITL admin documentation and quick-reference commands. | Replaced it with environment-variable placeholders and removed the literal. | Secret scan found no known exposed key; backend suite passed 181 tests. |
| F2 | P1 | Extension automatically stored `pg_token=demo-token`, falsely bypassing a real authentication setup. | Removed the auto-provisioning block. | Extension syntax checks passed; no `demo-token` remained. |

## Remaining defects

| ID | Priority | Defect | Safe fix available? | Status |
|---|---|---|---|---|
| B1 | P1 | NLP training/evaluation evidence is insufficient. | Yes, requires data and compute. | Unresolved |
| B2 | P1 | Vision pipeline is placeholder by default. | Yes, with isolated browser infrastructure. | Unresolved |
| B3 | P1 | Ensemble has no held-out evaluation. | Yes, requires verified ground-truth labels. | Unresolved |
| B4 | P1 | MongoDB-backed HITL runtime is not verified. | Yes, with disposable integration database. | Unresolved environment |
| B5 | P1 | Chrome unpacked runtime blocked by managed policy. | Not in managed environment. | Environment limitation |
| B6 | P1 | Exposed key may remain in Git history. | Rotate and purge history if repository was distributed. | Operational action required |
| B7 | P2 | URL ML dataset provenance and split leakage evidence are incomplete. | Yes, document dataset source and reproduce split. | Unresolved |
| B8 | P2 | External TI feed health and stale-data semantics vary. | Yes, source-health implementation. | Partially resolved |
| B9 | P2 | FastAPI deprecated startup hook. | Yes, lifecycle refactor. | Unresolved |
| B10 | P2 | React scan history is session-only. | Optional product change. | Unresolved |
