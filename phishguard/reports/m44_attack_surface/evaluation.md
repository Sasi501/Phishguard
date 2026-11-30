# M44 — Evaluation (synthetic fixtures)

Labelled fixture set exercised via `tests/test_attack_surface.py`
against the in-memory store:

| Fixture class | Example | Expected | Observed |
|---|---|---|---|
| Legitimate brand domain | paypal.com (official) | no candidate | PASS — skipped by `_is_official` |
| True typosquat | paypa.com | candidate, medium conf | PASS |
| Confusable digit | paypa1.com | candidate, high conf (homoglyph) | PASS |
| Embedded token | (covered by method) | low conf | method implemented |
| Unrelated domain | totally-unrelated.example | no candidate | PASS |
| Shared-infra only | same IP/ASN across domains | no auto-threat | edges carry caveat; no verdict |
| Missing lifecycle data | no RDAP | null + note, not fabricated | PASS |
| Cross-tenant | orgB candidate vs orgA actor | denied | PASS |

## Metrics (fixture-scale, honest)

- Precision/recall on this tiny labelled set: candidates generated
  exactly for the planted similar domains; zero candidates for
  official/unrelated fixtures → fixture precision 1.0, recall 1.0
  **on 6 labelled fixtures only** — NOT a production accuracy claim.
- False-positive pressure: official-domain and unrelated fixtures
  produced zero candidates; shared-infra produces edges, never
  candidates or verdicts.

No field-data accuracy is claimed; evaluation requires a larger
authorized labelled corpus (residual risk #1).
