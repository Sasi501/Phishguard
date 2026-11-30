# M50 — Evaluation Results

## Test suite

`backend/tests/test_soc_copilot.py` — **18 tests** covering grounding,
injection, isolation, feedback and the no-containment invariant.

| Class | Tests | Coverage |
|---|---|---|
| `TestGrounding` | 5 | citations map to real bundle items; evidence rows citable; unknown incident → LookupError; citation validator strips bogus markers; all 6 intents produce citations |
| `TestPromptInjection` | 4 | injected incident content inert (state unchanged); escape/script tags stripped; untrusted wrapper integrity; question length cap |
| `TestTenantIsolation` | 4 | cross-org incident 404; cross-org feedback rejected; forged foreign investigation filtered; evidence reachable only via authorized refs |
| `TestFeedback` | 2 | up/down recorded + org-scoped summary with per-mode breakdown; invalid rating → ValueError |
| `TestNoContainment` | 3 | `CONTAINMENT_ACTIONS == ()`; no mutating SOC calls in module source; "close this incident" request leaves state `open` |

## LLM-path status

- `GEMINI_API_KEY(S)` are **placeholder values** in `.env` — the LLM
  path could not be exercised against a live model in this environment.
  All 18 tests therefore validate the deterministic fallback, which is
  the production-safe path when keys are absent/invalid.
- LLM-mode-specific logic covered by unit tests: `_validate_citations`
  (bogus marker stripping), `_render_items` wrapping, `_llm_available`
  gating. The live Gemini call itself is NOT TESTED — documented as an
  environment limitation, not claimed.
- `PHISHGUARD_COPILOT_MODEL` env override supported; defaults to
  `GEMINI_MODEL`/`gemini-1.5-flash`.

## Response-quality evaluation hooks

- `copilot_feedback` + `feedback_summary` provide per-mode positive-rate
  metrics — the intended mechanism for ongoing quality evaluation.
- `copilot_responses` persists question/mode/citations for offline
  replay and audit.

## Targeted regression

`test_soc_copilot.py` + `test_soc_module.py` — see
`regression_results.md` for counts.
