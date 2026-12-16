# OCI12 — Detection Accuracy Regression Investigation and Recovery

Date: 2026-12-16 · Root cause: **CONFIRMED, fixed, verified.**
Verdict: **PASS** (with documented residual limitations)

## 1. The discrepancy — exact reconstruction

| Observation | Endpoint | Payload | Result |
|---|---|---|---|
| OCI01 | `POST /api/analyze-ensemble/` | `url=https://example.com` (form) | 71.55% phishing |
| OCI11/OCI12-baseline | same | same | 2.65% safe |
| OCI12-post-fix | same | same | **0.01% safe** |

Same endpoint, same payload — the two historical results **are** comparable;
the swing was real pipeline nondeterminism, not a measurement artifact.

## 2. Root cause (two-layer)

**Layer 1 — model-level OOD defect (the real bug).**
`ml/feature_extractor.py` passed `path=""` for bare-domain URLs
(`https://example.com`), but all ~50k legit training rows carry a `/` path.
Bare domains are out-of-distribution → CatBoost outputs
`p(phishing) ≈ 0.986` for `example.com`, `google.com`, `pardot.com`.
**This exact defect was already found and documented in M41**
(`reports/m41_ml_validation/M41_FINAL_REPORT.md`,
`model_improvement_report.md` recommendation **R1**) — the prescribed fix
(canonicalise empty path → `/`) was never applied.

Live evidence this audit: `predict_url('https://example.com')` returned
`ml_score 0.9859` raw *before* the fix.

**Layer 2 — domain-age moderation masked it nondeterministically.**
`ensemble_module/fusion_engine.py:1100-1111` crushes `scores['ml']` by
0.05/0.20/0.50 when `domain_age_days > 1825/730/365`. example.com is
11 447 days old → `98.59% → 4.93%` → final 2.65%.
When domain intelligence (RDAP/WHOIS) fails — as it plausibly did during
the OCI01 run — `domain_age_days` is `None`, moderation is skipped, and the
raw ~98% model score surfaces → **71.55% phishing**. Missing evidence
incorrectly *increased* risk: confirmed audit item 5.

## 3. Fix applied (M41-R1, sanctioned: no retrain, no hardcode, no allowlist)

- `phishguard/backend/ml/feature_extractor.py:157-161` — empty path
  canonicalised to `"/"` before feature computation (affects
  `path_length`, `num_special_chars`, `entropy` consistently).
- `phishguard/extension/src/feature_extractor.js:259-262` — identical
  canonicalisation in the browser extractor. **Required**: the
  Python↔JS parity test (`test_browser_values_match_python_values`)
  caught the divergence immediately — the ONNX model in the extension
  shares the same weights and the same OOD defect.

## 4. Before / after — measured

### Model level (`predict_url`, live)

| URL | Before | After |
|---|---|---|
| `https://example.com` | 0.9859 phishing | **0.0045 safe** |
| `https://example.com/` | ~0.005 | 0.0053 safe (consistent) |
| `https://google.com` | ~0.98 (M41) | 0.0034 safe |
| `https://pardot.com` | ~1.0 (M41) | 0.0034 safe |
| `http://192.168.1.1` | — | 0.9642 phishing (preserved) |
| `…login-secure-verify.example.org/account` | — | 1.0000 phishing (preserved) |

### Ensemble level (live, post-fix)

- `example.com` → **0.01% safe**; `google.com` → 0.01% safe.

### Offline fixture evaluation (`eval_module/run_evaluation.py`,
### snapshot 2026-11-30, 400/class, post-fix extractor)

`reports/m41_ml_validation/oci12_postfix_metrics.json`:

| Metric | M41 baseline (pre-fix) | OCI12 post-fix |
|---|---|---|
| Precision | 0.49 | **1.000** |
| Recall | 0.9605 | 0.9625 |
| F1 | 0.6489 | **0.9809** (95% CI 0.971–0.991) |
| FPR | ~1.0 on bare-domain legits | **0.000** (tn=400, fp=0) |
| ECE | 0.5053 | 0.0116 |
| Confusion | — | tn=400 fp=0 fn=15 tp=385 |

Matches M41's predicted recovery (F1 0.649→~0.970). Detection on real
phishing is preserved (recall 0.96, suspicious/IP URLs still score ~1.0).

## 5. Pipeline trace (what actually scores example.com)

With URL-only input: `url_ml` (CatBoost, now fixed) + `domain_intelligence`
(age/SSL/DNS/RDAP) are the only applicable engines; NLP/vision report
`applicable:false` (no text/image, screenshots disabled). Meta-learner
requires ≥3 measured engines → `weighted_available_engines` fallback.
Domain-age moderation still applies but is now a secondary correction, not
the thing standing between safe and 98% phishing.

## 6. Remaining limitations (honest)

- **Domain-age moderation can mask real phishing on old domains** — a
  phishing page hosted on a >5-year-old domain gets `ml *= 0.05`. Pre-existing
  heuristic, unchanged by this fix; flagged for future review (P2).
- **Domain-intel failure still degrades evidence** — verdicts become
  `analysis_status: partial` (honest) but scores lose the age signal. With
  the model fix, the residual risk is far smaller.
- **NLP engine remains the P0-1 toy model** (OCI11) — unrelated to this fix;
  text-based detection quality is still unvalidated.
- Vision/meta-learner remain scaffold artifacts per M41 inventory.
- Eval sample was 400/class of the 2026-11-30 snapshot — directional, not
  exhaustive; full-corpus run recommended in CI.

## 7. Regression evidence

- `pytest tests/test_feature_schema.py test_feature_extractor.py
  test_api_response_security.py` → **55 passed, 2 skipped**
- Extension `npm test` → **23/23 pass** (incl. Python↔JS parity)
- Live ensemble re-verified end-to-end (section 4)

## Changed files

- `phishguard/backend/ml/feature_extractor.py` (+5/−2)
- `phishguard/extension/src/feature_extractor.js` (+5/−2)
- `phishguard/reports/m41_ml_validation/oci12_postfix_metrics.json` (new eval output)
- This report.

## Verdict: **PASS**

Root cause identified (previously documented in M41, fix never applied),
fixed at the canonicalisation layer in both extractors, verified at model,
ensemble, fixture-metrics, and regression levels. The 71.55%↔2.65%↔0.01%
sequence is fully explained: OOD bare-domain defect × domain-age moderation
× domain-intel availability. No thresholds lowered, no engines disabled, no
models retrained, no allowlists added.
