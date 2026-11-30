# M40 — Evaluation Results

Raw machine-readable output: `benchmark_results.json` (same directory).

## Overall (80 cases, deterministic seed 40)

| Metric | Value |
|---|---|
| Precision | 1.000 |
| Recall | 1.000 |
| F1 | 1.000 |
| False-positive rate | 0.000 |
| Confusion matrix | TP=16 FP=0 FN=0 TN=64 |

## Per scenario

| Scenario | n | TP | FP | FN | TN | Precision | Recall | FPR |
|---|---|---|---|---|---|---|---|---|
| phishing_clone | 16 | 16 | 0 | 0 | 0 | 1.0 | 1.0 | 0.0 |
| official_legit | 16 | 0 | 0 | 0 | 16 | — | — | 0.0 |
| third_party_embed | 16 | 0 | 0 | 0 | 16 | — | — | 0.0 |
| lookalike | 16 | 0 | 0 | 0 | 16 | — | — | 0.0 |
| generic | 16 | 0 | 0 | 0 | 16 | — | — | 0.0 |

## Iteration history (honest record)

- **First run:** precision 1.0, recall 0.50–0.75, FPR 0.0; ~10 FPs in
  `third_party_embed` and 4 FNs in `phishing_clone`.
- **Fix 1 — threshold retune:** raised corroboration requirements so a bare
  brand-colour/logo match no longer reaches verdict; third-party embeds
  dropped to 0 FP.
- **Fix 2 — domain relation gap:** all remaining FNs were `dhl` clones. Root
  cause: `discovery_module.brand_intel` only treats brand tokens ≥4 chars as
  hostname substrings, so the 3-char token `dhl` produced
  `third_party_or_unrelated` and dampened the score to 0.4475/low.
- **Fix 3 — segment-level token match:** `visual_intel._domain_relation` now
  falls back to whole-segment brand-token matching on non-official hosts
  (`dhl-secure-login.example-bad.xyz` → `brand_token_in_hostname`,
  domain score 0.6; `mydhlportal.example.com` correctly does NOT match
  because the token is not a whole segment). Result: recall 1.0, FPR 0.0.

## Caveats

- Perfect scores on a synthetic benchmark indicate the pipeline is
  self-consistent on controlled inputs — **not** production accuracy.
- The strongest signal in this dataset is hostname/brand-token corroboration;
  real phishing frequently uses clean or compromised domains, where
  visual-only confidence will be lower by design.
- Vision-model (EfficientNet) contribution is disabled in the benchmark for
  determinism; OCR + colour + domain signals only.
