# M44 — Passive Discovery Methodology

`discover()` iterates the passive domain corpus
(infra_observations + campaign_observations + intel_indicators,
≤2000 domains) × org watchlists and applies `_similarity()`:

| Method | Trigger | Confidence |
|---|---|---|
| `homoglyph_confusable` | label folds onto brand token via confusable mapping (incl. punycode-decoded IDN) but raw differs | high |
| `typosquat_edit_distance` | edit distance 1–2 from token, length delta ≤2 | medium (d=1) / low (d=2) |
| `brand_token_embedded` | token substring inside unrelated label | low |
| `brand_token_in_subdomain` | token-matching subdomain label on foreign registrable domain | medium |

Guards:
- Official domains and their subdomains are skipped (`_is_official`)
  — protective, never candidates.
- Similarity is a *candidate* only: `is_malicious: false`,
  `status: candidate`; only analyst `confirm|dismiss` changes state.
- No similarity score feeds any threat/risk score.

Subdomain intelligence is limited to hostnames already present in
observed stores — no enumeration of unobserved names.
