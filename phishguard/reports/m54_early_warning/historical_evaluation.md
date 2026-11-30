# M54 — Historical Evaluation

## Method

`engine.evaluate(max_days)` performs a **temporal replay**: for each
day-bucket boundary it runs `compute_clusters` + `_make_bundles` — the
*identical* gated pipeline used by live `detect()` — over only the
observations recorded in the trailing 72 h window *as of that boundary*.
No future data leaks into any replayed decision.

**Proxy labels** (explicitly NOT ground truth):

- *Established campaign* = a `campaign_id` accumulating ≥5 distinct
  registrable domains, OR linked to a SOC incident.
- *Alert event* = a gated candidate bundle; alerts within 6 h sharing
  ≥2 domains merge into one event (dedup of repeated scans).
- Match = alert domain set overlaps an established campaign's domain set
  by ≥2 domains.

## Synthetic corpus result (seeded, reproducible)

Corpus: 2 growing campaigns (12 + 8 domains over 4–6 days, distinct
cert/NS/page/brand attributes), 1 benign "noise" campaign (20 unrelated
domains sharing only generic path tokens `home|index`), 20 noise
observations, 1 linked SOC incident.

| Metric | Value |
|---|---|
| Observations replayed | 40 |
| Campaigns seen / established (proxy) | 3 / 3 |
| Replay buckets | 7 |
| Alert events | 9 |
| True-positive events | 9 |
| False-positive events | 0 |
| **Precision** | **1.000** |
| **Recall** | **0.667** |
| **False-alert rate** | **0.000** |
| Median lead time | 13.8 h |
| Prediction horizon | 168 h |

Recall < 1.0 is *expected and honest*: the benign noise campaign met the
proxy "established" bar (≥5 domains) but correctly produced **no** alert —
the gates suppressed a URL-pattern-only cluster. Under proxy labels this
counts as a miss; under reality it is correct behaviour.

## Limitations — read before citing these numbers

1. **Synthetic data.** Campaign attributes were seeded to cluster by
   construction. Real campaigns rotate infrastructure; real noise is
   adversarially diverse. These numbers validate the *machinery*
   (temporal replay, gating, scoring, matching), not field accuracy.
2. **Proxy labels.** "Established" is a size heuristic, not verified
   phishing. A large legitimate mail campaign could satisfy it.
3. **Small sample.** 40 observations, 3 campaigns — confidence intervals
   are enormous. No statistical significance claim is made.
4. **Lead time is proxy-derived**: measured to the campaign's 5th-domain
   observation, not to confirmed victim impact.
5. **Coverage bound**: replay caps at `MAX_OBS*2 = 4000` observations and
   `max_days=30` buckets; production-scale history needs the Mongo path
   and possibly incremental evaluation.

## What would make this evaluation real

- Labelled campaign outcomes (analyst-confirmed `earlywarn_feedback`
  verdicts provide a start — `confirmed`/`dismissed` are org-scoped and
  audit-logged).
- Feed-sourced historical snapshots (M41 `eval_data/snapshots/`
  infrastructure can supply dated URL corpora; campaign grouping would
  need reconstruction).
- A `campaign_outcomes` collection recording horizon-expiry results
  (confirmed/dismissed/expired) to compute real precision/recall/lead
  time prospectively.
