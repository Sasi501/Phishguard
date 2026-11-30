# M54 — Lead Time Results

## Definition

**Lead time** = time between the *first gated alert event* overlapping a
campaign and the campaign's *proxy establishment time* (observation of
its 5th distinct domain, or first linked SOC incident — whichever the
evaluation resolves first). Only positive leads are counted; alerts
firing after establishment contribute 0 and are not averaged in.

## Measured results (synthetic corpus)

| Campaign | Domains | First alert → establishment | Lead |
|---|---|---|---|
| evil-camp | 12 | day-boundary replay, ~13.8 h median across matched events | contributes to median |
| phish-camp | 8 | matched within replay | contributes to median |
| noise (benign) | 20 | no alert (correct) | n/a |

**Median lead time: 13.8 hours** across true-positive events
(horizon: 168 h = 7 days).

## Interpretation — honestly bounded

- 13.8 h median lead on *seeded* data means detection fired roughly
  half a day before the proxy establishment point. Because the synthetic
  campaigns grew ~2 domains/day and the window is 72 h, alerts could
  only form once ≥3 domains shared attributes — the lead is structurally
  bounded below by cluster formation time, not by detector speed.
- **This is not a prediction of real-world lead time.** Real campaigns
  may establish faster (already-large infrastructure at first
  observation → zero measurable lead) or slower (slow-burn, infra
  rotation → longer lead, possibly beyond the 72 h window).
- The 168 h horizon is a *declared outcome window*, not a claimed
  detection range: candidates persisting/dormant beyond it are still
  listed but their `growth.trajectory` decays to `dormant`.

## Factors that compress or extend real lead time

| Factor | Effect |
|---|---|
| Campaign reuses cert/NS/page from day 1 | Long lead possible |
| Campaign pre-builds infra before first observed URL | Short/zero lead |
| Rapid domain registration bursts | Short lead (establishes fast) |
| Slow-burn campaigns (<3 domains/week) | May never cluster — known blind spot |
| Infra rotation mid-campaign | Splits clusters; can reset `first_seen` |
| Observation sparsity (few scans/day) | Delays cluster formation → shorter measured lead |

## Recommendations for prospective measurement

1. Persist candidate `first_seen` and link `earlywarn_feedback` verdicts
   to compute realised lead time on live data.
2. Add a `campaign_outcomes` record at horizon expiry
   (confirmed/dismissed/expired) — currently implied, not stored.
3. Track `scan_count` vs `first_seen` to measure observation cadence
   effects on lead time.
