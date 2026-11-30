# M41 — Campaign Generalization

## Data reality

No available feed exposes campaign identifiers. OpenPhish/PhishTank list
bare URLs; PhishTank's CSV has no campaign field in the columns consumed.
`dataset.csv` has no campaign column either.

## Proxy used: registrable-domain grouping

`run_evaluation.py` groups by tldextract registrable domain (eTLD+1):

- Training corpus: 99,996 URLs → **60,659 registrable domains**
- Domain-holdout split: 48,528 train domains / **12,131 held-out domains**
  (24,132 URLs), seed 42, verified disjoint.

Experimental model on held-out domains: **F1 0.9849, FPR 0.0175,
ROC-AUC 0.9975** (see `baseline_metrics.json`) — strong within-era
domain generalization.

## Why this is only a proxy — honest limits

1. **One campaign spans many domains.** Phishing kits are deployed across
   DGA domains, compromised legitimate hosts and bulletproof registrations.
   Domain-disjoint splits can still leak campaign-level patterns (same kit,
   same path templates, same brand targets).
2. **One domain hosts many campaigns.** Shared-hosting phishing means a
   "held-out domain" may share infrastructure with training domains —
   infra-level leakage is not measured.
3. **The OpenPhish dedup finding quantifies this:** 300 feed rows collapsed
   to 49 near-unique (core-domain × first-path-segment) entries — feed row
   counts overstate campaign diversity by ~6×. Any "campaign" metric based
   on URL counts would be badly inflated.

## Unseen-campaign evidence that DOES exist

The `unseen_feed` evaluation is a genuine **previously-unseen-campaign**
test at the URL level: the snapshot post-dates training by ~3.5 months, so
its phishing URLs belong to campaigns that did not exist (or were not yet
listed) at training time. On canonical-form URLs the model reaches
**recall 0.944 / F1 0.970** on these genuinely new campaigns — the strongest
campaign-generalization evidence available without campaign IDs.

## Recommendation

For true campaign-grouped evaluation, ingest feeds that expose campaign
metadata (e.g. URLhaus tags, PhishTank verification details) or cluster
URLs by kit fingerprints (DOM/template hashes already collected in
`campaign_observations.dna`) in a future milestone.
