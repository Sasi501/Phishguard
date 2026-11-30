# M54 — False Alert Analysis

## False-alert taxonomy

| Class | Cause | Mitigation in design |
|---|---|---|
| **Shared-infrastructure FP** | Legit domains on same hosting/CDN/ASN/MX | Weak signals (`asn`, `mx`, `ip`) capped at 0.20–0.30 weight; **cannot form a candidate alone** — `STRONG_INDICATORS` gate requires cert/NS/page/brand evidence. Verified: `test_unrelated_domains_no_cluster` (4 domains sharing MX+IP → no candidate). |
| **Legitimate campaign FP** | Corporate mailers, marketing platforms legitimately clustering domains | Same strong-indicator gate; `brand_impersonation` weight is moderate (0.35) and requires corroboration for high scores. Analyst `dismissed` feedback is org-scoped and audit-logged — repeated dismissals are visible in `earlywarn_feedback`. |
| **URL-pattern-only FP** | Many benign sites share generic paths (`/home`, `/index`) | `url_pattern` weight 0.25, never a strong indicator; observed in evaluation — the 20-domain benign noise cluster produced **zero** alerts after gating (previously it matched under ungated cluster alerting). |
| **Temporal FP** | Stale observations re-forming clusters | 72 h window on `recorded_at`/`observed_at`/`created_at`; `test_window_excludes_old_observations` verifies >72 h data produces nothing. |
| **Duplicate FP** | Repeated scans re-alerting | Stable signature upsert — same domain set = same `candidate_id`, `scan_count` increments, no duplicates. `test_idempotent_upsert` verifies. |

## Measured false-alert rate

Synthetic corpus: **0.000** (0 FP events / 9 total). This is a
*machinery* result on seeded data — see historical_evaluation.md
limitations. It demonstrates the gates suppress the known FP classes
present in the corpus (shared MX/IP, generic URL patterns, unrelated
domains); it does **not** bound the real-world FP rate.

## Residual false-positive risks (honest)

1. **Free/cheap cert + shared DNS providers**: bulletproof-ish hosts
   and some legit site builders share both — a strong-indicator cluster
   could still form. Mitigation is analyst feedback, not more weight.
2. **Brand-token collisions**: `brand_tokens` extraction may tag
   legitimate pages mentioning a brand. Corroboration requirement
   (≥2 indicator types for score ≥0.5 in practice) limits single-signal
   FPs but does not eliminate them.
3. **Email coordination**: shared ESP sender domains across unrelated
   investigations could cluster — capped at weight 0.20 and pseudo-domain
   accounting, but untested against real ESP data.
4. **Proxy-label mismatch in eval**: benign large campaigns count as
   "established" misses — evaluation recall is a lower bound, precision
   an upper bound, relative to true labels.

## Feedback loop as FP control

- `dismissed` verdicts are persisted per-org with actor + timestamp and
  written to `admin_audit` (`earlywarn.dismissed`) — repeat-dismissal
  patterns are auditable.
- No automatic suppression learned from feedback yet (deliberate: a
  single org's dismissal must not hide a candidate from other tenants —
  candidates are global by design).
