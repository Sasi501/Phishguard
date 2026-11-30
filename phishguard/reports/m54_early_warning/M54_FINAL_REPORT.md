# M54 — Phishing Campaign Early-Warning System: Final Report

## Verdict: **PASS** — with explicitly bounded claims

Evidence-driven emergence detection is implemented, gated against the
known false-positive classes, tenant-aware in feedback, replayed
historically with honest proxy metrics, and surfaced in a dashboard.
**No future events are predicted; no candidate is ever labelled a
verified threat by the detector.**

## Delivered

### Backend — `earlywarn_module/engine.py` (~640 lines)

- **9 indicator types** over 3 evidence sources (campaign DNA
  observations, M48 infra observations, email investigations):
  cert reuse, nameserver clusters, page-structure hash, brand
  impersonation, URL-path patterns, ASN/IP/MX infra reuse, email
  sender-domain coordination.
- **Cluster → bundle → candidate** pipeline: ≥3 distinct domains per
  cluster; domain-overlap bundling for cross-source corroboration;
  noisy-or composite score; corroboration bonus.
- **Hard gates**: score ≥0.5 AND ≥1 strong indicator (cert/NS/page/
  brand). Weak infra-only signals (shared hosting, CDNs, ESPs, large
  ASNs) cannot alert — added after `test_unrelated_domains_no_cluster`
  exposed the FP.
- **Candidates** (`earlywarn_candidates`, global): stable signature
  upsert, growth/trajectory tracking, 168 h declared horizon,
  `is_verified_threat: false` prediction block, `linked_incidents`
  evidence link, `earlywarn.candidate` realtime events (M53 bus).
- **Analyst workflow** (`earlywarn_feedback`, org-scoped):
  confirmed/dismissed/watching; only org_admin mutates global status;
  audit-logged; per-org `my_feedback` view without cross-tenant
  suppression.
- **Evaluation** (`evaluate()`): temporal replay using the *same*
  gated pipeline (refactored into shared `_make_bundles` after finding
  eval/live divergence); proxy labels clearly marked exploratory.

### API — 6 endpoints under `/api/earlywarn/` (analyst auth)

`dashboard`, `candidates` (list/detail), `scan`, `feedback`, `evaluate`.

### Frontend — `EarlyWarnPanel.tsx` + "Early Warn" nav toggle

Dashboard summary, candidate table, detail view (domains, indicator
evidence, prediction block), feedback form, on-demand historical
evaluation. `tsc` clean.

## Evidence

- **13 new tests** (`test_earlywarn.py`): cluster detection,
  corroboration scoring, min-cluster/window bounds, unrelated-domain
  suppression, idempotent upsert, org-scoped feedback, admin-only
  status mutation, growth tracking, dashboard, temporal evaluation,
  empty-data handling.
- **Full regression: 1217 passed / 12 skipped / 0 failed** (221 s).
- Synthetic evaluation: precision 1.000, recall 0.667, FAR 0.000,
  median lead 13.8 h — **synthetic machinery validation only**, see
  historical_evaluation.md limitations.

## Honest gaps

1. Evaluation labels are proxies (≥5 domains or incident link), not
   verified campaigns; numbers are not field-accuracy claims.
2. "Rapid domain registration" is proxied by distinct-domain count in a
   72 h window — DNA lacks registration timestamps.
3. Detection is scan-triggered (manual/API), not scheduled; cadence
   affects measured lead time.
4. Email coordination indicator is shallow (sender/target domains
   only); no threading/subject clustering.
5. Candidates are global; per-tenant tuning of thresholds is not
   supported (deliberate — shared threat surface).
6. `campaign_outcomes`/horizon-expiry tracking is designed but not yet
   persisted — prospective lead-time measurement needs it.

## Files

- `backend/earlywarn_module/{__init__.py,engine.py}`
- `backend/main.py` — 6 endpoints (~line 2336)
- `backend/tests/test_earlywarn.py`
- `frontend/src/components/EarlyWarnPanel.tsx`, `NavigationBar.tsx`, `App.tsx`
- `reports/m54_early_warning/` — all 7 deliverables

Nothing staged or committed; all prior milestone work preserved.
