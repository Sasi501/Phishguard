# M41 — Dataset Provenance & Governance

## Datasets used in this milestone

### D1 — Production training corpus (pre-existing)

- Path: `backend/ml/data/dataset.csv`
- Size: 99,996 rows (`url`, `label`), 49,999 phishing / 49,997 legit — perfectly balanced
- Provenance: `backend/ml/data/download_data.py`
  - Phishing: PhishTank `online-valid.csv` (up to 50k) + OpenPhish `feed.txt` supplement
  - Legitimate: Tranco Top-1M sample
- Snapshot date of file: 2026-08-07 (filesystem mtime)
- **Missing fields: no timestamps, no campaign IDs, no source-feed column per row, no dedup metadata.** The phishing rows are a *merge* of two feeds with the per-row source lost.
- Quality notes (measured this milestone): 0 exact duplicate URLs; 78,349 unique hosts over 99,996 URLs → ~21% of rows share a host with another row (path variants), i.e. domain-level clustering is substantial.

### D2 — Fresh feed snapshot (created this milestone)

Pipeline: `backend/eval_module/dataset_prep.py`
Output: `backend/eval_data/snapshots/2026-11-30/` + `manifest.json`

| Feed | Raw | After exact+near dedup | Label | Provenance |
|---|---|---|---|---|
| OpenPhish `feed.txt` | 300 | **49** | phishing (feed-asserted) | community feed |
| PhishTank `online-valid.csv` | 42,278 | 8,000 (capped) | phishing (volunteer-verified) | PhishTank |
| Tranco `top-1m.csv.zip` | 100,000 | 8,000 (capped) | presumed-legit | Tranco ranking |

Manifest records fetch timestamps, per-feed counts, dedup stats, SHA-256 of
every output file, and explicit reliability caveats.

**Dedup finding:** OpenPhish's 300 URLs collapsed to 49 near-unique entries —
the feed heavily re-lists the same campaigns under tracking-parameter
variants. This is direct evidence that *campaign-level* (not URL-level)
dedup is essential, and that feed row counts wildly overstate campaign
diversity.

## Label reliability — honest assessment

- **Phishing labels are feed-asserted.** PhishTank is volunteer-verified
  (moderate-high reliability); OpenPhish is community-curated (moderate).
  Neither is ground truth; documented per-row source is preserved in the
  snapshot CSV filenames (`phishing_openphish.csv`, `phishing_phishtank.csv`)
  but the combined file merges them.
- **Legit labels are presumed, not verified.** Tranco measures popularity;
  a nonzero fraction of top domains have hosted phishing. The eval treats
  Tranco as benign — standard practice, but a known label-noise source.
- **No private user data** was collected anywhere in this pipeline.

## Governance implemented

- `eval_module/dataset_prep.py` — reproducible snapshot fetcher:
  exact dedup (normalised URL) + near-dedup (core-domain × first-path-
  segment), per-feed caps, SHA-256 manifest, UTC timestamps.
- Versioning = dated snapshot directories; re-running produces a new dated
  snapshot, never overwrites.
- Missing-value reporting: feeds either parse or fail loudly into
  `manifest.feeds[name].status = FAILED`.
- Dataset version for this milestone: **`snapshot-2026-11-30`** +
  `dataset.csv` (file mtime 2026-08-07, no embedded version — provenance
  gap recorded).

## Known governance gaps (not fixable retroactively)

1. `dataset.csv` lacks per-row feed source, timestamps and campaign IDs —
   cannot be reconstructed; future snapshots carry this forward.
2. Temporal train/test separation is **impossible** for `dataset.csv`
   (no timestamps) — see `leakage_audit.md`.
3. Near-dedup key is a heuristic (last-two-labels + first path segment);
   it under-merges on exotic ccTLDs and over-merges on shared hosting.
   Documented, not hidden.
