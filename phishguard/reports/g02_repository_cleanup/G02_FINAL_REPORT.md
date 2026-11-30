# G02 — Final Cleanup Report

## Result

| Metric | Before | After |
|---|---|---|
| Tracked files | ~1,009 | **811** |
| Tracked worktree size | ~129 MB | **74.5 MB** |
| Files removed | — | **190** (~55 MB) |
| Dependencies removed | — | 0 (none unjustified) |
| Functionality removed | — | 0 |

## What was removed

1. **`Source Code/` snapshot** (~180 files): pre-monorepo duplicate of
   the entire project. All model binaries verified byte-identical to
   live copies under `phishguard/`; code is a stale revision
   (main.py 749 vs 3,394 lines); zero references from README, project
   report, or CI.
2. **3 orphaned React components + CSS** (~670 lines): DomainIntelligence,
   ThreatIntelligence, RoadmapPanel — zero imports repo-wide.
3. **4 dead assets**: hero.png, react.svg, vite.svg, icons.svg.

## Verification

- Frontend `tsc -b && vite build`: **PASS** (post-removal)
- Targeted backend suite (M42–M46 + contracts + dashboard):
  **95 passed / 0 failed**
- Full backend regression: launched post-cleanup (see test_results.md)
- Extension: untouched; no changes to verify
- Android: **NOT TESTED** (no toolchain run); untouched

## Preserved inventory (spot-verified)

All backend modules reachable; all 30+ dashboard panels mounted;
registry model versions v1–v11; eval datasets; M19–M56 evidence;
SSRF pinning (`netsec`); vendored ONNX WASM; Room migrations;
all milestone reports.

## Remaining technical debt

- `docs/` + `docs/phase2` + `docs/audit` + `phishguard/docs` +
  per-module report .md files in `backend/` — layered but consistent;
  consolidation deferred (moving files risks breaking report links).
- Root has 3 formats of the project report (md/docx/pdf) — deliverable
  set, kept.
- Untracked strays at root (`prefs.xml`, `ui.py`, `ui_dump.xml`,
  `nul`) — user files, left in place.
- `phishguard/scratch/`, `brain/` — untracked local dirs, left.
- Vite chunk-size warning (>200 kB) — pre-existing, unchanged.

## Defect found & fixed during verification

Full-suite collection caught a **pre-existing M46 regression**:
`forensic_module/service.py` rewrite had dropped the Phase-II forensics
API (`generate_report`/`store_report`/`get_report`) used by the Phase-II
pipeline, `/api/phase2/forensics/`, and two test modules. Both APIs are
now merged in one module (M46 `get_report` renamed `fetch_report`);
34 previously-failing tests pass. See test_results.md.

## Residual risks

- `Source Code/` remains in git history (by policy — no rewrite);
  anyone browsing old commits sees it. Acceptable.
- Orphan-component deletion assumes no dynamic/string-based mounting —
  verified: SPA renders via explicit imports in `App.tsx` only.
- Full backend regression post-cleanup+fix: **1312 passed /
  12 skipped / 0 failed** (3102s) — up from 1273 at M43 (includes
  M42–M46 + phase2 merge-fix coverage)

## Files consolidated / archived

None — no exact duplicates found outside `Source Code/` (removed).
Docs already organized under `docs/`; reports under `reports/m*/`.
