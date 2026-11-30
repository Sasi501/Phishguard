# G02 — Files Removed (auditable list)

All removals via `git rm`; recoverable from history. **190 files,
~55 MB** (dominated by duplicated model binaries).

## 1. `Source Code/` — entire stale snapshot (~180 files)

| Evidence | Detail |
|---|---|
| Stale code | `Source Code/Backend/main.py` = 749 lines vs live `phishguard/backend/main.py` = 3,394 lines |
| Duplicated binaries (verified byte-identical) | `catboost_model.cbm`, `meta_learner.pkl`, `efficientnet_b3_phishguard.pth` (42 MB), `phishguard_url_classifier.onnx` ×2 — all `cmp`-identical to live copies under `phishguard/` |
| Duplicated data | `hitl_labels.json`, `hitl_audit.json` — byte-identical to `phishguard/backend/detector/` |
| No references | Root `README.md` and `PHISHGUARD_PROJECT_REPORT.md` describe only the `phishguard/` layout; CI (`.github/workflows/ci.yml`) paths-filtered to `phishguard/**` only |
| Historical docs | `docs/audit/*`, `docs/phase2/*` mention "Source Code" as the *past* layout — still accurate as history; git history preserves the snapshot |

Risk: **medium** → mitigated: every binary verified identical to a live
copy; source is an older revision superseded by `phishguard/`.

## 2. Orphaned frontend components (6 files)

| Path | Evidence |
|---|---|
| `frontend/src/components/DomainIntelligence.tsx` + `.css` | Zero imports across all `.ts/.tsx`; function superseded by EnginePanel/XAI surfaces |
| `frontend/src/components/ThreatIntelligence.tsx` + `.css` | Zero imports; superseded by IntelPanel |
| `frontend/src/components/RoadmapPanel.tsx` + `.css` | Zero imports; static "future roadmap" listing features that have since shipped as real panels |

SPA has no router — `App.tsx` conditional rendering is the only mount
path; grep over all sources confirmed no reference.

## 3. Unreferenced frontend assets (4 files)

| Path | Evidence |
|---|---|
| `frontend/src/assets/hero.png` | No import/reference anywhere in `src/` or `index.html` |
| `frontend/src/assets/react.svg` | Vite scaffold leftover, unreferenced |
| `frontend/src/assets/vite.svg` | Vite scaffold leftover, unreferenced |
| `frontend/public/icons.svg` | Unreferenced; only `favicon.svg` is linked in `index.html` |

## Explicitly KEPT (conservative decisions)

- `phishguard/scratch/`, `brain/`, `nul`, `prefs.xml`, `ui.py`,
  `ui_dump.xml`, `__pycache__/` — **untracked** local files; not part
  of the repository. Left on disk untouched.
- `phishguard/extension/*.zip`, `reports/*.zip` — untracked build
  artifacts.
- `backend/test_db.py`, `eval_module/`, `benchmarks/`, `catboost_info/`,
  `eval_data/`, `registry/models/v1–v11` — ops/provenance/rollback
  artifacts.
- `SECURITY_DEMONSTRATION*.py`, dated reports — security audit evidence.
- `.kiro/` specs, `docs/` multi-layer docs — historical record.
- All M28–M46 milestone reports — required evidence.
