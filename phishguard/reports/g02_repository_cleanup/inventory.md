# G02 — Repository Inventory

Baseline (post M42–M46 commit `6bf5ca5`): **1,009 tracked files**,
~129 MB tracked worktree. Branch `main`, synchronized with `origin/main`.

## Classification summary

| Area | Files | Disposition |
|---|---|---|
| `phishguard/backend` | ~380 | KEEP — all modules referenced by `main.py`, tests, or `phase2_context.py` |
| `phishguard/frontend` | ~100 | KEEP after orphan removal (below) |
| `phishguard/android` | 71 | KEEP — not compiled here (NOT TESTED) |
| `phishguard/extension` | 35 | KEEP — vendored ONNX WASM preserved |
| `phishguard/reports` | 208+ | KEEP — milestone/security evidence |
| `Source Code/` | ~180 | **REMOVED** — stale duplicate snapshot |
| `docs/` + `docs/phase2` + `docs/audit` | ~30 | KEEP — organized already |
| Root reports/docs | 7 | KEEP — project deliverables |
| `report_assets/` | 9 | KEEP — figures referenced by project report |

## Backend module audit result

Every `*_module`/core dir is reachable: `main.py` imports 22 modules
directly; `advanced_module`, `credential_module`, `eval_module`,
`netsec` are reached via tests/`phase2_context.py`/other modules.
`netsec/pinning.py` is the M37 SSRF control — actively tested.
`registry/models/` (v1–v11), `eval_data/snapshots/`, `catboost_info/`,
`benchmarks/`, `scripts/` are required provenance/ops artifacts.
**No dead Python modules found.**

## Dependency audit result

`requirements.txt` already curated by M36 (Django stack removed).
Spot-verified heavy deps map to live modules: catboost/shap/optuna
(ML+eval), transformers/torch/torchvision/datasets (NLP+vision),
pymupdf/python-docx/openpyxl/pyzbar/rapidocr/onnxruntime/opencv
(M30 document/image), pymongo/motor (db.py), selenium+webdriver-manager
(capture), redis (optional rate limit). **No dependency removed.**
`requirements-lock.txt` untouched and consistent.

## Frontend audit result

52 TS/TSX files. Import-graph scan from `App.tsx` + all sources found
**3 orphaned components** (zero references repo-wide, SPA has no
router) and **4 unreferenced assets**. All 30+ live panels preserved.

## Extension audit result

manifest.json, src/, vendor/ ONNX WASM, model/, icons/, tests/ — all
referenced; no unused assets found. Untouched.

## Android audit result

Not compiled (no toolchain verification this session) — **NOT TESTED**;
no changes made.
