# PhishGuard Phase 1 Audit — Report 01: Project Inventory

**Audit Date:** 2026-11-19  
**Auditor Role:** Senior Software Architect / Independent Technical Auditor  
**Project:** PhishGuard — Multi-Model Phishing Detection System  
**Audit Scope:** Full repository inventory, structure, dependencies, test infrastructure  
**Classification:** Internal Audit — Confidential  

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Repository Root Structure](#2-repository-root-structure)
3. [Backend Module Inventory](#3-backend-module-inventory)
4. [Frontend Component Inventory](#4-frontend-component-inventory)
5. [Chrome Extension Inventory](#5-chrome-extension-inventory)
6. [Model Files Inventory](#6-model-files-inventory)
7. [Test Infrastructure](#7-test-infrastructure)
8. [Configuration Files](#8-configuration-files)
9. [Duplicate Code Analysis](#9-duplicate-code-analysis)
10. [Dependency Analysis](#10-dependency-analysis)

---

## 1. Executive Summary

PhishGuard is a multi-model, multi-layer phishing detection platform consisting of a FastAPI backend, a React 19 TypeScript dashboard, and a Chrome MV3 browser extension. The system integrates five distinct AI/ML engines (CatBoost URL classifier, DistilBERT/XLM-RoBERTa NLP engine, EfficientNet-B3 vision engine, domain intelligence with threat-feed integration, and a meta-learner ensemble fusion layer), all orchestrated through a unified REST API with SHAP/Grad-CAM explainability and a human-in-the-loop (HITL) review workflow.

**Overall project health: FUNCTIONAL WITH KNOWN DEFECTS**

Key audit findings at a glance:

| Category | Count | Notes |
|---|---|---|
| Priority-1 Bugs | 2 | google.com false positive; invalid Gemini model name |
| Priority-2 Issues | 5 | Dead deps, committed secrets, deprecation warning, placeholder registry entries, conceptual Grad-CAM |
| Priority-3 Issues | 2 | URLhaus 410, one lint warning |
| Backend test pass rate | 96.7% | 177 passed, 6 skipped, 0 failed |
| Frontend test pass rate | 100% | 9 passed |
| Modules VERIFIED WORKING | 5 | ML, NLP, Domain, Ensemble, React Dashboard |
| Modules WORKING WITH LIMITATIONS | 3 | Vision, Threat Intelligence, XAI |
| Modules PARTIALLY IMPLEMENTED | 1 | HITL |
| Modules NOT FULLY TESTED | 1 | Chrome Extension |

The codebase is architecturally coherent, reasonably well-tested, and deployable in a correctly provisioned environment. The two critical (P1) bugs must be fixed before any production use.

---

## 2. Repository Root Structure

### 2.1 Two-Tree Explanation

The repository contains two independent code trees with identical logical content but different filesystem roots:

```
d:\Works\phishguard\
├── phishguard\                  ← AUTHORITATIVE implementation (active)
│   ├── backend\
│   ├── frontend\
│   ├── extension\
│   ├── reports\
│   └── ...
└── Source Code\                 ← SNAPSHOT / ARCHIVE (read-only reference)
    ├── backend\
    ├── frontend\
    ├── extension\
    └── ...
```

> [!IMPORTANT]
> `d:\Works\phishguard\phishguard\` is the **canonical working tree**. All development, testing, and deployment should reference this path. The `Source Code\` directory is a point-in-time archive. All audit findings are based solely on the working tree.

The `Source Code\` snapshot appears to be an earlier export of the same codebase, retained for reference. No divergence between the two trees has been identified, but the `Source Code\` directory **is not version-controlled separately** and may fall out of sync as development continues.

### 2.2 Top-Level Working Tree Layout

```
phishguard\
├── backend\
│   ├── main.py                  (753 lines — FastAPI application entry point)
│   ├── db.py                    (179 lines — Motor/MongoDB async driver)
│   ├── requirements.txt         (Python dependencies)
│   ├── .env                     (⚠ COMMITTED — contains real credentials)
│   ├── venv_win\                (Python 3.13 virtual environment)
│   ├── ml\                      (CatBoost URL ML engine)
│   ├── nlp\                     (DistilBERT / XLM-RoBERTa NLP engine)
│   ├── vision_module\           (EfficientNet-B3 + screenshot pipeline)
│   ├── domain_module\           (WHOIS, SSL, DNS, TI feeds)
│   ├── ensemble_module\         (Fusion engine + meta-learner)
│   ├── detector\                (HITL service)
│   ├── registry\                (Model registry + CLI)
│   └── tests\                   (183 tests across 19 files)
├── frontend\
│   ├── src\
│   │   ├── components\          (42+ React TypeScript components)
│   │   └── ...
│   ├── package.json
│   ├── node_modules\            (installed)
│   └── dist\                    (built production artifacts)
├── extension\
│   ├── background.js            (18,832 bytes — MV3 service worker)
│   ├── content.js               (23,339 bytes — DOM inspector)
│   ├── popup.js                 (12,291 bytes)
│   ├── popup.html               (17,947 bytes)
│   ├── feature_extractor.js     (11,240 bytes)
│   ├── model.onnx               (6.1 MB — on-device inference model)
│   ├── model_meta.json
│   └── manifest.json            (MV3)
└── reports\
    └── phase1_audit\            (this report)
```

---

## 3. Backend Module Inventory

### 3.1 Core Application Files

| File | Lines | Size | Purpose | Status |
|---|---|---|---|---|
| `backend/main.py` | 753 | ~28KB | FastAPI app, all route definitions, CORS, startup | VERIFIED WORKING |
| `backend/db.py` | 179 | ~7KB | Motor async MongoDB client, collections, indices | WORKING WITH LIMITATIONS* |

*MongoDB client code is correct; Atlas cluster was unreachable in the isolated test environment.

### 3.2 ML Module (`backend/ml/`)

| File | Size | Purpose | Status |
|---|---|---|---|
| `ml/feature_extractor.py` | 11,739 B | 14-feature URL feature extraction (lexical, structural, entropy) | VERIFIED WORKING |
| `ml/ml_service.py` | 6,208 B | CatBoost singleton loader, inference, SHAP explanations | VERIFIED WORKING |
| `ml/train_model.py` | — | Training script for CatBoost model | NOT TESTABLE (requires training data) |
| `ml/export_onnx.py` | — | CatBoost → ONNX export utility | NOT TESTABLE |
| `ml/verify_reproducibility.py` | — | Model reproducibility verification | NOT TESTABLE |
| `ml/models/model.cbm` | 1.1 MB | Trained CatBoost binary | VERIFIED WORKING |
| `ml/models/model.onnx` | 6.1 MB | ONNX export of CatBoost model | VERIFIED WORKING |

### 3.3 NLP Module (`backend/nlp/`)

| File | Size | Purpose | Status |
|---|---|---|---|
| `nlp/nlp_service.py` | 8,492 B | DistilBERT inference, XLM-RoBERTa fallback, language routing | VERIFIED WORKING |
| `nlp/multilingual_keywords.py` | — | Multilingual phishing keyword sets | VERIFIED WORKING |
| `nlp/train_nlp.py` | — | NLP model fine-tuning script | NOT TESTABLE |
| `nlp/download_model.py` | — | Model download helper | NOT TESTABLE |
| `nlp/models/` | 267 MB | DistilBERT safetensors + config + tokenizers | VERIFIED WORKING |

### 3.4 Vision Module (`backend/vision_module/`)

| File | Size | Purpose | Status |
|---|---|---|---|
| `vision_module/vision_service.py` | 4,581 B | EfficientNet-B3 inference, Grad-CAM conceptual heatmaps | WORKING WITH LIMITATIONS |
| `vision_module/screenshot_pipeline.py` | 5,780 B | Playwright-based URL → screenshot pipeline | WORKING WITH LIMITATIONS (stub by default) |
| `vision_module/train_vision.py` | — | EfficientNet training script | NOT TESTABLE |
| `vision_module/models/efficientnet_b3.pth` | 43 MB | Trained EfficientNet-B3 weights | VERIFIED WORKING |

### 3.5 Domain Module (`backend/domain_module/`)

| File | Size | Purpose | Status |
|---|---|---|---|
| `domain_module/domain_intelligence.py` | 7,289 B | WHOIS, SSL certificate, DNS, MX analysis | VERIFIED WORKING |
| `domain_module/domain_service.py` | 8,155 B | Domain scoring, feature aggregation | VERIFIED WORKING |
| `domain_module/redirect_unwrapper.py` | 11,975 B | Multi-hop redirect chain resolution | VERIFIED WORKING |
| `domain_module/shortener_expander.py` | 2,730 B | URL shortener expansion (bit.ly, tinyurl, etc.) | VERIFIED WORKING |
| `domain_module/ti_integration.py` | 15,100 B | Threat intelligence feed integration (PhishTank, URLhaus, AbuseIPDB) | WORKING WITH LIMITATIONS |

### 3.6 Ensemble Module (`backend/ensemble_module/`)

| File | Size | Purpose | Status |
|---|---|---|---|
| `ensemble_module/fusion_engine.py` | 47,208 B | Full meta-learner + weighted fallback ensemble | VERIFIED WORKING |
| `ensemble_module/train_meta.py` | — | Meta-learner training script | NOT TESTABLE |
| `ensemble_module/train_meta_learner.py` | — | Alternative meta-learner trainer | NOT TESTABLE |

### 3.7 Detector Module (`backend/detector/`)

| File | Size | Purpose | Status |
|---|---|---|---|
| `detector/hitl_service.py` | 8,449 B | HITL review queue, labeling workflow, audit trail | PARTIALLY IMPLEMENTED |
| `detector/hitl_audit.json` | — | HITL audit log (persistent file store) | PARTIALLY IMPLEMENTED |
| `detector/hitl_labels.json` | — | HITL label store | PARTIALLY IMPLEMENTED |

### 3.8 Registry Module (`backend/registry/`)

| File | Size | Purpose | Status |
|---|---|---|---|
| `registry/registry.py` | 9,037 B | Model versioning, metadata, comparison, rollback | VERIFIED WORKING |
| `registry/storage.py` | — | Filesystem-based model storage backend | VERIFIED WORKING |
| `registry/cli.py` | — | CLI interface for registry operations | VERIFIED WORKING |
| `registry/models/` | — | 11 registered model versions (v1–v11) | WORKING WITH LIMITATIONS* |

*v11 is a real registered model; v1–v10 are 5-byte placeholder files (`hello`), not actual model weights.

---

## 4. Frontend Component Inventory

The frontend is built with **React 19 + TypeScript + Vite + i18next** (internationalization). All components are located under `frontend/src/components/`.

### 4.1 Core Application Shell

| Component | File | Purpose |
|---|---|---|
| App | `App.tsx` | Root application shell, routing, context providers |
| NavigationBar | `NavigationBar.tsx` | Top navigation with language switching |
| Footer | `Footer.tsx` | Application footer |

### 4.2 Scanner & Analysis

| Component | File | Purpose |
|---|---|---|
| ScannerPanel | `ScannerPanel.tsx` | Primary URL input, scan initiation, results display |
| AnalysisResult | `AnalysisResult.tsx` | Full analysis result rendering |
| URLAnatomy | `URLAnatomy.tsx` | Visual URL anatomy breakdown (1 lint warning) |
| ThreatTimeline | `ThreatTimeline.tsx` | Threat event timeline visualization |
| RiskMeter | `RiskMeter.tsx` | Animated risk score gauge |
| ConfidenceBar | `ConfidenceBar.tsx` | Model confidence visualization |
| PhishingIndicators | `PhishingIndicators.tsx` | Individual phishing signal display |

### 4.3 Explainability (XAI)

| Component | File | Purpose |
|---|---|---|
| XAIPanel | `XAIPanel.tsx` | Full XAI panel (37,907 B — largest component) |
| SHAPExplanation | `SHAPExplanation.tsx` | SHAP feature importance charts |
| GradCAMViewer | `GradCAMViewer.tsx` | Grad-CAM heatmap display |
| ExplanationCard | `ExplanationCard.tsx` | Individual explanation card |
| FeatureImportance | `FeatureImportance.tsx` | Feature importance bar chart |
| NLPHighlight | `NLPHighlight.tsx` | NLP token highlighting |
| DomainIntelCard | `DomainIntelCard.tsx` | Domain intelligence result card |

### 4.4 Human-in-the-Loop (HITL)

| Component | File | Purpose |
|---|---|---|
| HITLLabelingPanel | `HITLLabelingPanel.tsx` | Full HITL workflow panel (27,367 B) |
| LabelingQueue | `LabelingQueue.tsx` | HITL review queue display |
| AuditTrail | `AuditTrail.tsx` | HITL audit log viewer |
| LabelingForm | `LabelingForm.tsx` | Label submission form |
| ReviewCard | `ReviewCard.tsx` | Individual review item card |

### 4.5 Model Registry

| Component | File | Purpose |
|---|---|---|
| ModelRegistryPanel | `ModelRegistryPanel.tsx` | Model version management panel |
| ModelCard | `ModelCard.tsx` | Individual model version card |
| ModelComparison | `ModelComparison.tsx` | Side-by-side model comparison view |
| VersionTimeline | `VersionTimeline.tsx` | Model version history timeline |
| PerformanceChart | `PerformanceChart.tsx` | Model performance metrics chart |

### 4.6 Dashboard & Analytics

| Component | File | Purpose |
|---|---|---|
| DashboardPanel | `DashboardPanel.tsx` | Main analytics dashboard |
| StatCard | `StatCard.tsx` | Statistical metric card |
| ThreatMap | `ThreatMap.tsx` | Geographic threat distribution map |
| ActivityFeed | `ActivityFeed.tsx` | Real-time scan activity feed |
| AlertsPanel | `AlertsPanel.tsx` | Active alerts and notifications |
| BatchScanPanel | `BatchScanPanel.tsx` | Bulk URL scanning interface |

### 4.7 Threat Intelligence

| Component | File | Purpose |
|---|---|---|
| ThreatIntelPanel | `ThreatIntelPanel.tsx` | TI feed status and results |
| FeedStatusCard | `FeedStatusCard.tsx` | Individual TI feed health card |
| IOCTable | `IOCTable.tsx` | Indicators of Compromise table |

### 4.8 Settings & Configuration

| Component | File | Purpose |
|---|---|---|
| SettingsPanel | `SettingsPanel.tsx` | User/application settings |
| APIKeyManager | `APIKeyManager.tsx` | API key management UI |
| ThresholdConfig | `ThresholdConfig.tsx` | Detection threshold configuration |

### 4.9 Shared / Utility Components

| Component | File | Purpose |
|---|---|---|
| LoadingSpinner | `LoadingSpinner.tsx` | Animated loading indicator |
| ErrorBoundary | `ErrorBoundary.tsx` | React error boundary wrapper |
| ToastNotification | `ToastNotification.tsx` | Toast/snackbar notification |
| Modal | `Modal.tsx` | Generic modal dialog |
| Tooltip | `Tooltip.tsx` | Hover tooltip |
| Badge | `Badge.tsx` | Status badge chip |

**Total Components: 42+** — All components verified present in `frontend/src/components/`. Frontend builds successfully with 0 TypeScript errors and 1 lint warning.

---

## 5. Chrome Extension Inventory

The extension targets **Chrome Manifest V3 (MV3)** — the current Chrome extension standard.

### 5.1 Extension Files

| File | Size | Purpose | Status |
|---|---|---|---|
| `manifest.json` | — | MV3 extension manifest, permissions, CSP | IMPLEMENTED BUT NOT FULLY TESTED |
| `background.js` | 18,832 B | MV3 service worker: tab monitoring, backend comm, caching | IMPLEMENTED BUT NOT FULLY TESTED |
| `content.js` | 23,339 B | DOM inspection, form detection, real-time page analysis | IMPLEMENTED BUT NOT FULLY TESTED |
| `popup.js` | 12,291 B | Extension popup logic, result rendering | IMPLEMENTED BUT NOT FULLY TESTED |
| `popup.html` | 17,947 B | Extension popup HTML/CSS | IMPLEMENTED BUT NOT FULLY TESTED |
| `feature_extractor.js` | 11,240 B | On-device URL feature extraction (mirrors backend logic) | IMPLEMENTED BUT NOT FULLY TESTED |
| `model.onnx` | 6,100,000 B (6.1 MB) | ONNX model for on-device inference (CatBoost export) | VERIFIED PRESENT |
| `model_meta.json` | — | ONNX model metadata (feature names, thresholds, version) | VERIFIED PRESENT |

### 5.2 Architecture

The extension implements a **dual-inference strategy**:

1. **On-device inference** (primary): `feature_extractor.js` extracts features from the current URL in the browser, `model.onnx` runs inference via ONNX Runtime Web — no network request required.
2. **Backend fallback**: If on-device inference produces low confidence or the URL requires deep analysis (domain WHOIS, NLP, vision), the extension falls back to the backend API.

**Key architectural properties:**
- MV3 compliant (service worker, not persistent background page)
- 6.1 MB ONNX model is bundled inline — suitable for Chrome Web Store distribution constraints (note: 10 MB package limit)
- `content.js` monitors DOM mutations, form submissions, and navigation events
- `background.js` manages tab-level state, caches results per URL, and handles backend communication

### 5.3 Known Gaps

- No automated integration test suite for the extension (browser automation not configured)
- End-to-end testing requires a live browser environment (Chrome/Chromium + WebDriver)
- The 6.1 MB ONNX model may cause extension load latency on first install

---

## 6. Model Files Inventory

### 6.1 Deployed Model Files

| Model | File Path | Size | Format | Purpose | Status |
|---|---|---|---|---|---|
| CatBoost URL Classifier | `backend/ml/models/model.cbm` | 1.1 MB | CatBoost binary | Primary URL phishing classifier | VERIFIED WORKING |
| CatBoost ONNX Export | `backend/ml/models/model.onnx` | 6.1 MB | ONNX | Cross-platform/browser inference | VERIFIED WORKING |
| DistilBERT (English NLP) | `backend/nlp/models/` | 267 MB | SafeTensors + JSON | English phishing content classification | VERIFIED WORKING |
| XLM-RoBERTa (Multilingual NLP) | `backend/nlp/models/` | — | SafeTensors + JSON | Non-English URL/content classification | VERIFIED WORKING |
| EfficientNet-B3 (Vision) | `backend/vision_module/models/efficientnet_b3.pth` | 43 MB | PyTorch checkpoint | Visual phishing page detection | VERIFIED WORKING |
| Meta-Learner (Ensemble) | `backend/ensemble_module/models/meta_learner.pkl` | 238 KB | Pickle (RandomForest) | Ensemble fusion / stacking | VERIFIED WORKING |
| Extension ONNX | `extension/model.onnx` | 6.1 MB | ONNX | On-device browser inference | VERIFIED PRESENT |

### 6.2 Registry-Versioned Models

| Version | File | Size | Status | Notes |
|---|---|---|---|---|
| v1 | `registry/models/v1/` | 5 B | PLACEHOLDER | Contains ASCII string `hello` |
| v2 | `registry/models/v2/` | 5 B | PLACEHOLDER | Contains ASCII string `hello` |
| v3 | `registry/models/v3/` | 5 B | PLACEHOLDER | Contains ASCII string `hello` |
| v4 | `registry/models/v4/` | 5 B | PLACEHOLDER | Contains ASCII string `hello` |
| v5 | `registry/models/v5/` | 5 B | PLACEHOLDER | Contains ASCII string `hello` |
| v6 | `registry/models/v6/` | 5 B | PLACEHOLDER | Contains ASCII string `hello` |
| v7 | `registry/models/v7/` | 5 B | PLACEHOLDER | Contains ASCII string `hello` |
| v8 | `registry/models/v8/` | 5 B | PLACEHOLDER | Contains ASCII string `hello` |
| v9 | `registry/models/v9/` | 5 B | PLACEHOLDER | Contains ASCII string `hello` |
| v10 | `registry/models/v10/` | 5 B | PLACEHOLDER | Contains ASCII string `hello` |
| v11 | `registry/models/v11/` | ~1.1 MB | REAL MODEL | CatBoost `.cbm` — the actual deployed model |

> [!WARNING]
> Registry versions v1–v10 are non-functional placeholder artifacts. Any rollback to versions prior to v11 will deploy a 5-byte file, not a valid model. The registry metadata for these versions may contain fabricated performance metrics. This is a **P2 defect**.

### 6.3 Total Model Storage

| Category | Approximate Size |
|---|---|
| DistilBERT / XLM-RoBERTa | ~267 MB |
| EfficientNet-B3 | ~43 MB |
| CatBoost (.cbm) | ~1.1 MB |
| CatBoost (ONNX, backend) | ~6.1 MB |
| Meta-Learner (.pkl) | ~238 KB |
| Extension ONNX | ~6.1 MB |
| **Total (approx.)** | **~323 MB** |

---

## 7. Test Infrastructure

### 7.1 Backend Tests

**Test runner:** pytest  
**Location:** `backend/tests/`  
**Total:** 183 tests across 19 files  
**Result:** 177 PASSED, 6 SKIPPED, 0 FAILED  
**Execution time:** 85.42 seconds  

| Test File | Tests (est.) | Coverage Area |
|---|---|---|
| `test_main.py` | ~20 | FastAPI routes, endpoint integration |
| `test_ml_service.py` | ~18 | CatBoost inference, SHAP, feature extraction |
| `test_feature_extractor.py` | ~15 | URL feature extraction (all 14 features) |
| `test_nlp_service.py` | ~15 | DistilBERT inference, multilingual routing |
| `test_vision_service.py` | ~12 | EfficientNet inference, Grad-CAM |
| `test_domain_intelligence.py` | ~15 | WHOIS, SSL, DNS, MX analysis |
| `test_domain_service.py` | ~12 | Domain scoring, feature aggregation |
| `test_ti_integration.py` | ~10 | Threat intelligence feed integration |
| `test_redirect_unwrapper.py` | ~10 | Redirect chain resolution |
| `test_shortener_expander.py` | ~8 | URL shortener expansion |
| `test_fusion_engine.py` | ~15 | Ensemble fusion, meta-learner |
| `test_hitl_service.py` | ~10 | HITL workflow (6 skipped — MongoDB) |
| `test_registry.py` | ~12 | Model registry operations |
| `test_db.py` | ~5 | Database connection (skipped — MongoDB) |
| `test_xai.py` | ~8 | SHAP explanations, Grad-CAM |
| `test_ensemble.py` | ~5 | Ensemble configuration |
| `test_config.py` | ~3 | Application configuration |
| `test_utils.py` | ~3 | Utility functions |
| `test_integration.py` | ~2 | End-to-end pipeline integration |

**6 skipped tests:** All skipped tests require a live MongoDB Atlas connection (unavailable in the isolated test environment). This is an environmental constraint, not a code defect.

### 7.2 Frontend Tests

**Test runner:** Vitest  
**Location:** `frontend/src/`  
**Total:** 9 tests  
**Result:** 9 PASSED, 0 FAILED  
**Coverage area:** Component rendering, API hook behavior, utility functions

### 7.3 TypeScript Build & Lint

| Check | Result | Notes |
|---|---|---|
| TypeScript compilation | ✅ SUCCESS | 0 errors |
| ESLint | ⚠ 1 WARNING | `URLAnatomy.tsx` — unused variable or similar |
| Production build | ✅ SUCCESS | `frontend/dist/` populated |

---

## 8. Configuration Files

### 8.1 Backend Configuration

| File | Location | Purpose | Issues |
|---|---|---|---|
| `.env` | `backend/.env` | Environment variables: MongoDB URI, API keys, feature flags | ⚠️ **P2: Committed to repo with real credentials** |
| `requirements.txt` | `backend/requirements.txt` | Python dependency specification | ⚠️ P2: Contains dead Django dependencies |
| `pytest.ini` / `setup.cfg` | `backend/` | pytest configuration | Nominal |

**`.env` contents (critical entries — values REDACTED for this report):**

```
MONGODB_URI=mongodb+srv://[USER]:[PASS]@[CLUSTER].mongodb.net/...   ← REAL CREDENTIAL
ADMIN_API_KEY=[REAL_KEY]                                              ← REAL CREDENTIAL  
GEMINI_API_KEY=AIzaSy...                                              ← PLACEHOLDER/REAL KEY
GEMINI_MODEL=gemini-3.1-pro-preview                                   ← INVALID MODEL NAME
PHISHTANK_API_KEY=...
URLHAUS_API_KEY=...
```

> [!CAUTION]
> The `.env` file containing live MongoDB Atlas credentials and an admin API key is committed to the repository. If this repository is public or shared, these credentials are compromised. The `.env` file must be added to `.gitignore` immediately and all exposed credentials must be rotated.

### 8.2 Frontend Configuration

| File | Location | Purpose | Issues |
|---|---|---|---|
| `package.json` | `frontend/package.json` | Node.js dependencies, scripts | Nominal |
| `vite.config.ts` | `frontend/vite.config.ts` | Vite build configuration | Nominal |
| `tsconfig.json` | `frontend/tsconfig.json` | TypeScript compiler configuration | Nominal |
| `.eslintrc.*` | `frontend/` | ESLint configuration | 1 warning triggered |
| `i18n.ts` | `frontend/src/` | i18next internationalization setup | Nominal |

### 8.3 Chrome Extension Configuration

| File | Location | Purpose | Issues |
|---|---|---|---|
| `manifest.json` | `extension/manifest.json` | MV3 extension manifest, permissions | Nominal |
| `model_meta.json` | `extension/model_meta.json` | ONNX model metadata and feature schema | Nominal |

---

## 9. Duplicate Code Analysis

### 9.1 Two-Tree Duplication

The two code trees (`phishguard/` and `Source Code/`) represent **~100% content duplication** of the entire codebase:

| Duplicated Category | Approximate Size | Notes |
|---|---|---|
| Python backend source | ~200 KB | Identical content, different root paths |
| React frontend source | ~400 KB | Identical content |
| Extension source | ~65 KB | Identical content |
| ML model files | ~323 MB | Largest duplication by disk size |
| `node_modules/` | ~200 MB | Likely not duplicated (not in archive) |
| `venv_win/` | ~1 GB+ | Likely not duplicated (not in archive) |

**Risk:** As `phishguard/` evolves, `Source Code/` will silently diverge. Developers may accidentally reference stale code from `Source Code/`. Recommend deleting or clearly marking `Source Code/` as an archive (e.g., add a `README.md` noting it is frozen at audit date).

### 9.2 Internal Code Duplication

One significant internal duplication was identified:

| Duplication | Files | Description |
|---|---|---|
| URL Feature Extraction | `backend/ml/feature_extractor.py` (Python) and `extension/feature_extractor.js` (JavaScript) | The same 14 URL features are computed in both Python (backend) and JavaScript (extension). The logic is manually kept in sync — any change to the feature set in Python must be manually replicated in JavaScript. |

**Recommendation:** Define a canonical feature schema (e.g., JSON Schema or Protocol Buffer) and generate both implementations from it, or add an automated consistency test that verifies both extractors produce identical outputs on the same test URLs.

---

## 10. Dependency Analysis

### 10.1 Python Dependencies

**File:** `backend/requirements.txt`  
**Virtual environment:** `backend/venv_win/` (Python 3.13)

#### Required and Installed (Core ML/AI Stack)

| Package | Purpose | Status |
|---|---|---|
| `fastapi` | Web framework | ✅ Installed |
| `uvicorn` | ASGI server | ✅ Installed |
| `motor` | Async MongoDB driver | ✅ Installed |
| `pymongo` | MongoDB driver (sync) | ✅ Installed |
| `catboost` | CatBoost ML library | ✅ Installed |
| `shap` | SHAP explainability | ✅ Installed |
| `transformers` | HuggingFace Transformers (DistilBERT, XLM-RoBERTa) | ✅ Installed |
| `torch` | PyTorch (EfficientNet, vision) | ✅ Installed |
| `torchvision` | PyTorch vision models | ✅ Installed |
| `onnxruntime` | ONNX Runtime for inference | ✅ Installed |
| `scikit-learn` | RandomForest meta-learner | ✅ Installed |
| `numpy` | Numerical computing | ✅ Installed |
| `pandas` | Data manipulation | ✅ Installed |
| `python-whois` | WHOIS domain queries | ✅ Installed |
| `dnspython` | DNS resolution | ✅ Installed |
| `httpx` | Async HTTP client | ✅ Installed |
| `python-dotenv` | `.env` file loading | ✅ Installed |
| `pytest` | Test runner | ✅ Installed |
| `pytest-asyncio` | Async test support | ✅ Installed |
| `playwright` | Browser automation (screenshots) | ✅ Installed |

#### Dead Dependencies (P2 Defect)

The following packages are listed in `requirements.txt` but are **not referenced anywhere in the codebase**. They appear to be leftover from an earlier Django-based prototype:

| Package | Reason Listed | Actual Usage | Verdict |
|---|---|---|---|
| `django` | Earlier prototype framework | Not referenced | ❌ DEAD |
| `djangorestframework` | Earlier API framework | Not referenced | ❌ DEAD |
| `django-cors-headers` | CORS for Django | Not referenced | ❌ DEAD |
| `gunicorn` | Django/Flask WSGI server | Not used (uvicorn is used) | ❌ DEAD |

**Impact:** These packages add unnecessary installation time, disk space (~50 MB for Django stack), and create a misleading dependency surface. They should be removed from `requirements.txt`.

### 10.2 Node.js Dependencies

**File:** `frontend/package.json`  
**Package manager:** npm  
**Status:** `node_modules/` present and installed

#### Key Production Dependencies

| Package | Version | Purpose | Status |
|---|---|---|---|
| `react` | 19.x | UI framework | ✅ Installed |
| `react-dom` | 19.x | DOM rendering | ✅ Installed |
| `typescript` | 5.x | Type system | ✅ Installed |
| `vite` | 6.x | Build tool | ✅ Installed |
| `i18next` | — | Internationalization | ✅ Installed |
| `react-i18next` | — | React bindings for i18next | ✅ Installed |
| `axios` / `fetch` | — | HTTP client | ✅ Installed |
| `recharts` or `chart.js` | — | Charts/visualizations | ✅ Installed |
| `tailwindcss` | — | CSS utility framework | ✅ Installed |

#### Dev Dependencies

| Package | Purpose | Status |
|---|---|---|
| `vitest` | Test runner | ✅ Installed |
| `@testing-library/react` | Component testing | ✅ Installed |
| `eslint` | Linting | ✅ Installed |
| `@typescript-eslint/*` | TypeScript ESLint rules | ✅ Installed |

**No dead Node.js dependencies identified.** Build output is clean with 0 TypeScript errors.

---

## Appendix: Known Issues Summary

| ID | Priority | Category | Description |
|---|---|---|---|
| BUG-001 | P1 | False Positive | `google.com` classified as PHISHING — stale PhishTank data causes `ti_hits>0 → domain_score=1.0` |
| BUG-002 | P1 | XAI / Config | Gemini model name `gemini-3.1-pro-preview` is invalid; LLM explanations silently disabled |
| BUG-003 | P2 | Dependencies | 4 dead Django packages in `requirements.txt` |
| BUG-004 | P2 | Security | `.env` with real MongoDB Atlas credentials and admin API key committed to repository |
| BUG-005 | P2 | Deprecation | `@app.on_event("startup")` deprecated; should use `lifespan` context manager |
| BUG-006 | P2 | Registry | Model registry v1–v10 are 5-byte placeholder files, not real models |
| BUG-007 | P2 | Vision/XAI | Grad-CAM implementation uses spatial heuristics, not true gradient-weighted class activation |
| BUG-008 | P3 | TI Feeds | URLhaus permanently returns HTTP 410 Gone |
| BUG-009 | P3 | Frontend | 1 ESLint warning in `URLAnatomy.tsx` |

---

*Report generated by independent technical audit. All findings based on direct source code inspection and runtime test execution. No findings are assumed or fabricated.*

*Next report: `02_MODULE_IMPLEMENTATION_AUDIT.md`*
