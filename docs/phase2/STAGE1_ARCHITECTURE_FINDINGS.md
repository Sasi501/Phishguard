# STAGE 1: Architecture Findings — Credential Submission Guardian

**Date**: November 21, 2026  
**Module**: Phase II Module 1 — Credential Submission Guardian  
**Status**: Architecture inspection complete, ready for design phase

---

## Executive Summary

Inspected the existing PhishGuard Phase I codebase to identify reusable components, integration points, and architectural patterns. **No existing HTML form analysis or credential detection capability was found.** This module will be a net-new intelligence engine that integrates into the existing fusion architecture.

The system is well-architected for adding new detection modules with clear separation of concerns, standardized evidence structures, and a robust risk fusion pipeline.

---

## 1. Current System Architecture

### 1.1 Backend Stack
- **Framework**: FastAPI (v0.115.0+)
- **Database**: MongoDB (Motor async driver, optional/graceful degradation)
- **Python**: Modern async/await patterns throughout
- **Current Modules**:
  - `ml/` — URL ML classifier (CatBoost)
  - `nlp/` — Text analysis (Transformer-based)
  - `vision_module/` — Screenshot/image analysis
  - `domain_module/` — Domain intelligence, WHOIS, SSL, redirect unwrapping
  - `ensemble_module/` — Risk fusion engine with meta-learner
  - `detector/` — HITL (Human-in-the-Loop) service
  - `registry/` — Model versioning and self-healing

### 1.2 Analysis Flow (Per `ARCHITECTURE.md`)
```
Submitted URL 
  → URL ML 
  → optional text/NLP 
  → optional image/Vision 
  → redirect resolution 
  → Domain Intelligence + Threat Intelligence 
  → fusion 
  → final ensemble result 
  → XAI evidence 
  → dashboard/HITL
```

**Key observation**: The flow is **URL-centric**. All engines receive the URL as primary input. New module will fit naturally into this pattern.

### 1.3 API Entry Points
- **Primary endpoint**: `POST /api/analyze-ensemble/`
  - Accepts: `url` (required), `text` (optional), `image` (optional)
  - Returns: Structured `AnalyzeResponse` with fusion score and XAI evidence
- **Legacy endpoint**: `POST /api/scan/` (forwards to ensemble)
- **Module-specific endpoints** (optional):
  - `/api/analyze-text/`, `/api/analyze-vision/`, `/api/analyze-domain/`

**Integration decision**: Module can be called within the ensemble pipeline OR exposed as standalone endpoint for testing.

---

## 2. Evidence & XAI Structure

### 2.1 Response Schema (from `fusion_engine.py` and `types/api.ts`)

The ensemble response includes:
```python
{
  "ensemble_score_percent": 0-100,
  "ensemble_risk_level": "safe" | "low" | "medium" | "high" | "suspicious" | "phishing",
  "analysis_status": "complete" | "partial" | "restricted" | "failed",
  "xai": {
    "summary": str,  # Human-readable summary
    "risk_factors": [XaiFactor],
    "safety_factors": [XaiFactor],
    "engine_signals": [XaiEngineSignal],
    "feature_importance": [XaiFeatureImpact],
    "domain_intelligence": {...},
    "threat_intelligence": {...}
  },
  "individual_scores_percent": {"ml": float, "nlp": float, "vision": float, "domain": float},
  "engine_status": {
    "url_ml": {"status": "available" | "unavailable" | "restricted" | "error", ...},
    ...
  }
}
```

### 2.2 XaiFactor Structure
```python
{
  "title": str,  # Short title (e.g., "Cross-origin credential submission")
  "description": str,  # Detailed explanation with evidence
  "severity": "high" | "medium" | "low",
  "source": str  # Module identifier (e.g., "credential_guardian")
}
```

### 2.3 XaiEngineSignal Structure
```python
{
  "engine": str,  # Engine name
  "source": str,  # Source identifier (e.g., "credential_guardian")
  "score": float,  # 0-100
  "risk_level": RiskLevel,
  "status": "available" | "unavailable" | "restricted" | "error",
  "score_type": "engine_signal",
  "url_scope": "original_url" | "final_url"
}
```

**Integration decision**: Module will contribute:
- Engine signal (0-100 score) to fusion
- Risk factors to XAI evidence
- Safety factors when forms are benign
- Engine status for availability tracking

---

## 3. Fusion Integration Points

### 3.1 Fusion Engine (`ensemble_module/fusion_engine.py`)

The `calculate_ensemble_score()` function:
1. Calls each engine module independently
2. Collects scores into `scores` dict: `{'ml': float, 'nlp': float, 'vision': float, 'domain': float}`
3. Passes scores to **meta-learner** (trained ensemble model) for final fusion
4. Builds XAI evidence from individual engine results
5. Returns unified response

**Key code pattern** (line ~670):
```python
async def calculate_ensemble_score(
    url: str,
    text: str = None,
    image_bytes: bytes = None,
    vision_status: dict | None = None,
) -> dict:
    scores = {'ml': 0.0, 'nlp': 0.0, 'vision': 0.0, 'domain': 0.0}
    # ... call each engine ...
    if ML_READY and url:
        ml_result = predict_url(url)
        scores['ml'] = ml_result.get('ml_score')
    # ... similar for nlp, vision, domain ...
```

**Integration requirement**: 
- Add `'credential': 0.0` to scores dict
- Call credential module conditionally (if HTML content available)
- Pass credential score to meta-learner

### 3.2 Meta-Learner Training

The meta-learner (`ensemble_module/models/meta_learner.pkl`) expects specific input features. Current signature (from training code):
- Expects 4-5 features: ML score, NLP score, Vision score, Domain score, (optional others)

**Critical concern**: Adding a new engine requires **retraining the meta-learner** with new feature column. This is **P1 prerequisite** for full fusion integration.

**Mitigation**: 
- Module can run **standalone** initially (no meta-learner dependency)
- Contribute evidence to XAI without fusion integration
- Full fusion integration in subsequent phase after meta-learner retraining

---

## 4. Security Controls (Existing)

### 4.1 SSRF Protection (`domain_module/redirect_unwrapper.py`)

Function `validate_url_for_fetch(url)` blocks:
- `localhost`, `127.0.0.1`, `::1`
- Private IP ranges (10.x, 172.16.x, 192.168.x)
- Cloud metadata endpoints (169.254.169.254)
- DNS resolution to private IPs
- Public-to-private redirects

**Test coverage**: 7 passing tests in `test_redirect_unwrapper.py`

**Integration**: Credential module **MUST** use this validator before fetching HTML content.

### 4.2 Input Validation (`main.py`)

Existing validators:
- `_validate_url_syntax()`: Scheme, hostname, port checks
- `_validate_url()`: Syntax + SSRF check
- `_validate_image()`: Content type, size limits (10 MB)
- Text length: `MAX_TEXT_LENGTH` enforced

**Integration**: Credential module needs:
- HTML size limit (suggest 5 MB max, consistent with security best practices)
- Timeout for HTML fetch (suggest 10s max)
- Content-Type validation (text/html, application/xhtml+xml)

### 4.3 Rate Limiting

Global middleware with Redis-backed or in-memory rate limiting:
- Default: 60 requests / 60 seconds per IP
- Configurable via `RATE_LIMIT_WINDOW`, `RATE_LIMIT_REQUESTS`

**No additional rate limiting needed** for credential module.

---

## 5. HTML Parsing Capability

### 5.1 Existing HTML Processing

**Search results**: Only one HTML-related function found:
- `_extract_meta_refresh()` in `redirect_unwrapper.py` (line 67)
- Uses **regex** to parse meta-refresh tags (NOT a full HTML parser)

**No existing use of**:
- BeautifulSoup
- lxml
- html.parser
- Any form analysis

**Conclusion**: **No HTML form analysis capability exists**. Module will be entirely new.

### 5.2 Dependency Requirements

Need to add to `requirements.txt`:
- `beautifulsoup4>=4.12.0` — Robust HTML parser
- `lxml>=4.9.0` — Fast XML/HTML parser backend (optional but recommended)

**Security note**: BeautifulSoup is mature (20+ years) and handles malformed/malicious HTML safely.

---

## 6. Reusable Components

### 6.1 Can Reuse
✅ **SSRF validator**: `domain_module.redirect_unwrapper.validate_url_for_fetch()`  
✅ **Domain metadata**: `domain_module.domain_intelligence.get_domain_metadata()`  
✅ **Redirect unwrapper**: `domain_module.redirect_unwrapper.unwrap_url()`  
✅ **URL syntax validator**: `main._validate_url_syntax()`  
✅ **Risk level mapping**: `fusion_engine._risk_level_from_score()`  
✅ **Severity scoring**: `fusion_engine._severity_for_score()`

### 6.2 Cannot Reuse
❌ **HTML fetching**: Need new function with size/timeout limits  
❌ **Form parsing**: No existing implementation  
❌ **Credential field detection**: No existing implementation  
❌ **Brand/domain mismatch detection**: No existing implementation

---

## 7. Test Infrastructure

### 7.1 Test Organization (`tests/`)
- **Unit tests**: Per-module isolation (e.g., `test_domain_service.py`)
- **Integration tests**: Multi-module workflows (e.g., `test_fusion_engine.py`)
- **Security tests**: SSRF, input validation (e.g., `test_redirect_unwrapper.py`)
- **Chaos tests**: Failure modes, degradation (e.g., `test_chaos_failure_modes.py`)

### 7.2 Test Framework
- **pytest** with `unittest.IsolatedAsyncioTestCase` for async tests
- **Mocking**: `unittest.mock.patch` for external dependencies
- **Test execution**: `py -m pytest -v`
- **Current baseline**: 177 passed, 6 skipped, 183 total

**Integration**: Credential module tests will follow same patterns.

---

## 8. MongoDB Dependency Analysis

### 8.1 Current MongoDB Usage
- **HITL service** (`detector/hitl_service.py`): Stores user feedback, audit logs
- **Global stats** (`main.py`): Scan counts, threat counts
- **Graceful degradation**: All DB operations wrapped in try/except

**Database status**: MongoDB NOT running (per Phase I audit), but system functional.

### 8.2 Credential Module MongoDB Needs

**Assessment**: **NOT REQUIRED** for core detection logic.

Potential future use cases:
- Store detected credential forms for forensics (optional)
- Track form submission patterns (optional)
- HITL feedback on false positives (reuses existing HITL infrastructure)

**Decision**: Build module **without MongoDB dependency** initially. Add persistence later if needed.

---

## 9. Frontend Integration Contract

### 9.1 TypeScript Types (`frontend/src/types/api.ts`)

Frontend expects:
```typescript
interface XaiFactor {
  title: string
  description: string
  severity?: 'high' | 'medium' | 'low'
  source?: string
}

interface XaiEngineSignal {
  engine: string
  source: string
  score?: number | null
  risk_level: RiskLevel
  status?: EvidenceStatus
}
```

**No changes required** to frontend types. Credential evidence will use existing structures.

### 9.2 Display Components

Frontend components (from file tree):
- `components/` — 31 React components
- Risk badges, engine status, XAI factor cards
- All components consume `AnalyzeResponse` interface

**Compatibility**: Credential evidence will render in existing XAI factor cards without frontend changes.

---

## 10. Identified Integration Points

### 10.1 Safest Integration Path

**Option A: Standalone Module** (Recommended for Phase II Module 1)
1. Create `credential_module/credential_service.py`
2. Add endpoint `POST /api/analyze-credentials/` for testing
3. Integrate into fusion pipeline in `calculate_ensemble_score()`
4. Return evidence as `XaiFactor` and `XaiEngineSignal`
5. **No meta-learner dependency** — contribute evidence only

**Option B: Full Fusion Integration** (Future enhancement)
1. Same as Option A, plus:
2. Retrain meta-learner with 5-feature input (ml, nlp, vision, domain, credential)
3. Update `fusion_engine.py` to include credential score in meta-learner input
4. Validate against held-out test set

**Decision**: **Implement Option A** for Module 1. Option B requires meta-learner retraining (separate Phase II task).

### 10.2 Code Modification Points

**Files to create**:
- `backend/credential_module/` (new directory)
- `backend/credential_module/credential_service.py` (main logic)
- `backend/credential_module/__init__.py`
- `backend/tests/test_credential_service.py` (unit tests)
- `backend/tests/test_credential_integration.py` (integration tests)

**Files to modify**:
- `backend/requirements.txt` — Add `beautifulsoup4`, `lxml`
- `backend/main.py` — Add `/api/analyze-credentials/` endpoint (optional)
- `backend/ensemble_module/fusion_engine.py` — Add credential module call

**Files NOT to modify** (preserve Phase I):
- `backend/ml/`, `backend/nlp/`, `backend/vision_module/` — Unchanged
- `backend/ensemble_module/models/meta_learner.pkl` — Unchanged (no retraining)
- Frontend files — Unchanged (backward compatible)

---

## 11. Gaps & Limitations

### 11.1 No Existing Capability
- ❌ HTML parsing infrastructure
- ❌ Form element analysis
- ❌ Password field detection
- ❌ Cross-origin submission detection
- ❌ Brand/domain consistency checks

### 11.2 Technical Constraints
- ⚠️ **Cannot submit forms** (security policy)
- ⚠️ **Cannot execute JavaScript** (static HTML analysis only)
- ⚠️ **Cannot detect dynamically injected forms** (requires browser instrumentation)
- ⚠️ **Cannot analyze forms behind authentication** (SSRF protection blocks many sites)

### 11.3 False Positive Risks
- Legitimate third-party identity providers (OAuth, SAML)
- Payment forms (e.g., Stripe, PayPal)
- Multi-domain corporate SSO
- Embedded login widgets (e.g., Disqus, Facebook comments)

**Mitigation**: Design must include **domain reputation checks** and **whitelisting logic** for known identity providers.

---

## 12. Security Considerations

### 12.1 Attack Surface
- **Malicious HTML input**: Module will parse untrusted HTML from potentially malicious sites
- **HTML bombs**: Deeply nested tags, massive attribute strings
- **XXE attacks**: XML external entity injection (if using XML parser)
- **SSRF escalation**: Form action URLs pointing to internal resources

### 12.2 Proposed Mitigations
✅ Size limit: 5 MB max HTML  
✅ Timeout: 10s max for fetch + parse  
✅ SSRF validation: Reuse existing validator  
✅ BeautifulSoup: Handles malformed HTML safely  
✅ No script execution: Static analysis only  
✅ Form action validation: Check against SSRF rules  

---

## 13. Recommendations for STAGE 2 Design

### 13.1 Detection Rules (Priority Order)
1. **P0 — High-confidence phishing signals**:
   - Password field + cross-origin form action
   - Password field + domain/brand mismatch
   - Multiple password fields (credential harvesting)
   - Hidden credential forms (CSS visibility: hidden)

2. **P1 — Suspicious but common patterns**:
   - Same-origin submission but suspicious domain
   - No HTTPS on form action
   - Form action is IP address
   - Multiple forms on page (credential farms)

3. **P2 — Context-dependent signals**:
   - No password field but email/username field present
   - Form with suspicious field names (e.g., "ssn", "card_number")
   - Meta-refresh after form submission

### 13.2 Risk Scoring Strategy
- Base score: 0.0 (no credential risk)
- Each detection rule adds weight (0.0-1.0)
- Final score: Weighted sum, capped at 1.0
- Normalize to 0-100 for fusion

### 13.3 Evidence Structure
```python
{
  "credential_risk_score": 0.0-1.0,
  "forms_detected": int,
  "credential_forms": [
    {
      "form_index": int,
      "has_password_field": bool,
      "has_email_field": bool,
      "form_action": str,
      "form_method": "GET" | "POST",
      "is_cross_origin": bool,
      "action_domain": str,
      "risk_signals": [str],
      "safety_signals": [str]
    }
  ],
  "risk_factors": [XaiFactor],
  "safety_factors": [XaiFactor]
}
```

---

## 14. Conclusion

### 14.1 Architecture Assessment
✅ **Well-suited for new module**: Clear separation of concerns  
✅ **Standardized evidence format**: XaiFactor/XaiEngineSignal patterns  
✅ **Robust security controls**: SSRF protection, input validation  
✅ **No conflicting functionality**: HTML form analysis is net-new  
✅ **Test infrastructure ready**: Pytest patterns established  

### 14.2 Integration Feasibility
✅ **Standalone mode**: Can implement without meta-learner changes  
✅ **Evidence-only contribution**: Fits into existing XAI structure  
✅ **Optional endpoint**: Can test independently before fusion integration  
✅ **Backward compatible**: No breaking changes to Phase I  

### 14.3 Risk Assessment
⚠️ **Medium complexity**: HTML parsing + heuristic logic  
⚠️ **False positive risk**: Legitimate identity providers need whitelisting  
✅ **Low security risk**: Static analysis, no code execution  
✅ **Low architectural risk**: Isolated module, minimal Phase I coupling  

### 14.4 Go/No-Go Decision

**✅ GO — Proceed to STAGE 2 Design**

**Confidence level**: HIGH  
**Estimated effort**: 2-3 days (design + implementation + testing)  
**Blockers**: None (MongoDB not required)  
**Prerequisites**: Add `beautifulsoup4` to requirements.txt

---

## 15. Next Steps

**STAGE 2 Actions**:
1. Create technical design document with detailed detection rules
2. Define API schemas (input/output)
3. Specify risk scoring algorithm
4. Design test strategy (unit, integration, security)
5. Document known limitations explicitly
6. Get approval before implementation

**Do NOT proceed to implementation until STAGE 2 design is reviewed and approved.**

---

**Document prepared by**: Kiro AI Agent  
**Review status**: Awaiting user approval for STAGE 2
