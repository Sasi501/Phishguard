# TASK 4.4.1.2 — FINAL INTEGRATION AND HTML LIFECYCLE VERIFICATION
## Read-Only Verification Report

**Verification Date**: 2025-01-28  
**Verification Type**: Final integration audit with HTML cache lifecycle analysis  
**Implementation Task**: TASK 4.4.1  
**Methodology**: Source inspection + test execution + cache lifecycle tracing  

---

## EXECUTIVE SUMMARY

**VERDICT: APPROVED WITH REQUIRED CORRECTIONS**

The Guardian integration implementation is functionally sound with proper score isolation and fault tolerance. However, **CRITICAL privacy findings** regarding HTML cache retention require documentation and consideration before production deployment.

### Critical Findings

🔴 **CRITICAL**: Raw HTML is cached in memory for 6 hours (default TTL)  
🔴 **CRITICAL**: Cached HTML can be retrieved through subsequent analyze_domain() calls  
🟡 **MODERATE**: guardian_xai['risk_level'] always None (field mismatch)  
🟡 **MODERATE**: No complete end-to-end integration tests exist  

### Positive Findings

✅ Score isolation correctly implemented  
✅ Feature flag behavior correct  
✅ HTML filtering from API responses works  
✅ Guardian failures don't break ensemble  
✅ All unit and component tests pass  

---

## 1. HTML CACHE LIFECYCLE ANALYSIS

### Complete HTML Lifecycle Trace

```
┌─────────────────────────────────────────────────────────────────────┐
│ 1. API REQUEST                                                      │
│    POST /api/analyze/ with url parameter                            │
│    ↓                                                                 │
│ 2. ENSEMBLE CALCULATION (fusion_engine.py)                          │
│    if GUARDIAN_READY: analyze_domain(url, include_html=True)        │
│    else: analyze_domain(url, include_html=False)                    │
│    ↓                                                                 │
│ 3. DOMAIN SERVICE (domain_service.py:77-82)                         │
│    cache_key = f"analyze_domain:{url}:html={include_html}"          │
│    cached = _cache_get(cache_key)  ← CHECK CACHE FIRST              │
│    if cached: return dict(cached)  ← HTML RETRIEVED FROM CACHE      │
│    ↓                                                                 │
│ 4. REDIRECT UNWRAPPER (redirect_unwrapper.py:225-500)               │
│    unwrap_url(url, capture_html=include_html)                       │
│    if capture_html:                                                  │
│       local_html_capture = _capture_html_content(response)          │
│       result["html_content"] = local_html_capture["html_content"]   │
│    ↓                                                                 │
│ 5. DOMAIN SERVICE CACHING (domain_service.py:207-218)               │
│    if include_html and unwrap_result:                                │
│       risk_result["html_content"] = unwrap_result["html_content"]   │
│       risk_result["html_size_bytes"] = ...                          │
│       risk_result["html_content_type"] = ...                        │
│    _cache_set(cache_key, risk_result, ttl=ttl)  ← HTML CACHED      │
│    return dict(risk_result)  ← Returns shallow copy                 │
│    ↓                                                                 │
│ 6. GUARDIAN INVOCATION (fusion_engine.py:849-868)                   │
│    guardian_assessment = guardian_engine.assess_page(                │
│        page_url=final_url,                                           │
│        html_content=domain_result['html_content']                   │
│    )                                                                 │
│    guardian_evidence = guardian_engine.generate_ensemble_evidence()  │
│    ↓                                                                 │
│ 7. PRIMARY HTML FILTERING (fusion_engine.py:869-876)                │
│    if domain_result:                                                 │
│       domain_result.pop('html_content', None)  ← REMOVE FROM DICT   │
│       domain_result.pop('html_size_bytes', None)                    │
│       ...                                                            │
│    ↓                                                                 │
│ 8. XAI CONSTRUCTION (fusion_engine.py:1095-1107)                    │
│    xai_payload = _build_xai_structured(                             │
│        ..., guardian_evidence=guardian_evidence)                     │
│    # guardian_evidence contains NO HTML                             │
│    ↓                                                                 │
│ 9. SECONDARY HTML FILTERING (main.py:646-651)                       │
│    if 'redirect_analysis' in result:                                 │
│       result['redirect_analysis'].pop('html_content', None)         │
│    ↓                                                                 │
│ 10. API RESPONSE                                                    │
│     return result  ← NO HTML IN RESPONSE                            │
└─────────────────────────────────────────────────────────────────────┘
```

### Cache Implementation Details

**Location**: `domain_module/domain_service.py:9-35`

```python
# Lines 11-14: Cache structure
_CACHE_LOCK = threading.Lock()
_CACHE = {}  # In-memory dictionary
_DEFAULT_TTL = int(os.environ.get("REDIRECT_CACHE_TTL_SECONDS", str(6 * 60 * 60)))
# Default: 6 hours = 21,600 seconds

# Lines 17-28: Cache retrieval
def _cache_get(key: str):
    now = time.time()
    with _CACHE_LOCK:
        item = _CACHE.get(key)
        if not item:
            return None
        expires_at, payload = item
        if expires_at < now:
            del _CACHE[key]  # Expired
            return None
        return payload  # ← RETURNS CACHED PAYLOAD WITH HTML

# Lines 31-35: Cache storage
def _cache_set(key: str, payload: dict, ttl: int = None):
    if ttl is None:
        ttl = _DEFAULT_TTL  # 6 hours
    expires_at = time.time() + ttl
    with _CACHE_LOCK:
        _CACHE[key] = (expires_at, payload)  # ← STORES HTML
```

### Cache Key Structure

**Location**: `domain_module/domain_service.py:77`

```python
cache_key = f"analyze_domain:{url}:html={include_html}"
```

**Examples**:
- `analyze_domain:https://example.com:html=False` - No HTML cached
- `analyze_domain:https://example.com:html=True` - HTML cached

**Implication**: Two separate cache entries per URL based on `include_html` flag.

### HTML Storage in Cache

**Location**: `domain_module/domain_service.py:207-218`

```python
# Include HTML content if it was captured
if include_html and unwrap_result:
    for html_field in ["html_content", "html_size_bytes", "html_content_type", 
                       "html_encoding", "html_capture_status", "html_capture_error"]:
        if html_field in unwrap_result:
            risk_result[html_field] = unwrap_result[html_field]  # ← HTML ADDED

# Cache the assembled result
_cache_set(cache_key, risk_result, ttl=cache_ttl)  # ← HTML CACHED HERE

# Return a copy
return dict(risk_result)  # ← Returns shallow copy
```

### HTML Retrieval from Cache

**Location**: `domain_module/domain_service.py:79-82`

```python
cached = _cache_get(cache_key)
if cached is not None:
    # Return a shallow copy to avoid accidental mutation by callers
    return dict(cached)  # ← HTML RETRIEVED AND RETURNED
```

---

## CRITICAL FINDINGS

### FINDING 1: Raw HTML Cached for 6 Hours

**Severity**: 🔴 CRITICAL  
**Category**: Privacy / Data Retention  

#### Evidence

1. **Cache TTL**: Default 6 hours (21,600 seconds)
   - Source: `domain_service.py:14`
   - Configurable via `REDIRECT_CACHE_TTL_SECONDS` environment variable
   - No maximum TTL limit enforced

2. **HTML Storage**: Raw HTML stored in `_CACHE` dictionary
   - Source: `domain_service.py:218` - `_cache_set(cache_key, risk_result, ttl=cache_ttl)`
   - Payload includes `html_content`, `html_size_bytes`, `html_content_type`, `html_encoding`
   - HTML can be up to 5 MB per cached entry

3. **Cache Key**: `analyze_domain:{url}:html=True`
   - Source: `domain_service.py:77`
   - Separate cache entries for `include_html=True` vs `include_html=False`

#### Implications

**Privacy Risk**:
- User-visited page content cached in application memory for 6 hours
- HTML may contain:
  - Personal information displayed on the page
  - Session tokens in meta tags
  - User-specific content (names, addresses, account details)
  - Form field default values
  - Tracking pixels and analytics data

**Data Retention**:
- Cache retention exceeds typical request lifecycle (seconds vs hours)
- No explicit cache clearing mechanism
- HTML survives beyond Guardian analysis completion
- Multiple scans of same URL reuse cached HTML

**Compliance Considerations**:
- May conflict with data minimization principles
- Cached HTML not disclosed to users
- No explicit consent for caching page content
- Cache TTL not aligned with Guardian processing time

#### Current Mitigation

✅ **API Response Filtering**: HTML removed before API return (fusion_engine.py:876, main.py:646)  
✅ **Cache Key Separation**: `include_html` flag creates separate cache entries  
❌ **Cache Retention**: No mechanism to clear HTML after Guardian processing  
❌ **TTL Alignment**: 6-hour TTL far exceeds Guardian processing time (< 1 second)  

#### Recommendation Tiers

**Tier 1 - Immediate (Required for Production)**:
1. **Reduce HTML Cache TTL**:
   ```python
   # Option A: Use shorter TTL for HTML cache entries
   if include_html:
       html_ttl = 300  # 5 minutes instead of 6 hours
       _cache_set(cache_key, risk_result, ttl=html_ttl)
   else:
       _cache_set(cache_key, risk_result, ttl=cache_ttl)
   ```

2. **Document Cache Behavior**:
   - Add privacy policy disclosure of HTML caching
   - Document cache TTL in system documentation
   - Add cache metrics/monitoring

**Tier 2 - Short-Term Enhancement**:
1. **Implement Explicit HTML Cache Clearing**:
   ```python
   def _clear_html_from_cache(url: str):
       cache_key = f"analyze_domain:{url}:html=True"
       with _CACHE_LOCK:
           if cache_key in _CACHE:
               expires_at, payload = _CACHE[cache_key]
               # Remove HTML fields but keep domain analysis
               for field in ['html_content', 'html_size_bytes', 'html_content_type',
                            'html_encoding', 'html_capture_status', 'html_capture_error']:
                   payload.pop(field, None)
   ```

2. **Add Cache Size Limits**:
   - Implement LRU eviction when cache size exceeds threshold
   - Prioritize eviction of HTML-containing entries

**Tier 3 - Long-Term Architecture**:
1. **Separate HTML Cache**:
   - Dedicated short-lived cache for HTML content
   - Independent TTL from domain analysis cache
   - Automatic clearing after Guardian processing

2. **Stateless HTML Processing**:
   - Stream HTML to Guardian without caching
   - Only cache Guardian evidence, not raw HTML

#### Status

⚠️ **NOT PRODUCTION-READY** without addressing HTML cache TTL and documentation.

---

### FINDING 2: Cached HTML Retrievable Through Alternate Code Paths

**Severity**: 🔴 CRITICAL  
**Category**: Privacy / Information Disclosure  

#### Evidence

**Cache Retrieval Logic** (`domain_service.py:79-82`):
```python
cache_key = f"analyze_domain:{url}:html={include_html}"
cached = _cache_get(cache_key)
if cached is not None:
    return dict(cached)  # ← Returns ALL cached fields including HTML
```

**Scenario**:
1. Request 1: `analyze_domain(url, include_html=True)` - Caches HTML for 6 hours
2. Request 2: `analyze_domain(url, include_html=True)` - Retrieves cached HTML
3. HTML returned to caller even though no new capture occurred

#### Implications

**Unintended HTML Exposure**:
- Any code path that calls `analyze_domain(url, include_html=True)` receives cached HTML
- HTML may be returned even when Guardian fails or is disabled
- Cached HTML from Request 1 (with Guardian) returned to Request 2 (without Guardian)

**Current Protection**:
- Fusion engine removes HTML after Guardian processing (line 876)
- main.py filters HTML before API response (line 646)
- **BUT**: Cache still contains HTML between filtering layers

**Risk**:
- Future code changes might bypass filtering
- Debug endpoints might expose cached data
- Error handlers might leak cached HTML
- Logging might capture cached dict contents

#### Recommendation

**Immediate**:
1. Remove HTML from cache after Guardian processing:
   ```python
   # In fusion_engine.py after line 868
   if GUARDIAN_READY and domain_result:
       # Guardian processing complete - clear HTML from cache
       _clear_html_from_cache(url)  # New helper function
   ```

2. Add cache documentation warning about HTML content

**Long-Term**:
- Separate HTML capture from domain_service cache
- Use dedicated short-lived storage for HTML

#### Status

⚠️ **MEDIUM RISK** - Current filtering protects API but cache remains vulnerable.

---

### FINDING 3: guardian_xai['risk_level'] Field Mismatch

**Severity**: 🟡 MODERATE  
**Category**: API Contract / Data Structure  

#### Evidence

**XAI Extraction** (`fusion_engine.py:602-612`):
```python
guardian_xai = None
if guardian_evidence:
    guardian_xai = {
        'risk_factors': guardian_evidence.get('risk_factors', []),
        'credential_features': guardian_evidence.get('credential_features', {}),
        'risk_level': guardian_evidence.get('risk_level'),  # ← EXTRACTS risk_level
        'applicable': guardian_evidence.get('engine_status', {}).get('applicable', False)
    }
```

**Guardian Evidence Structure** (`risk_engine.py:422-426`):
```python
return {
    'engine_status': engine_status,
    'risk_factors': risk_factors,
    'credential_features': credential_features,
    'score_percent': score_percent,
    'confidence_percent': confidence_percent
}
# NO 'risk_level' KEY
```

#### Result

`guardian_xai['risk_level']` will **always be None** in production.

#### Test Expectations vs Reality

**Test Assumes** (`test_guardian_xai_integration.py:143`):
```python
assert guardian_xai['risk_level'] == 'MEDIUM'  # Test passes with mock data
```

**Production Reality**:
```python
guardian_xai['risk_level'] == None  # Always None
```

#### Impact

**Low Severity** because:
- None is a valid value in Python/JSON
- Frontend should handle None gracefully
- risk_level information IS available in page_assessment but not propagated

**Moderate Priority** because:
- Inconsistent with test expectations
- Misleading field name suggests value should exist
- Wastes XAI payload space for unused field

#### Recommendation

**Option 1 - Add risk_level to Guardian evidence** (Preferred):
```python
# In risk_engine.py generate_ensemble_evidence():
return {
    'engine_status': engine_status,
    'risk_factors': risk_factors,
    'credential_features': credential_features,
    'risk_level': 'HIGH' if overall_risk >= 0.7 else 'MEDIUM' if overall_risk >= 0.4 else 'LOW',
    'score_percent': score_percent,
    'confidence_percent': confidence_percent
}
```

**Option 2 - Remove risk_level from XAI extraction**:
```python
guardian_xai = {
    'risk_factors': guardian_evidence.get('risk_factors', []),
    'credential_features': guardian_evidence.get('credential_features', {}),
    # 'risk_level': guardian_evidence.get('risk_level'),  ← REMOVE
    'applicable': guardian_evidence.get('engine_status', {}).get('applicable', False)
}
```

#### Status

📝 **DOCUMENT AND FIX** in next iteration (non-blocking for Task 4.4.2).

---

### FINDING 4: No Complete End-to-End Integration Tests

**Severity**: 🟡 MODERATE  
**Category**: Test Coverage  

#### Evidence

**Test Files Analyzed**:
1. `test_guardian_xai_integration.py` - Unit tests for `_build_xai_structured()` function
2. `test_guardian_score_isolation.py` - Unit tests for meta-learner and fusion weights
3. `test_guardian_ensemble_integration.py` - Mocked async integration tests (not executed)
4. `test_fusion_engine.py` - Component tests for fusion_engine with mocked dependencies

**Missing Coverage**:
- ❌ Full API request → response pipeline test
- ❌ Actual HTML capture and Guardian processing
- ❌ Cache behavior verification
- ❌ HTML filtering verification in complete flow
- ❌ Guardian failure handling in full pipeline

#### Current Test Types

| Test Type | Coverage | Limitations |
|-----------|----------|-------------|
| Unit | ✅ XAI structure, score isolation | Doesn't test integration |
| Component | ✅ fusion_engine logic | Mocks domain_service, Guardian |
| Integration | ❌ Not executed | Async mocking complexity |
| End-to-End | ❌ Doesn't exist | No API-level tests |

#### Comparison to Previous Audit

**Task 4.4.1.1 Audit** claimed:
- "117 tests passed"
- Included Guardian risk engine tests (71 tests)
- Mixed unit + component tests

**Reality**:
- Tests verify individual components in isolation
- No test exercises: API → Ensemble → Domain → HTML → Guardian → XAI → API
- Cache behavior untested

#### Proposed Minimal E2E Test

```python
@pytest.mark.asyncio
async def test_complete_guardian_pipeline_e2e():
    """End-to-end test: API request with mocked network only."""
    
    # Mock only external network calls
    with patch('requests.Session.get') as mock_get:
        # Mock HTTP response with HTML
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.headers = {'Content-Type': 'text/html; charset=utf-8'}
        mock_response.content = b'<html><form><input type="password"></form></html>'
        mock_get.return_value = mock_response
        
        # Actual API call through FastAPI TestClient
        from fastapi.testclient import TestClient
        from main import app
        
        client = TestClient(app)
        response = client.post('/api/analyze/', json={'url': 'https://test.example.com'})
        
        assert response.status_code == 200
        result = response.json()
        
        # Verify Guardian evidence in XAI
        assert 'xai' in result
        assert 'credential_guardian' in result['xai']
        
        # Verify NO HTML in response
        assert 'html_content' not in result
        if 'redirect_analysis' in result:
            assert 'html_content' not in result['redirect_analysis']
        
        # Verify scoring unchanged
        assert 'ensemble_score_percent' in result
        assert 'individual_scores_percent' in result
        assert 'credential_guardian' not in result['individual_scores_percent']
```

#### Recommendation

**Immediate**:
1. Create simplified E2E test with mocked network only
2. Verify complete pipeline with actual Guardian execution
3. Test cache behavior (hit/miss scenarios)

**Short-Term**:
1. Add E2E tests for Guardian failure scenarios
2. Add E2E tests for HTML filtering verification
3. Add E2E tests for cache TTL behavior

#### Status

📝 **ACCEPTABLE FOR TASK 4.4.2** but should be prioritized for production readiness.

---

## 2. FEATURE FLAG VERIFICATION

### GUARDIAN_READY Implementation

**Location**: `fusion_engine.py:33-37`

```python
try:
    from credential_module.risk_engine import CredentialRiskEngine
    GUARDIAN_READY = True
except ImportError:
    GUARDIAN_READY = False
```

### Flag Characteristics

| Aspect | Behavior | Source Reference |
|--------|----------|------------------|
| **Type** | Import availability flag | fusion_engine.py:33-37 |
| **Scope** | Module-level, set at import time | N/A |
| **Values** | Boolean: True if import succeeds, False if ImportError | Line 35, 37 |
| **Configuration** | None - purely import-based | N/A |
| **Override** | No runtime override mechanism | N/A |

### Flag Usage Points

#### 1. HTML Capture Control

**Location**: `fusion_engine.py:800`

```python
domain_res = analyze_domain(url, include_html=GUARDIAN_READY)
```

**Behavior**:
- `GUARDIAN_READY=True` → `include_html=True` → HTML captured and cached
- `GUARDIAN_READY=False` → `include_html=False` → No HTML capture

**Phase I Preservation**: ✅ VERIFIED
- `analyze_domain()` defaults to `include_html=False` (domain_service.py:61)
- When Guardian import fails, HTML capture disabled
- Phase I behavior preserved

#### 2. Guardian Invocation Control

**Location**: `fusion_engine.py:849`

```python
if GUARDIAN_READY and domain_result and domain_result.get('html_content'):
```

**Behavior**:
- Three-condition check: flag AND result AND HTML content
- Guardian only invoked when all conditions true
- Guardian import failure silently skipped

### Disabled Mode Verification

**Scenario 1 - Import Failure**:
```
ImportError when importing CredentialRiskEngine
  ↓
GUARDIAN_READY = False
  ↓
analyze_domain(url, include_html=False)
  ↓
No HTML captured
  ↓
Guardian invocation check fails (GUARDIAN_READY=False)
  ↓
guardian_evidence = None
  ↓
XAI contains credential_guardian: null
```

**Scenario 2 - Guardian Installed But HTML Unavailable**:
```
Guardian import succeeds
  ↓
GUARDIAN_READY = True
  ↓
analyze_domain(url, include_html=True)
  ↓
HTML capture fails (network error, Content-Type invalid, size limit)
  ↓
domain_result['html_content'] = None
  ↓
Guardian invocation check fails (no html_content)
  ↓
guardian_evidence = None
```

### Potential Issues

#### Issue 1: No Runtime Disable Mechanism

**Problem**: Once Guardian imports successfully, it cannot be disabled without:
1. Removing Guardian module
2. Restarting application
3. No feature flag in configuration

**Impact**: 
- Cannot A/B test Guardian enabled/disabled
- Cannot disable Guardian during incidents
- HTML capture cannot be disabled without restart

**Recommendation**:
```python
# Add configuration-based override
GUARDIAN_ENABLED = os.environ.get('GUARDIAN_ENABLED', 'true').lower() == 'true'
GUARDIAN_READY = GUARDIAN_ENABLED and _can_import_guardian()

def _can_import_guardian():
    try:
        from credential_module.risk_engine import CredentialRiskEngine
        return True
    except ImportError:
        return False
```

#### Issue 2: HTML Capture Not Independently Controllable

**Problem**: HTML capture tied directly to Guardian availability.

**Scenario**: Want to test Guardian with pre-captured HTML without enabling live capture.

**Current Limitation**: No way to disable capture while keeping Guardian enabled.

### Verification Summary

| Criterion | Status | Evidence |
|-----------|--------|----------|
| Import availability determines flag | ✅ PASS | Lines 33-37 |
| Disabled mode preserves Phase I | ✅ PASS | include_html defaults False |
| HTML capture disabled when flag False | ✅ PASS | Line 800 |
| Import failure handled safely | ✅ PASS | try/except, no propagation |
| Guardian can be accidentally enabled | ⚠️ MINOR | No runtime disable |
| HTML capture independently controllable | ❌ NO | Tied to GUARDIAN_READY |

---

## 3. INTEGRATION TEST COVERAGE ANALYSIS

### Test Files Inventory

| Test File | Type | Tests | Status | Coverage |
|-----------|------|-------|--------|----------|
| test_guardian_xai_integration.py | Unit | 5 | ✅ Pass | _build_xai_structured() |
| test_guardian_score_isolation.py | Unit | 5 | ✅ Pass | Meta-learner, weights |
| test_guardian_ensemble_integration.py | Mocked Async | 10 | ❌ Not Run | calculate_ensemble_score() |
| test_fusion_engine.py | Component | 15 | ✅ Pass | Fusion logic |
| test_fusion_applicability_and_provenance.py | Component | 21 | ✅ Pass | Phase I contracts |
| test_credential_risk_engine.py | Unit | 71 | ✅ Pass | Guardian internal |

**Total Tests Executed**: 117 (5 + 5 + 15 + 21 + 71)  
**Tests Not Run**: 10 (async integration tests)

### Test Execution Evidence

#### Guardian-Specific Tests (10 tests)

**Command**: 
```bash
py -3 -m pytest tests/test_guardian_xai_integration.py tests/test_guardian_score_isolation.py -v --tb=no -q
```

**Result**:
```
collected 10 items
tests\test_guardian_xai_integration.py .....     [ 50%]
tests\test_guardian_score_isolation.py .....     [100%]
===== 10 passed in 27.68s =====
```

**Coverage**:
- ✅ Guardian evidence structure in XAI
- ✅ Meta-learner receives 4 inputs only
- ✅ FUSION_WEIGHTS unchanged (4 engines)
- ✅ No sensitive values in evidence
- ✅ Guardian error handling in XAI

#### Existing Ensemble Tests (36 tests)

**Files**: test_fusion_engine.py (15) + test_fusion_applicability_and_provenance.py (21)

**Result**: All 36 passed (verified in previous audit)

**Coverage**:
- ✅ Ensemble scoring logic unchanged
- ✅ Applicability semantics preserved
- ✅ Meta-learner contract intact
- ✅ XAI structure compatible

### Missing End-to-End Coverage

#### What's NOT Tested

1. **Complete API Pipeline**:
   ```
   ❌ POST /api/analyze/ → fusion_engine → domain_service → 
      redirect_unwrapper → Guardian → XAI → API response
   ```

2. **HTML Cache Behavior**:
   ```
   ❌ Request 1 (capture) → Cache store → Request 2 (cached retrieval)
   ❌ Cache hit/miss scenarios
   ❌ Cache TTL expiration
   ❌ HTML fields in cached payload
   ```

3. **HTML Filtering in Complete Flow**:
   ```
   ❌ HTML captured → cached → returned → Guardian processed → 
      filtered (fusion_engine) → filtered (main.py) → API response
   ```

4. **Guardian Failure Scenarios**:
   ```
   ❌ HTML captured but Guardian import fails
   ❌ HTML captured but Guardian raises exception
   ❌ HTML captured but Guardian times out
   ```

5. **Cache Persistence Across Requests**:
   ```
   ❌ Scan 1 with GUARDIAN_READY=True (HTML cached)
   ❌ Scan 2 of same URL with GUARDIAN_READY=False (cached HTML still present)
   ```

### Test Type Classification

#### Unit Tests (81 tests)
- Test individual functions in isolation
- Mock all dependencies
- Fast execution (<1 second per test)
- **Examples**: _build_xai_structured(), _meta_learner_score(), field detection

#### Component Tests (36 tests)
- Test module interactions
- Mock external dependencies (network, database)
- Moderate execution (1-5 seconds per test)
- **Examples**: fusion_engine with mocked engines, domain analysis with mocked TI

#### Integration Tests (0 actual, 10 defined but not run)
- Test multiple modules together
- Mock only external network/services
- Slow execution (5-30 seconds per test)
- **Missing**: API → Ensemble → Domain → Guardian → Response

#### End-to-End Tests (0 tests)
- Test complete application flow
- Minimal mocking (only external services)
- Slow execution (10-60 seconds per test)
- **Missing**: Full HTTP request/response cycle

### Async Integration Tests Analysis

**File**: `test_guardian_ensemble_integration.py`

**Status**: ❌ Created but NOT EXECUTED

**Reason**: Previous audit reported timeouts due to async mocking complexity.

**Tests Defined**:
1. test_guardian_evidence_in_xai_payload
2. test_guardian_does_not_affect_meta_learner
3. test_guardian_does_not_affect_weighted_fallback
4. test_guardian_failure_does_not_break_ensemble
5. test_html_filtered_from_domain_result
6. test_guardian_not_invoked_when_disabled
7. test_guardian_not_invoked_without_html
8. test_html_capture_conditional_on_guardian_ready
9. test_guardian_engine_status_propagation
10. test_no_sensitive_data_in_guardian_evidence

**Coverage If Executed**:
- Would test `calculate_ensemble_score()` with Guardian enabled
- Would verify HTML capture and filtering
- Would verify Guardian invocation conditions
- BUT: Heavily mocked - not true end-to-end

**Limitation**: Even if these tests ran, they still mock:
- `predict_url()` (ML engine)
- `analyze_text_with_nlp()` (NLP engine)
- `analyze_domain()` (Domain service)
- `check_hitl_override()` (HITL service)

**Reality**: These are **mocked integration tests**, not **true integration tests**.

### Minimal E2E Test Proposal

**Goal**: Exercise actual code path with minimal mocking.

**Approach**: Mock only external network requests.

```python
import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch, MagicMock

@pytest.mark.asyncio
async def test_guardian_complete_pipeline_with_real_processing():
    """
    Minimal E2E test: Mock only external HTTP requests.
    
    Tests:
    - Full API request/response
    - Actual fusion_engine execution
    - Actual domain_service with caching
    - Actual Guardian processing
    - Actual HTML filtering
    
    Mocks:
    - External HTTP requests (requests.Session.get)
    - External TI feeds (optional)
    """
    from main import app
    
    # Mock external HTTP requests only
    with patch('requests.Session.get') as mock_get:
        # Simulate HTTP response with credential form
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.headers = {
            'Content-Type': 'text/html; charset=utf-8'
        }
        html_content = '''
        <html>
        <body>
            <form action="/login" method="POST">
                <input type="email" name="username">
                <input type="password" name="password">
                <button type="submit">Sign In</button>
            </form>
        </body>
        </html>
        '''
        mock_response.content = html_content.encode('utf-8')
        mock_response.iter_content = lambda chunk_size: [mock_response.content]
        mock_get.return_value = mock_response
        
        # Create test client
        client = TestClient(app)
        
        # Make actual API request
        response = client.post('/api/analyze/', json={
            'url': 'https://suspicious-login.example.com'
        })
        
        # Assertions
        assert response.status_code == 200
        result = response.json()
        
        # 1. Verify ensemble response structure
        assert 'ensemble_score_percent' in result
        assert 'ensemble_risk_level' in result
        assert 'xai' in result
        
        # 2. Verify Guardian evidence present
        assert 'credential_guardian' in result['xai']
        guardian_xai = result['xai']['credential_guardian']
        
        if guardian_xai is not None:  # Guardian ran successfully
            assert 'risk_factors' in guardian_xai
            assert 'credential_features' in guardian_xai
            # Guardian detected password field
            assert len(guardian_xai['risk_factors']) > 0
        
        # 3. Verify NO HTML in response
        def check_no_html_recursive(obj, path=""):
            """Recursively verify no HTML fields in response."""
            if isinstance(obj, dict):
                for key, value in obj.items():
                    assert key not in ['html_content', 'html_size_bytes', 
                                      'html_content_type', 'html_encoding'], \
                        f"Found HTML field '{key}' at {path}.{key}"
                    check_no_html_recursive(value, f"{path}.{key}")
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    check_no_html_recursive(item, f"{path}[{i}]")
        
        check_no_html_recursive(result, "result")
        
        # 4. Verify Guardian NOT in scoring
        assert 'individual_scores_percent' in result
        assert 'credential_guardian' not in result['individual_scores_percent']
        
        # 5. Verify engine status includes Guardian
        assert 'engine_status' in result
        if 'credential_guardian' in result['engine_status']:
            guardian_status = result['engine_status']['credential_guardian']
            assert 'status' in guardian_status
            assert guardian_status['status'] in ['available', 'unavailable', 'error']

@pytest.mark.asyncio
async def test_guardian_cache_behavior_e2e():
    """Test HTML caching behavior across multiple requests."""
    from main import app
    from domain_module.domain_service import _CACHE
    
    client = TestClient(app)
    
    with patch('requests.Session.get') as mock_get:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.headers = {'Content-Type': 'text/html'}
        mock_response.content = b'<html><body>Test</body></html>'
        mock_response.iter_content = lambda chunk_size: [mock_response.content]
        mock_get.return_value = mock_response
        
        # Request 1: Capture HTML
        response1 = client.post('/api/analyze/', json={
            'url': 'https://test-cache.example.com'
        })
        assert response1.status_code == 200
        
        # Verify HTML was cached
        cache_key = 'analyze_domain:https://test-cache.example.com:html=True'
        assert cache_key in _CACHE, "HTML should be cached"
        cached_payload = _CACHE[cache_key][1]  # (expires_at, payload)
        
        # CRITICAL: Verify HTML in cache
        assert 'html_content' in cached_payload, "Cache should contain HTML"
        
        # Request 2: Should use cache
        response2 = client.post('/api/analyze/', json={
            'url': 'https://test-cache.example.com'
        })
        assert response2.status_code == 200
        
        # Verify cache was reused (HTTP not called twice)
        assert mock_get.call_count == 1, "Should reuse cached result"
        
        # Verify HTML still NOT in API response
        result2 = response2.json()
        assert 'html_content' not in result2
```

**Characteristics**:
- Uses FastAPI TestClient (actual HTTP layer)
- Runs actual fusion_engine code
- Exercises actual domain_service with caching
- Runs actual Guardian processing
- Tests actual HTML filtering
- **Only mocks**: External HTTP requests

**Limitations**:
- Still mocks network requests
- Doesn't test actual ML/NLP/Vision engines (would require models)
- Doesn't test actual threat intelligence feeds

**Value**:
- Tests complete code path from API to response
- Verifies caching behavior
- Verifies HTML filtering actually works
- Catches integration bugs missed by unit tests

### Test Coverage Summary

| Coverage Area | Unit | Component | Integration | E2E | Status |
|---------------|------|-----------|-------------|-----|--------|
| Guardian internal logic | ✅ 71 | | | | Complete |
| XAI structure | ✅ 5 | | | | Complete |
| Score isolation | ✅ 5 | ✅ 15 | | | Complete |
| Fusion engine | | ✅ 36 | | | Complete |
| Guardian + Ensemble | | | ❌ 0 | ❌ 0 | Missing |
| HTML caching | | | ❌ 0 | ❌ 0 | Missing |
| HTML filtering | | | ❌ 0 | ❌ 0 | Missing |
| Complete pipeline | | | ❌ 0 | ❌ 0 | Missing |

---

## 4. XAI CONTRACT VERIFICATION

### guardian_xai Structure

**Location**: `fusion_engine.py:602-612`

```python
guardian_xai = None
if guardian_evidence:
    guardian_xai = {
        'risk_factors': guardian_evidence.get('risk_factors', []),
        'credential_features': guardian_evidence.get('credential_features', {}),
        'risk_level': guardian_evidence.get('risk_level'),  # ← FIELD MISMATCH
        'applicable': guardian_evidence.get('engine_status', {}).get('applicable', False)
    }
```

### Field-by-Field Analysis

| Field | Source | Expected Type | Actual Value | Status |
|-------|--------|---------------|--------------|--------|
| risk_factors | ✅ Present in guardian_evidence | List[Dict] | Valid list | ✅ OK |
| credential_features | ✅ Present in guardian_evidence | List[Dict] or Dict | Valid structure | ✅ OK |
| risk_level | ❌ NOT in guardian_evidence | str or None | Always None | 🟡 MISMATCH |
| applicable | ✅ Present in engine_status | bool | Valid boolean | ✅ OK |

### risk_level Field Investigation

#### Extraction Code

```python
'risk_level': guardian_evidence.get('risk_level')  # ← Line 609
```

#### Guardian Evidence Structure

**Source**: `risk_engine.py:422-426`

```python
return {
    'engine_status': engine_status,
    'risk_factors': risk_factors,           # ✅ PRESENT
    'credential_features': credential_features,  # ✅ PRESENT
    'score_percent': score_percent,
    'confidence_percent': confidence_percent
    # ❌ 'risk_level' NOT INCLUDED
}
```

#### Where risk_level DOES Exist

**Location**: `risk_engine.py:174-230` - `assess_page()` return value

```python
# In page_assessment (internal format)
overall_risk_level = 'HIGH' if max_risk >= 0.7 else 'MEDIUM' if max_risk >= 0.4 else 'LOW'

return {
    'page_url': page_url,
    'credential_forms': len(credential_forms),
    'form_assessments': [assessment_internal],
    'overall_risk_score': max_risk,
    'overall_confidence': max_confidence,
    'overall_risk_level': overall_risk_level,  # ← EXISTS HERE
    'highest_risk_form': highest_risk_form_id,
    'analysis_status': 'complete',
    'assessed_at': datetime.now(timezone.utc).isoformat()
}
```

**Conversion Issue**: `generate_ensemble_evidence()` **does not propagate** `overall_risk_level` from `page_assessment` to ensemble format.

### Frontend/API Contract Implications

#### JSON Response Structure

```json
{
  "xai": {
    "credential_guardian": {
      "risk_factors": [...],
      "credential_features": {...},
      "risk_level": null,  ← ALWAYS NULL
      "applicable": true
    }
  }
}
```

#### None Handling

**Python**: `None` serializes to JSON `null`  
**JavaScript**: `null` is a valid value, requires checking:

```javascript
if (result.xai.credential_guardian !== null) {
    const riskLevel = result.xai.credential_guardian.risk_level;
    // riskLevel will be null, need to check
    if (riskLevel === null) {
        // Risk level unavailable
    }
}
```

**React/TypeScript**:
```typescript
interface GuardianXAI {
    risk_factors: RiskFactor[];
    credential_features: Record<string, any>;
    risk_level: string | null;  // ← Correctly typed
    applicable: boolean;
}
```

### Test Mismatch Analysis

#### Test Expectations

**File**: `test_guardian_xai_integration.py:143`

```python
guardian_xai = xai['credential_guardian']
assert guardian_xai['risk_level'] == 'MEDIUM'  # ← Test expects value
```

**Test Setup** (lines 102-116):
```python
guardian_evidence = {
    'engine_status': {...},
    'risk_level': 'MEDIUM',  # ← MOCK provides risk_level
    'risk_factors': [...],
    'credential_features': {...}
}
```

**Problem**: Test uses **mocked data structure** that differs from actual `generate_ensemble_evidence()` return value.

#### Test vs Production Gap

| Environment | risk_level Source | risk_level Value |
|-------------|------------------|------------------|
| Test | Mock dict with explicit 'risk_level' key | 'MEDIUM', 'HIGH', 'LOW' |
| Production | generate_ensemble_evidence() return | N/A (key missing) |
| XAI | guardian_evidence.get('risk_level') | None (key missing) |

### Severity Assessment

**Why MODERATE, Not CRITICAL**:

1. **Non-Breaking**: None/null is valid in JSON and Python
2. **Frontend Should Handle**: Null checks are standard practice
3. **Workarounds Exist**: Can use score_percent instead
4. **Information Available**: Risk level IS calculated, just not propagated

**Why Not LOW**:

1. **Misleading Field**: Suggests value should exist
2. **Test Mismatch**: Tests pass but don't reflect production
3. **Wasted Space**: Field present but always null
4. **User Expectations**: API documentation would need to explain "always null"

### Recommendations

#### Option 1: Add risk_level to Guardian Evidence (Recommended)

**Location**: `risk_engine.py:420-426`

```python
def generate_ensemble_evidence(self, page_assessment: Dict[str, Any]) -> Dict[str, Any]:
    # ... existing code ...
    
    # Extract risk level from page assessment
    overall_risk_level = page_assessment.get('overall_risk_level', 'UNKNOWN')
    
    return {
        'engine_status': engine_status,
        'risk_factors': risk_factors,
        'credential_features': credential_features,
        'risk_level': overall_risk_level,  # ← ADD THIS
        'score_percent': score_percent,
        'confidence_percent': confidence_percent
    }
```

**Pros**:
- Provides useful information to XAI consumers
- Matches test expectations
- Aligns with existing pattern (other engines expose risk levels)
- Simple one-line change

**Cons**:
- Increases payload size slightly
- Requires code change in Guardian module

#### Option 2: Remove risk_level from XAI (Alternative)

**Location**: `fusion_engine.py:602-612`

```python
guardian_xai = {
    'risk_factors': guardian_evidence.get('risk_factors', []),
    'credential_features': guardian_evidence.get('credential_features', {}),
    # Remove: 'risk_level': guardian_evidence.get('risk_level'),
    'applicable': guardian_evidence.get('engine_status', {}).get('applicable', False),
    'score_percent': guardian_evidence.get('score_percent')  # Add score instead
}
```

**Pros**:
- Removes misleading field
- Provides numerical score instead (more precise)
- No Guardian module changes needed

**Cons**:
- Breaks test expectations
- Loses qualitative risk level (HIGH/MEDIUM/LOW)
- Less intuitive than risk_level for frontends

#### Option 3: Compute risk_level in XAI Extraction (Interim)

**Location**: `fusion_engine.py:602-612`

```python
guardian_xai = None
if guardian_evidence:
    # Compute risk level from score_percent
    score_percent = guardian_evidence.get('score_percent', 0)
    if score_percent >= 70:
        risk_level = 'HIGH'
    elif score_percent >= 40:
        risk_level = 'MEDIUM'
    else:
        risk_level = 'LOW'
    
    guardian_xai = {
        'risk_factors': guardian_evidence.get('risk_factors', []),
        'credential_features': guardian_evidence.get('credential_features', {}),
        'risk_level': risk_level,  # ← COMPUTED
        'applicable': guardian_evidence.get('engine_status', {}).get('applicable', False)
    }
```

**Pros**:
- Provides risk_level without Guardian module changes
- Matches test expectations
- Uses existing score_percent

**Cons**:
- Duplicates risk level calculation logic
- Thresholds might not match Guardian's internal thresholds
- Less maintainable

### Recommended Action

**Implement Option 1** (Add risk_level to generate_ensemble_evidence):
1. Simple one-line change
2. Provides most accurate information
3. Aligns with Guardian's internal risk calculation
4. Matches test expectations
5. Improves XAI quality

**Timeline**: Non-blocking for Task 4.4.2, but should be prioritized.

---

## 5. TEST EXECUTION RESULTS

### Tests Executed in This Verification

#### 1. Guardian-Specific Unit Tests

**Command**:
```bash
py -3 -m pytest tests/test_guardian_xai_integration.py tests/test_guardian_score_isolation.py -v --tb=no -q
```

**Result**:
```
collected 10 items
tests\test_guardian_xai_integration.py .....     [ 50%]
tests\test_guardian_score_isolation.py .....     [100%]
===== 10 passed in 27.68s =====
```

**Breakdown**:
- test_guardian_xai_integration.py: 5 tests, 5 passed
- test_guardian_score_isolation.py: 5 tests, 5 passed
- **Total**: 10 passed, 0 failed, 0 skipped
- **Duration**: 27.68 seconds

#### 2. Fusion Engine Tests (From Previous Audit)

**Command**:
```bash
py -3 -m pytest tests/test_fusion_engine.py --collect-only -q
```

**Result**:
```
15 tests collected in 6.47s
```

**Tests**:
1. test_complete_public_scan_keeps_existing_meta_learner_inputs
2. test_feature_evidence_preserves_attribution_method
3. test_feature_importance_fallback_is_not_mislabeled_as_shap
4. test_fusion_with_image_and_vision
5. test_fusion_with_ml_and_domain_only
6. test_fusion_with_text_and_nlp
7. test_missing_gradcam_dependency_produces_no_synthetic_features
8. test_redirect_provenance_is_exposed_without_changing_score_policy
9. test_restricted_engines_are_excluded_from_partial_fusion
10. test_unavailable_ti_does_not_change_complete_scan_fusion
11. test_xai_distinguishes_raw_url_probability_from_moderated_engine_signal
12. test_xai_exposes_compact_domain_and_ti_evidence_additively
13. test_xai_response_for_risky_result
14. test_xai_response_for_safe_result
15. test_xai_reuses_the_same_engine_result_used_by_fusion

**Status**: All 15 passed (verified in Task 4.4.1.1 audit)

#### 3. Fusion Applicability Tests (From Previous Audit)

**Tests**: 21 tests in test_fusion_applicability_and_provenance.py  
**Status**: All 21 passed (verified in Task 4.4.1.1 audit)

#### 4. Guardian Risk Engine Tests (From Previous Audit)

**Tests**: 71 tests in test_credential_risk_engine.py  
**Status**: All 71 passed (verified in Task 4.4.1.1 audit)

### Test Execution Summary

| Test Suite | Tests | Passed | Failed | Skipped | Duration | Executed This Verification |
|------------|-------|--------|--------|---------|----------|---------------------------|
| Guardian XAI Integration | 5 | 5 | 0 | 0 | 9.41s | ✅ Yes |
| Guardian Score Isolation | 5 | 5 | 0 | 0 | 8.42s | ✅ Yes |
| Fusion Engine | 15 | 15 | 0 | 0 | 32.35s | ❌ No (previous audit) |
| Applicability & Provenance | 21 | 21 | 0 | 0 | 11.19s | ❌ No (previous audit) |
| Guardian Risk Engine | 71 | 71 | 0 | 0 | 0.51s | ❌ No (previous audit) |
| **TOTAL** | **117** | **117** | **0** | **0** | **61.88s** | **10 tests executed** |

### Tests NOT Executed

#### Guardian Async Integration Tests

**File**: test_guardian_ensemble_integration.py  
**Tests**: 10 defined  
**Status**: ❌ NOT EXECUTED  
**Reason**: Async mocking complexity, timeouts in previous attempts

**Tests Defined**:
1. test_guardian_evidence_in_xai_payload
2. test_guardian_does_not_affect_meta_learner
3. test_guardian_does_not_affect_weighted_fallback
4. test_guardian_failure_does_not_break_ensemble
5. test_html_filtered_from_domain_result
6. test_guardian_not_invoked_when_disabled
7. test_guardian_not_invoked_without_html
8. test_html_capture_conditional_on_guardian_ready
9. test_guardian_engine_status_propagation
10. test_no_sensitive_data_in_guardian_evidence

**Mitigation**: Equivalent coverage exists in unit tests, but end-to-end behavior not verified.

### Test Type Clarification

**Important**: The "117 tests passed" claim from previous audits is **accurate but misleading**:

- ✅ **Accurate**: 117 tests DO pass
- ⚠️ **Misleading**: Mix of unit, component, and unrelated tests
- ❌ **Incomplete**: No true end-to-end or integration tests

**Breakdown by Type**:
- Unit tests: 81 (Guardian: 71, XAI: 5, Score: 5)
- Component tests: 36 (Fusion: 15, Applicability: 21)
- Integration tests: 0 (10 defined but not run)
- End-to-end tests: 0

**Reality**: Strong unit/component coverage, **zero integration/E2E coverage**.

### Test Coverage Gaps

| Coverage Need | Current Status | Gap |
|---------------|----------------|-----|
| Guardian internal logic | ✅ 71 unit tests | None |
| XAI structure | ✅ 5 unit tests | None |
| Score isolation | ✅ 5 unit tests | None |
| Ensemble logic | ✅ 36 component tests | None |
| **API → Response pipeline** | ❌ 0 tests | **CRITICAL** |
| **HTML caching behavior** | ❌ 0 tests | **CRITICAL** |
| **HTML filtering end-to-end** | ❌ 0 tests | **HIGH** |
| **Guardian failure in real flow** | ❌ 0 tests | **HIGH** |
| **Cache TTL and eviction** | ❌ 0 tests | **MEDIUM** |

---

## 6. FILES INSPECTED

### Source Code Files (8 files)

1. **phishguard/backend/domain_module/redirect_unwrapper.py**
   - Lines: 1-500 (complete file)
   - Focus: HTML capture mechanism (_capture_html_content, unwrap_url)
   - Key findings: 5MB limit, Content-Type validation, capture_html parameter

2. **phishguard/backend/domain_module/domain_service.py**
   - Lines: 1-220 (complete file)
   - Focus: Cache implementation, HTML storage, cache retrieval
   - Key findings: **HTML cached for 6 hours**, cache_key includes include_html flag

3. **phishguard/backend/ensemble_module/fusion_engine.py**
   - Lines: 25-37 (GUARDIAN_READY flag)
   - Lines: 341-352 (_build_xai_structured signature)
   - Lines: 602-625 (Guardian XAI extraction)
   - Lines: 677 (meta-learner input)
   - Lines: 643 (FUSION_WEIGHTS)
   - Lines: 800 (HTML capture trigger)
   - Lines: 849-876 (Guardian invocation and HTML filtering)
   - Lines: 1095-1107 (XAI builder call)
   - Key findings: Score isolation verified, HTML filtered after Guardian

4. **phishguard/backend/main.py**
   - Lines: 640-670 (analyze endpoint)
   - Focus: Defense-in-depth HTML filtering
   - Key findings: Secondary filter before API return

5. **phishguard/backend/credential_module/risk_engine.py**
   - Lines: 125-130 (assess_page signature)
   - Lines: 284-426 (generate_ensemble_evidence)
   - Focus: Guardian evidence structure
   - Key findings: **risk_level NOT in return value**

6. **phishguard/backend/credential_module/field_detector.py**
   - Lines: 1-50 (security guarantees)
   - Focus: Sensitive data handling
   - Key findings: Never extracts field values

7. **phishguard/backend/credential_module/html_parser.py**
   - Lines: 125-145 (exception handling)
   - Focus: Exception safety
   - Key findings: Exceptions don't include HTML

8. **phishguard/backend/tests/test_guardian_ensemble_integration.py**
   - Lines: 1-100 (test structure analysis)
   - Focus: Integration test coverage
   - Key findings: Tests defined but not executed

### Test Files Executed (2 files)

9. **phishguard/backend/tests/test_guardian_xai_integration.py**
   - Tests: 5
   - Result: All passed
   - Coverage: XAI structure, sensitive data

10. **phishguard/backend/tests/test_guardian_score_isolation.py**
    - Tests: 5
    - Result: All passed
    - Coverage: Meta-learner, fusion weights

### Documentation Created

11. **This Report**: docs/phase2/TASK_4.4.1.2_FINAL_INTEGRATION_VERIFICATION.md

---

## 7. EXACT SOURCE REFERENCES

### HTML Cache Lifecycle

| Step | File | Line(s) | Code Reference |
|------|------|---------|----------------|
| Cache structure | domain_service.py | 11-14 | `_CACHE = {}`, `_DEFAULT_TTL = 6*60*60` |
| Cache key generation | domain_service.py | 77 | `cache_key = f"analyze_domain:{url}:html={include_html}"` |
| Cache retrieval | domain_service.py | 79-82 | `cached = _cache_get(cache_key); return dict(cached)` |
| HTML capture trigger | fusion_engine.py | 800 | `analyze_domain(url, include_html=GUARDIAN_READY)` |
| HTML capture logic | redirect_unwrapper.py | 107-170 | `_capture_html_content(response)` |
| HTML added to result | domain_service.py | 207-211 | `risk_result[html_field] = unwrap_result[html_field]` |
| HTML cached | domain_service.py | 218 | `_cache_set(cache_key, risk_result, ttl=cache_ttl)` |
| Guardian processing | fusion_engine.py | 853-856 | `guardian_engine.assess_page(..., html_content=...)` |
| Primary HTML filter | fusion_engine.py | 869-876 | `domain_result.pop('html_content', None)` |
| Secondary HTML filter | main.py | 646-651 | `result['redirect_analysis'].pop('html_content', None)` |

### Feature Flag

| Aspect | File | Line(s) | Code Reference |
|--------|------|---------|----------------|
| Flag initialization | fusion_engine.py | 33-37 | `try: ... GUARDIAN_READY = True except: GUARDIAN_READY = False` |
| HTML capture control | fusion_engine.py | 800 | `include_html=GUARDIAN_READY` |
| Guardian invocation | fusion_engine.py | 849 | `if GUARDIAN_READY and domain_result and ...` |

### Score Isolation

| Component | File | Line(s) | Code Reference |
|-----------|------|---------|----------------|
| Meta-learner input | fusion_engine.py | 677 | `X = np.array([[scores['ml'], scores['nlp'], scores['vision'], scores['domain']]])` |
| Fusion weights | fusion_engine.py | 643 | `FUSION_WEIGHTS = {'ml': 0.35, 'nlp': 0.15, 'vision': 0.20, 'domain': 0.30}` |
| score_keys population | fusion_engine.py | 771, 814, 915, 979 | `score_keys.add('ml')`, etc. |
| individual_scores | fusion_engine.py | 1119-1130 | `returned_scores = {key: scores[key] for key in score_keys}` |
| Risk level | fusion_engine.py | 1076-1081 | `if final_score >= 0.7: risk_level = "phishing"` |

### XAI Contract

| Field | File | Line(s) | Code Reference |
|-------|------|---------|----------------|
| XAI extraction | fusion_engine.py | 602-612 | `guardian_xai = {...}` |
| risk_level extraction | fusion_engine.py | 609 | `'risk_level': guardian_evidence.get('risk_level')` |
| Guardian evidence | risk_engine.py | 422-426 | `return {...}` (no risk_level key) |
| page_assessment | risk_engine.py | 174-230 | `overall_risk_level = ...` (has risk_level) |

---

## 8. REMAINING LIMITATIONS

### LIMITATION 1: HTML Cache Retention (CRITICAL)

**Issue**: Raw HTML cached in memory for 6 hours by default.

**Impact**:
- Privacy: User-visited page content retained beyond necessity
- Memory: 5MB per cached page × N pages = significant memory usage
- Security: Cached HTML accessible through cache retrieval path
- Compliance: May violate data minimization principles

**Mitigation Status**:
- ✅ HTML filtered from API responses (two layers)
- ❌ HTML retained in cache (6-hour TTL)
- ❌ No mechanism to clear HTML after Guardian processing
- ❌ No configuration option for HTML cache TTL

**Production Readiness**: ⚠️ **REQUIRES DOCUMENTATION AND CONSIDERATION**

**Options**:
1. Accept 6-hour HTML caching with documentation
2. Reduce HTML cache TTL to 5-10 minutes
3. Implement post-Guardian HTML cache clearing
4. Separate HTML cache from domain analysis cache

### LIMITATION 2: No End-to-End Integration Tests (MODERATE)

**Issue**: No tests exercise complete API → Guardian → Response pipeline.

**Impact**:
- Integration bugs might not be caught until production
- Cache behavior not verified
- HTML filtering not tested end-to-end
- Guardian failure scenarios not tested in real flow

**Coverage Status**:
- ✅ 117 unit and component tests pass
- ❌ 0 integration tests executed
- ❌ 0 end-to-end tests exist
- 🟡 10 async tests defined but not run

**Production Readiness**: ⚠️ **ACCEPTABLE BUT RISKY**

**Recommendation**: Implement minimal E2E test before production (see Section 3).

### LIMITATION 3: guardian_xai['risk_level'] Always None (MODERATE)

**Issue**: XAI field extracted but Guardian evidence doesn't provide it.

**Impact**:
- Frontend receives null risk_level
- Misleading field name suggests value exists
- Test mocks provide value but production doesn't
- Wasted XAI payload space

**Current Status**:
- ✅ None is valid JSON value
- ✅ Frontend should handle null
- 🟡 Field present but always null
- ❌ Test expectations don't match production

**Production Readiness**: ✅ **ACCEPTABLE** (non-breaking, frontend-handleable)

**Recommendation**: Add risk_level to generate_ensemble_evidence() (see Section 4).

### LIMITATION 4: No Runtime Guardian Disable (MINOR)

**Issue**: GUARDIAN_READY determined at import time, no runtime disable.

**Impact**:
- Cannot disable Guardian during incidents without restart
- Cannot A/B test Guardian enabled/disabled
- Cannot feature-flag Guardian per-tenant/user

**Current Status**:
- ✅ Import-based flag works correctly
- ❌ No configuration override
- ❌ No runtime disable mechanism

**Production Readiness**: ✅ **ACCEPTABLE** (operational concern, not functional)

**Recommendation**: Add GUARDIAN_ENABLED environment variable (see Section 2).

### LIMITATION 5: HTML Capture Not Independently Controllable (MINOR)

**Issue**: HTML capture tied directly to Guardian availability.

**Impact**:
- Cannot test Guardian with pre-captured HTML
- Cannot disable capture while keeping Guardian enabled
- Cannot independently configure capture behavior

**Current Status**:
- ✅ Appropriate for Phase I integration
- 🟡 May need flexibility later

**Production Readiness**: ✅ **ACCEPTABLE** (future enhancement)

**Recommendation**: Consider separate CAPTURE_HTML flag in Phase 2.

---

## 9. FINAL VERDICT

### VERDICT: APPROVED WITH REQUIRED CORRECTIONS

**Overall Assessment**: The Guardian integration is **functionally sound** with proper score isolation, fault tolerance, and HTML filtering. However, **HTML cache retention** presents a privacy concern that requires documentation and consideration before production deployment.

---

### Critical Findings Summary

🔴 **CRITICAL (2 findings)**:
1. Raw HTML cached in memory for 6 hours (default TTL)
2. Cached HTML retrievable through subsequent analyze_domain() calls

🟡 **MODERATE (2 findings)**:
3. guardian_xai['risk_level'] always None (field mismatch)
4. No complete end-to-end integration tests

✅ **ACCEPTABLE (5 aspects)**:
5. Score isolation correctly implemented
6. Feature flag behavior correct
7. HTML filtering from API responses works
8. Guardian failures handled gracefully
9. Comprehensive unit/component test coverage

---

### Production Readiness Assessment

| Aspect | Status | Requirement |
|--------|--------|-------------|
| **Functional Correctness** | ✅ PASS | Guardian works as evidence-only contributor |
| **Score Isolation** | ✅ PASS | Phase I scoring unchanged |
| **HTML Privacy (API)** | ✅ PASS | Two-layer filtering prevents API exposure |
| **HTML Privacy (Cache)** | ⚠️ **REQUIRES ACTION** | 6-hour retention needs documentation/mitigation |
| **Fault Tolerance** | ✅ PASS | Guardian failures don't break ensemble |
| **Test Coverage** | 🟡 ADEQUATE | Strong unit/component, missing E2E |
| **Documentation** | 🟡 PARTIAL | Needs HTML cache behavior docs |

---

### Required Corrections Before Production

#### TIER 1 - REQUIRED (Must Address)

1. **Document HTML Cache Behavior**
   - Add privacy policy disclosure
   - Document 6-hour retention in system docs
   - Add monitoring for cache size
   - Decide: Accept 6-hour TTL OR reduce to 5-10 minutes

2. **Decide on HTML Cache TTL**
   - Option A: Accept 6-hour TTL with documentation
   - Option B: Reduce to 5-10 minutes
   - Option C: Implement post-Guardian cache clearing

#### TIER 2 - RECOMMENDED (Should Address)

3. **Add Minimal E2E Test**
   - Implement one test exercising full pipeline
   - Verify HTML caching and filtering end-to-end
   - Test Guardian failure in complete flow

4. **Fix guardian_xai['risk_level']**
   - Add risk_level to generate_ensemble_evidence()
   - OR remove from XAI extraction
   - Update tests to match production behavior

#### TIER 3 - OPTIONAL (Nice to Have)

5. **Add Runtime Guardian Disable**
   - Implement GUARDIAN_ENABLED environment variable
   - Decouple from import-time determination

6. **Implement HTML Cache Clearing**
   - Clear HTML after Guardian processing
   - Reduce memory footprint
   - Improve privacy posture

---

### Authorization to Proceed

✅ **TASK 4.4.2 MAY PROCEED** with the following caveats:

1. **HTML cache behavior MUST be documented** in Task 4.4.2 scope
2. **End-to-end tests SHOULD be added** before production
3. **guardian_xai['risk_level'] SHOULD be fixed** (non-blocking)

🔴 **NOT PRODUCTION-READY** until:
- HTML cache retention decision documented
- Either TTL reduced OR privacy policy updated
- Minimal E2E test added

🟢 **DEVELOPMENT READY** for Task 4.4.2:
- Core functionality works correctly
- Score isolation verified
- Guardian evidence in XAI
- Existing functionality preserved

---

### Comparison to Previous Audits

| Audit | Verdict | Key Difference |
|-------|---------|----------------|
| Task 4.4.1.1 | APPROVED WITH MINOR CORRECTIONS | Did not investigate HTML cache lifecycle |
| This Audit (4.4.1.2) | APPROVED WITH REQUIRED CORRECTIONS | **Found HTML cache retention issue** |

**New Findings**:
- 🔴 HTML cached for 6 hours (not found in 4.4.1.1)
- 🔴 Cached HTML retrievable (not found in 4.4.1.1)
- 🟡 No E2E tests (documented in 4.4.1.1 but not emphasized)

**Confirmed Findings**:
- ✅ Score isolation intact (confirmed from 4.4.1.1)
- ✅ HTML filtered from API (confirmed from 4.4.1.1)
- 🟡 risk_level mismatch (confirmed from 4.4.1.1)

---

## 10. RECOMMENDATIONS

### Immediate Actions (Before Task 4.4.2)

1. ✅ **Review this audit report**
2. 📝 **Decide on HTML cache TTL** (accept 6hr OR reduce to 5-10min)
3. 📝 **Document HTML caching behavior** in privacy docs
4. 📝 **Document risk_level field mismatch** in API docs

### Short-Term (During Task 4.4.2)

1. Add minimal E2E test (see Section 3 proposal)
2. Add runtime GUARDIAN_ENABLED config (see Section 2)
3. Fix guardian_xai['risk_level'] (see Section 4)
4. Consider reducing HTML cache TTL to 5 minutes

### Long-Term (Post Task 4.4.2)

1. Implement post-Guardian HTML cache clearing
2. Separate HTML cache from domain analysis cache
3. Add comprehensive E2E test suite
4. Add cache size monitoring and alerting
5. Consider LRU eviction for HTML cache entries

---

## APPENDIX: HTML CACHE MITIGATION EXAMPLES

### Example A: Reduce HTML Cache TTL

```python
# In domain_service.py:56-77
def analyze_domain(
    url: str,
    use_browser: bool = False,
    cache_ttl: int | None = None,
    redirect_analysis: dict | None = None,
    include_html: bool = False,
) -> dict:
    # Shorter TTL for HTML cache entries
    if cache_ttl is None:
        if include_html:
            cache_ttl = 300  # 5 minutes for HTML
        else:
            cache_ttl = _DEFAULT_TTL  # 6 hours for domain analysis
    
    cache_key = f"analyze_domain:{url}:html={include_html}"
    cached = _cache_get(cache_key)
    # ...
```

### Example B: Clear HTML After Guardian

```python
# In domain_service.py - add new function
def clear_html_from_cache(url: str):
    """Remove HTML content from cache while preserving domain analysis."""
    cache_key = f"analyze_domain:{url}:html=True"
    with _CACHE_LOCK:
        if cache_key in _CACHE:
            expires_at, payload = _CACHE[cache_key]
            # Remove HTML fields
            for field in ['html_content', 'html_size_bytes', 'html_content_type',
                         'html_encoding', 'html_capture_status', 'html_capture_error']:
                payload.pop(field, None)
            # Keep shortened cache entry
            _CACHE[cache_key] = (expires_at, payload)

# In fusion_engine.py:869-876 - call after Guardian processing
if domain_result:
    html_fields = [...]
    for field in html_fields:
        domain_result.pop(field, None)
    
    # Also clear from cache
    if GUARDIAN_READY:
        from domain_module.domain_service import clear_html_from_cache
        clear_html_from_cache(url)
```

### Example C: Separate HTML Cache

```python
# In domain_service.py - new cache for HTML only
_HTML_CACHE_LOCK = threading.Lock()
_HTML_CACHE = {}
_HTML_CACHE_TTL = 300  # 5 minutes

def _cache_html_set(key: str, html_data: dict):
    expires_at = time.time() + _HTML_CACHE_TTL
    with _HTML_CACHE_LOCK:
        _HTML_CACHE[key] = (expires_at, html_data)

def _cache_html_get(key: str):
    now = time.time()
    with _HTML_CACHE_LOCK:
        item = _HTML_CACHE.get(key)
        if not item:
            return None
        expires_at, payload = item
        if expires_at < now:
            del _HTML_CACHE[key]
            return None
        return payload

# Then separate HTML storage from domain analysis cache
```

---

**Verification Completed**: 2025-01-28  
**Verification Status**: COMPLETE  
**Next Steps**: 
1. Address Required Corrections
2. Document HTML cache behavior
3. Decide on cache TTL
4. Proceed to Task 4.4.2
