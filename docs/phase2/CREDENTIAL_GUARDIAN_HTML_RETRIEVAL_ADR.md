# Architecture Decision Record: Credential Guardian HTML Retrieval

**Status:** Proposed  
**Date:** 2025-01-XX  
**Decision Makers:** PhishGuard Phase II Team  
**Stakeholders:** Security, Backend, Frontend, QA

---

## Context and Problem Statement

The **Credential Submission Guardian** (Task 4) requires HTML content to extract and analyze credential submission forms. However, the existing ensemble pipeline (`/api/analyze-ensemble/`) receives only a **URL** and does not currently expose HTML content to integrated modules.

**Current Architecture Gap:**
- Ensemble entry point: `/api/analyze-ensemble/` receives `url` (string)
- Domain service: `analyze_domain(url)` performs redirect resolution and domain intelligence
- Screenshot pipeline: `capture_screenshot(url)` captures visual representation
- **Neither returns HTML content**

**Credential Guardian Requirements:**
- `extract_forms(html: str) -> list[dict]` (html_parser.py:145)
- `analyze_form_fields(form: dict) -> dict` (field_detector.py:467)
- `analyze_form_destination(form: dict, page_url: str) -> dict` (url_analyzer.py:607)

All three Guardian functions require HTML as input, but the ensemble integration point does not provide it.

---

## Investigation Summary

### STEP 1: Existing HTML Retrieval Functionality

#### ✅ FOUND: `redirect_unwrapper.py` — Partial HTML Capability

**File:** `phishguard/backend/domain_module/redirect_unwrapper.py`

**Function:** `unwrap_url(url: str, max_redirects: int = 5, timeout: int = 5, use_browser: bool = False, total_timeout: float | None = None) -> dict`

**What it does:**
- Performs HTTP GET with `requests.Session()`
- Follows HTTP redirects (301, 302, 303, 307, 308) manually
- Reads **partial HTML response** (first 4096 bytes) to detect meta-refresh redirects
- Uses `stream=True` for efficient response handling
- **Closes response immediately** after reading prefix

**Security Controls:**
- ✅ SSRF protection via `validate_url_for_fetch(url)` (lines 32-63)
- ✅ Blocked IP ranges: 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16
- ✅ Cloud metadata IP blocked: 169.254.169.254
- ✅ Per-request timeout (default: 5 seconds)
- ✅ Total resolution timeout (default: 30 seconds)
- ✅ Redirect limit enforcement (default: 5 redirects)
- ✅ Redirect SSRF validation (each redirect target is re-validated)
- ⚠️ **PARTIAL**: Response size limit (only for meta-refresh detection: 4096 bytes)
- ❌ **NO**: Full HTML size limit enforcement
- ❌ **NO**: Content-Type validation
- ❌ **NO**: HTML sanitization

**What it returns:**
```python
{
    "original_url": str,
    "final_url": str,
    "redirect_chain": list[dict],
    "num_redirects": int,
    "loop_detected": bool,
    "suspicious_redirects": bool,
    "errors": list[str],
    "resolution_state": str,  # "completed" | "blocked" | "failed" | "loop" | "limit_exceeded"
    "blocked_reason": str | None,
}
```

**HTML Content:** ❌ **NOT RETURNED** — Response is closed after reading first 4096 bytes

**Redirect Handling:**
- ✅ Follows redirects manually (not using `allow_redirects=True`)
- ✅ Each redirect is SSRF-validated before following
- ✅ Detects meta-refresh redirects via partial HTML parsing
- ✅ Supports protocol-relative URLs (`//example.com/path`)

**Assessment:** **CANNOT BE REUSED AS-IS** for full HTML retrieval. Designed for redirect resolution only, not content retrieval.

---

#### ✅ FOUND: `domain_service.py` — URL Analysis Orchestrator

**File:** `phishguard/backend/domain_module/domain_service.py`

**Function:** `analyze_domain(url: str, use_browser: bool = False, cache_ttl: int | None = None, redirect_analysis: dict | None = None) -> dict`

**What it does:**
- Calls `unwrap_url()` for redirect resolution
- Calls `get_domain_metadata()` for WHOIS/DNS/SSL data
- Calls `check_url_against_feeds()` for threat intelligence
- Combines all signals into domain risk score

**What it returns:**
```python
{
    "status": str,  # "available" | "restricted" | "unavailable"
    "domain_score": float | None,
    "domain_risk_level": str,
    "domain_signals": list[str],
    "metadata": dict,
    "ti_status": dict,
    "ti_details": dict | None,
    "redirect_chain": list[dict],
    "original_url": str,
    "final_url": str,
    "redirect_analysis": dict,
    "warnings": list[str],
}
```

**HTML Content:** ❌ **NOT RETURNED**

**Integration Point:** Called by `fusion_engine.calculate_ensemble_score()` at line 779

**Assessment:** **BEST INTEGRATION POINT** for HTML retrieval extension. Already orchestrates network operations and has SSRF protection.

---

#### ✅ FOUND: `screenshot_pipeline.py` — Visual Capture Module

**File:** `phishguard/backend/vision_module/screenshot_pipeline.py`

**Function:** `capture_screenshot(url: str, timeout: int = 10) -> dict`

**What it does:**
- Validates URL with `validate_url_for_fetch()`
- Uses external screenshot API (`thum.io`) when `SCREENSHOT_ENABLED=1`
- Returns placeholder image when disabled

**What it returns:**
```python
{
    'original_url': str,
    'final_url': str,
    'image_bytes': bytes,  # JPEG
    'width': int,
    'height': int,
    'phash': str,  # Average hash
    'thumb': bytes,  # Thumbnail JPEG
    'elapsed': float,
    'is_real_screenshot': bool,
}
```

**HTML Content:** ❌ **NOT RETURNED**

**Assessment:** **NOT SUITABLE** for HTML retrieval. Focused on visual representation only.

---

#### ⚠️ FOUND: `ti_integration.py` — Threat Intelligence (HTTP GET only)

**File:** `phishguard/backend/domain_module/ti_integration.py`

**Functions:**
- `fetch_openphish_feed(timeout: int = 10) -> list` — Fetches plain-text URL feed
- `fetch_urlhaus_feed(timeout: int = 10) -> list` — Fetches CSV feed
- `fetch_phishtank_csv(timeout: int = 10) -> str | None` — Fetches CSV feed

**What it does:**
- Uses `requests.get()` with timeout
- Processes `.text` or `.content` from response
- Implements per-URL caching with TTL

**Security Controls:**
- ✅ Timeout enforcement
- ⚠️ **NO SSRF protection** (only used for trusted TI feed URLs)

**Assessment:** **NOT REUSABLE** — Designed for trusted feed URLs only, no SSRF protection.

---

#### ❌ NOT FOUND: Full HTML Retrieval Function

**Conclusion:** PhishGuard does not currently have a **safe, production-ready HTML retrieval function** that:
1. Follows redirects with per-hop SSRF validation
2. Returns full HTML content
3. Enforces response size limits
4. Validates Content-Type
5. Handles encoding properly

---

### STEP 2: Existing Ensemble Flow Trace

```
User Request (URL)
       ↓
/api/analyze-ensemble/ (main.py:567)
       ↓
calculate_ensemble_score(url, text, image_bytes, vision_status) (fusion_engine.py:690)
       ↓
┌──────────────────────────────────────────────────────────────┐
│                                                              │
│  1. URL ML: predict_url(url)                  ✅ Has URL    │
│  2. NLP: analyze_text(text)                   ✅ Has text   │
│  3. Vision: analyze_image(image_bytes)        ✅ Has image  │
│  4. Domain: analyze_domain(url)  → fusion_engine.py:779     │
│       ↓                                                      │
│     unwrap_url(url) → redirect_unwrapper.py:127             │
│       ↓ [HTTP GET with stream=True]                         │
│       ↓ [Reads first 4096 bytes for meta-refresh]           │
│       ↓ [Closes response]                                   │
│       ↓ [Returns redirect_chain, final_url]                 │
│       ↓ ❌ HTML LOST HERE                                    │
│       ↓                                                      │
│     get_domain_metadata(final_url)                          │
│     check_url_against_feeds(final_url)                      │
│     calculate_domain_risk(...)                              │
│                                                              │
│  5. ❌ Credential Guardian: NOT INTEGRATED                   │
│     ❌ No HTML available at this point                       │
│                                                              │
└──────────────────────────────────────────────────────────────┘
       ↓
Final ensemble result (risk_score, confidence, XAI)
```

**Integration Bottleneck:** Line 779 in `fusion_engine.py`:
```python
domain_res = analyze_domain(url)  # No HTML returned
```

**Earliest Safe Integration Point:** 
- **Option A:** Extend `analyze_domain()` to optionally return HTML
- **Option B:** Add HTML fetch in `calculate_ensemble_score()` before calling Guardian

---

### STEP 3: Architectural Options Comparison

| Criteria | **Option A: Extend domain_service** | **Option B: Fetch in fusion_engine** | **Option C: Separate Guardian endpoint** | **Option D: Shared retrieval service** |
|----------|-------------------------------------|--------------------------------------|----------------------------------------|---------------------------------------|
| **Security** | ✅ Reuses existing SSRF protection | ⚠️ Must duplicate SSRF validation | ✅ Can reuse SSRF protection | ✅ Centralized security controls |
| **Code Duplication** | ✅ Minimal (extend existing function) | ❌ Duplicates redirect+SSRF logic | ⚠️ Requires separate flow | ✅ No duplication |
| **Phase I Regression Risk** | ⚠️ Low (opt-in via parameter) | ✅ None (new code path) | ✅ None (separate endpoint) | ⚠️ Medium (shared service risk) |
| **Performance** | ✅ Single network request | ✅ Single request if cached | ❌ Double request (domain + guardian) | ✅ Single request with caching |
| **Maintainability** | ✅ Domain owns all network ops | ⚠️ Split responsibility | ❌ Duplicate logic | ✅ Clear separation of concerns |
| **Testing Ease** | ✅ Existing domain tests extend | ✅ Isolated Guardian tests | ✅ Fully isolated tests | ⚠️ Requires integration tests |
| **Architectural Fit** | ✅ Domain module already does HTTP | ⚠️ Fusion engine becomes "fetcher" | ❌ Guardian analyzes already-fetched HTML | ✅ Clean abstraction |
| **Immediate Feasibility** | ✅ Minimal change required | ✅ Can implement quickly | ⚠️ Requires API redesign | ❌ Major refactor required |

---

## Decision

### ✅ RECOMMENDED: **Option A — Extend domain_service.analyze_domain()**

**Rationale:**
1. **Security:** Reuses battle-tested SSRF protection from `redirect_unwrapper.py`
2. **Clean Architecture:** Domain module already owns network operations (redirect resolution, TI lookups)
3. **Minimal Change:** Opt-in parameter preserves backward compatibility
4. **Single Request:** HTML retrieved during existing redirect resolution phase
5. **Performance:** Can leverage existing domain analysis cache

**Implementation Plan:**

#### Phase 1: Extend `redirect_unwrapper.py`

**Add full HTML retrieval capability with security controls:**

```python
# File: domain_module/redirect_unwrapper.py

def fetch_html_content(
    url: str,
    timeout: int = 10,
    max_html_bytes: int = 5 * 1024 * 1024,  # 5 MB limit
) -> dict:
    """
    Safely retrieve HTML content from a URL with SSRF protection.
    
    Returns:
        {
            "html": str | None,
            "final_url": str,
            "content_type": str | None,
            "size_bytes": int,
            "encoding": str,
            "error": str | None,
        }
    """
    validate_url_for_fetch(url)  # SSRF protection
    
    session = requests.Session()
    session.headers.update({
        "User-Agent": "PhishGuard/1.0 (+https://phishguard.local)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    })
    
    try:
        response = session.get(
            url,
            allow_redirects=False,  # Manual redirect handling with SSRF checks
            timeout=timeout,
            stream=True,
        )
        
        content_type = response.headers.get("Content-Type", "").lower()
        
        # Only process HTML content
        if "html" not in content_type and "xml" not in content_type:
            return {
                "html": None,
                "final_url": url,
                "content_type": content_type,
                "size_bytes": 0,
                "encoding": response.encoding or "utf-8",
                "error": f"Non-HTML content type: {content_type}",
            }
        
        # Read response with size limit
        chunks = []
        total_size = 0
        
        for chunk in response.iter_content(chunk_size=8192):
            if not chunk:
                continue
            chunks.append(chunk)
            total_size += len(chunk)
            
            if total_size > max_html_bytes:
                return {
                    "html": None,
                    "final_url": url,
                    "content_type": content_type,
                    "size_bytes": total_size,
                    "encoding": response.encoding or "utf-8",
                    "error": f"HTML size exceeds limit: {total_size} > {max_html_bytes}",
                }
        
        html_bytes = b"".join(chunks)
        encoding = response.encoding or "utf-8"
        html_text = html_bytes.decode(encoding, errors="replace")
        
        return {
            "html": html_text,
            "final_url": url,
            "content_type": content_type,
            "size_bytes": total_size,
            "encoding": encoding,
            "error": None,
        }
        
    except requests.Timeout:
        return {
            "html": None,
            "final_url": url,
            "content_type": None,
            "size_bytes": 0,
            "encoding": "utf-8",
            "error": "Request timeout",
        }
    except Exception as exc:
        return {
            "html": None,
            "final_url": url,
            "content_type": None,
            "size_bytes": 0,
            "encoding": "utf-8",
            "error": str(exc),
        }
    finally:
        try:
            response.close()
        except Exception:
            pass
```

**Problem:** This creates a **second HTTP request**. Redirect resolution already fetches the page once.

#### Phase 1 (Optimized): Extend `unwrap_url()` to optionally capture HTML

```python
# File: domain_module/redirect_unwrapper.py

def unwrap_url(
    url: str,
    max_redirects: int = 5,
    timeout: int = 5,
    use_browser: bool = False,
    total_timeout: float | None = None,
    capture_html: bool = False,  # ⭐ NEW PARAMETER
    max_html_bytes: int = 5 * 1024 * 1024,  # 5 MB
) -> dict:
    """
    Safely resolve a URL's redirect chain.
    
    If capture_html=True, the final response's HTML content is captured
    and returned in the result dict under 'html_content'.
    """
    # ... existing redirect resolution logic ...
    
    # When we reach the final destination and capture_html=True:
    if capture_html and resolution_state == "completed":
        # Read full response instead of just meta-refresh prefix
        content_type = response.headers.get("Content-Type", "").lower()
        
        if "html" in content_type or "xml" in content_type:
            try:
                chunks = []
                total_size = 0
                
                for chunk in response.iter_content(chunk_size=8192):
                    if not chunk:
                        continue
                    chunks.append(chunk)
                    total_size += len(chunk)
                    
                    if total_size > max_html_bytes:
                        errors.append(f"html_size_exceeded:{total_size} bytes")
                        break
                
                if total_size <= max_html_bytes:
                    html_bytes = b"".join(chunks)
                    encoding = response.encoding or "utf-8"
                    html_text = html_bytes.decode(encoding, errors="replace")
                    
                    # Add HTML to result
                    result["html_content"] = html_text
                    result["html_size_bytes"] = total_size
                    result["html_content_type"] = content_type
                    result["html_encoding"] = encoding
                
            except Exception as exc:
                errors.append(f"html_capture_error:{exc}")
    
    return result
```

#### Phase 2: Extend `domain_service.analyze_domain()`

```python
# File: domain_module/domain_service.py

def analyze_domain(
    url: str,
    use_browser: bool = False,
    cache_ttl: int | None = None,
    redirect_analysis: dict | None = None,
    include_html: bool = False,  # ⭐ NEW PARAMETER
) -> dict:
    """
    Orchestrates redirect unwrapping and domain intelligence.
    
    If include_html=True, the final page's HTML content is captured
    and included in the result under 'html_content'.
    """
    # ... existing cache check ...
    
    # Resolve with optional HTML capture
    if redirect_analysis is None:
        if is_likely_shortener(url):
            unwrap_result = expand_short_url(url)  # TODO: Add capture_html param
        else:
            unwrap_result = unwrap_url(url, use_browser=use_browser, capture_html=include_html)
        redirect_analysis = _build_redirect_analysis(url, unwrap_result)
    
    # ... existing domain intelligence logic ...
    
    # Include HTML if captured
    if include_html and unwrap_result.get("html_content"):
        risk_result["html_content"] = unwrap_result["html_content"]
        risk_result["html_size_bytes"] = unwrap_result.get("html_size_bytes", 0)
        risk_result["html_content_type"] = unwrap_result.get("html_content_type")
    
    return risk_result
```

#### Phase 3: Update `fusion_engine.calculate_ensemble_score()`

```python
# File: ensemble_module/fusion_engine.py

async def calculate_ensemble_score(
    url: str,
    text: str = None,
    image_bytes: bytes = None,
    vision_status: dict | None = None,
) -> dict:
    # ... existing URL ML, NLP, Vision, Domain logic ...
    
    # 2. Domain Intelligence & Redirects
    domain_result = None
    html_content = None  # ⭐ NEW
    
    if DOMAIN_READY and url:
        try:
            # Request HTML for Credential Guardian
            domain_res = analyze_domain(url, include_html=True)  # ⭐ MODIFIED
            
            if domain_res:
                domain_result = domain_res
                html_content = domain_res.get('html_content')  # ⭐ NEW
                # ... existing domain scoring logic ...
        except Exception as e:
            logging.error(f"Domain module error: {e}")
            # ... existing error handling ...
    
    # ⭐ NEW: 6. Credential Submission Guardian
    if CREDENTIAL_GUARDIAN_READY and html_content:
        try:
            from credential_module.guardian_engine import analyze_credential_risk
            
            guardian_result = analyze_credential_risk(
                html=html_content,
                page_url=domain_result.get('final_url') if domain_result else url,
            )
            
            if guardian_result:
                guardian_score = _valid_engine_score(guardian_result.get('risk_score'))
                
                if guardian_score is not None:
                    scores['credential_guardian'] = guardian_score
                    score_keys.add('credential_guardian')
                    engine_status['credential_guardian'] = {'status': 'available', 'applicable': True}
                    
                    # Add to XAI
                    xai_payload['credential_features'] = guardian_result.get('features', [])
                else:
                    engine_status['credential_guardian'] = {
                        'status': 'error',
                        'reason': 'Guardian did not return a valid score.',
                        'applicable': True,
                    }
        except Exception as e:
            logging.error(f"Credential Guardian error: {e}")
            engine_status['credential_guardian'] = {'status': 'error', 'reason': str(e), 'applicable': True}
    elif not html_content:
        engine_status['credential_guardian'] = {
            'status': 'unavailable',
            'reason': 'HTML content was not available for analysis.',
            'applicable': False,
        }
    
    # ... rest of ensemble fusion logic ...
```

---

## Security Analysis

### ✅ Security Controls (Inherited from redirect_unwrapper)

1. **SSRF Protection:**
   - `validate_url_for_fetch()` called before any network request
   - Blocks private IP ranges: 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
   - Blocks link-local: 169.254.0.0/16
   - Blocks cloud metadata endpoint: 169.254.169.254
   - DNS resolution pre-check before HTTP request

2. **Redirect Safety:**
   - Manual redirect following (not `allow_redirects=True`)
   - Each redirect target is SSRF-validated before following
   - Redirect limit enforcement (default: 5)
   - Loop detection

3. **Timeout Protection:**
   - Per-request timeout (default: 5 seconds)
   - Total resolution timeout (default: 30 seconds)
   - Prevents resource exhaustion

### ⚠️ New Security Controls Required

4. **Response Size Limit:**
   - **REQUIRED:** Enforce 5 MB limit (matches `html_parser.py` MAX_HTML_BYTES)
   - Prevents memory exhaustion attacks
   - Streaming read with size tracking

5. **Content-Type Validation:**
   - **REQUIRED:** Only process `text/html` and `application/xhtml+xml`
   - Reject binary content (images, PDFs, executables)
   - Prevents parser confusion attacks

6. **Encoding Safety:**
   - **REQUIRED:** Use `errors="replace"` in `.decode()` to handle malformed UTF-8
   - Prevents decoder crashes

7. **HTML Sanitization:**
   - **NOT REQUIRED** at retrieval layer
   - Guardian uses BeautifulSoup with `lxml` parser (XXE-safe)
   - HTML never executed (static parsing only)

---

## Integration Contract

### Data Flow

```
User submits URL
    ↓
/api/analyze-ensemble/
    ↓
calculate_ensemble_score(url, ...)
    ↓
analyze_domain(url, include_html=True)
    ↓
unwrap_url(url, capture_html=True)
    ↓
┌─────────────────────────────────────┐
│ HTTP GET (with stream=True)         │
│   ↓                                 │
│ Follow redirects (manual, SSRF-safe)│
│   ↓                                 │
│ Reach final destination             │
│   ↓                                 │
│ Validate Content-Type (HTML only)   │
│   ↓                                 │
│ Read response (max 5 MB)            │
│   ↓                                 │
│ Decode to UTF-8 (error-tolerant)    │
│   ↓                                 │
│ Return {html_content, final_url, ...}│
└─────────────────────────────────────┘
    ↓
Guardian: extract_forms(html_content)
    ↓
Guardian: analyze_form_fields(form)
    ↓
Guardian: analyze_form_destination(form, final_url)
    ↓
Guardian risk score → Ensemble fusion
    ↓
Final phishing risk score
```

### Component Ownership

| Component | Responsible For |
|-----------|----------------|
| `redirect_unwrapper.py` | HTTP request, SSRF protection, redirect resolution, HTML capture |
| `domain_service.py` | Orchestration, caching, domain intelligence integration |
| `fusion_engine.py` | Ensemble coordination, Guardian invocation |
| `html_parser.py` | Form extraction, HTML size validation, XXE protection |
| `field_detector.py` | Field pattern analysis, OAuth detection |
| `url_analyzer.py` | Form destination analysis (network-isolated) |

### Final URL Determination

- **Source:** `unwrap_url()` resolves original URL → final landing page
- **Redirects:** All HTTP and meta-refresh redirects followed (with SSRF validation)
- **Browser JS:** Not supported (browser mode disabled for Guardian)
- **Used For:** 
  - Guardian `page_url` parameter (for relative form action resolution)
  - XAI display (show user the actual analyzed URL)

### Retrieval Failure Handling

| Failure Type | Guardian Behavior | Ensemble Behavior |
|--------------|-------------------|-------------------|
| HTML retrieval timeout | Guardian not invoked | `engine_status['credential_guardian'] = {'status': 'unavailable', 'reason': 'HTML retrieval timeout'}` |
| HTML size exceeds 5 MB | Guardian not invoked | `engine_status['credential_guardian'] = {'status': 'unavailable', 'reason': 'HTML exceeds size limit'}` |
| Non-HTML content type | Guardian not invoked | `engine_status['credential_guardian'] = {'status': 'unavailable', 'reason': 'Non-HTML content'}` |
| SSRF block | Guardian not invoked | `engine_status['credential_guardian'] = {'status': 'restricted', 'reason': 'Unsafe destination'}` |
| HTML parsing error | Guardian returns neutral score (0.5) | Guardian score = 0.5, `completeness` = 0.0 |

### Missing HTML Impact

- **Guardian Confidence:** Set to 0.0 when HTML unavailable
- **Guardian Completeness:** Set to 0.0 when HTML unavailable
- **Guardian Risk Score:** Not contributed to ensemble fusion (Guardian skipped)
- **Ensemble Behavior:** Other engines (URL ML, Domain, Vision, NLP) continue operating
- **User Experience:** XAI explains "Credential analysis unavailable: [reason]"

### Oversized/Unsupported HTML

- **Over 5 MB:** HTML not passed to Guardian, logged as "html_size_exceeded"
- **Non-HTML Content-Type:** Guardian not invoked, logged as "non_html_content"
- **Binary Content:** Rejected at retrieval layer (Content-Type check)
- **Malformed Encoding:** Handled via `errors="replace"` in decoder

### Existing Ensemble Preservation

- **Phase I Engines:** URL ML, NLP, Vision, Domain continue unchanged
- **Backward Compatibility:** `include_html=False` (default) → no HTML retrieval
- **Performance:** HTML only retrieved when Guardian is enabled
- **Caching:** HTML included in domain analysis cache (6-hour TTL)

---

## Files Requiring Modification

### Core Implementation

1. **`domain_module/redirect_unwrapper.py`**
   - Add `capture_html` parameter to `unwrap_url()`
   - Add HTML reading logic after final redirect
   - Add Content-Type validation
   - Add response size limit enforcement
   - **Lines to modify:** 127-280 (unwrap_url function)
   - **Estimated additions:** +80 lines

2. **`domain_module/domain_service.py`**
   - Add `include_html` parameter to `analyze_domain()`
   - Pass `capture_html=True` to `unwrap_url()` when `include_html=True`
   - Include HTML in return dict
   - Include HTML in cache
   - **Lines to modify:** 60-180 (analyze_domain function)
   - **Estimated additions:** +15 lines

3. **`ensemble_module/fusion_engine.py`**
   - Call `analyze_domain(url, include_html=True)`
   - Extract `html_content` from domain result
   - Invoke Credential Guardian with HTML
   - Add Guardian score to ensemble fusion
   - Add Guardian XAI payload
   - **Lines to modify:** 779-830 (domain analysis section)
   - **New section:** +50 lines (Guardian integration)

4. **`credential_module/guardian_engine.py`** (NEW FILE)
   - Orchestrate HTML parsing, field detection, URL analysis
   - Aggregate Guardian risk score
   - Generate confidence and completeness scores
   - Format Guardian XAI payload
   - **Estimated size:** +200 lines

### Testing

5. **`tests/test_redirect_unwrapper.py`**
   - Add tests for `capture_html=True`
   - Test HTML size limit enforcement
   - Test Content-Type validation
   - Test encoding handling
   - **Estimated additions:** +150 lines

6. **`tests/test_domain_service.py`**
   - Add tests for `include_html=True`
   - Test HTML included in cache
   - Test HTML not included when `include_html=False`
   - **Estimated additions:** +80 lines

7. **`tests/test_fusion_engine.py`** (or new file)
   - Integration test: URL → Domain → Guardian → Ensemble
   - Test Guardian contribution to ensemble score
   - Test Guardian XAI payload
   - Test Guardian unavailable scenarios
   - **Estimated additions:** +200 lines

### Documentation

8. **`docs/phase2/CREDENTIAL_RISK_ENGINE_TASK4_CONTRACT_V2.md`**
   - Update Section 9.2 (HTML Retrieval Architecture)
   - Document actual HTML source
   - Document security controls
   - **Lines to modify:** 824-836

9. **`docs/phase2/CONTRACT_REVISION_SUMMARY.md`**
   - Add revision entry for HTML retrieval implementation
   - **Lines to add:** +20

---

## Required Tests

### Unit Tests

1. **`test_redirect_unwrapper.py`**
   - `test_unwrap_url_capture_html_enabled()` — HTML returned when capture_html=True
   - `test_unwrap_url_capture_html_disabled()` — No HTML when capture_html=False (default)
   - `test_unwrap_url_html_size_limit_enforced()` — Reject HTML over 5 MB
   - `test_unwrap_url_html_content_type_validation()` — Only text/html accepted
   - `test_unwrap_url_html_encoding_handling()` — UTF-8 decoding with error tolerance
   - `test_unwrap_url_html_capture_after_redirects()` — HTML captured from final URL

2. **`test_domain_service.py`**
   - `test_analyze_domain_include_html_true()` — HTML included in result
   - `test_analyze_domain_include_html_false()` — HTML not included (default)
   - `test_analyze_domain_html_cached()` — HTML included in cache
   - `test_analyze_domain_html_unavailable()` — Graceful degradation

3. **`test_guardian_engine.py`** (NEW)
   - `test_analyze_credential_risk_with_forms()` — Guardian scores credential forms
   - `test_analyze_credential_risk_no_forms()` — Neutral score when no forms
   - `test_analyze_credential_risk_html_parse_error()` — Neutral score on parse error

### Integration Tests

4. **`test_ensemble_guardian_integration.py`** (NEW)
   - `test_ensemble_with_guardian_available()` — Guardian contributes to ensemble
   - `test_ensemble_with_guardian_unavailable()` — Ensemble continues without Guardian
   - `test_ensemble_guardian_xai_payload()` — Guardian XAI included in response

### Security Tests

5. **`test_html_retrieval_security.py`** (NEW)
   - `test_ssrf_protection_with_html_capture()` — SSRF blocks HTML retrieval
   - `test_html_size_limit_prevents_dos()` — 5 MB limit prevents memory exhaustion
   - `test_non_html_content_rejected()` — Binary content not parsed
   - `test_redirect_ssrf_validation_with_html()` — Each redirect SSRF-validated

---

## Phase I Regression Risks

### 🟢 LOW RISK: Backward Compatibility

- **Mitigation:** `include_html=False` by default
- **Impact:** Existing callers of `analyze_domain()` unaffected
- **Verification:** Run full Phase I test suite with no changes to tests

### 🟡 MEDIUM RISK: Performance Impact

- **Concern:** HTML capture adds response read time (2-3 seconds for large pages)
- **Mitigation:** 
  - Only enable when Guardian is active
  - Cache HTML with domain analysis (6-hour TTL)
  - Timeout enforcement (5-second per-request limit)
- **Verification:** Load test `/api/analyze-ensemble/` with Guardian enabled vs disabled

### 🟡 MEDIUM RISK: Memory Usage

- **Concern:** Storing 5 MB HTML in cache per URL
- **Mitigation:**
  - Enforce 5 MB hard limit
  - TTL-based cache expiration (6 hours)
  - Monitor cache size in production
- **Verification:** Memory profiling with 1000 concurrent cached entries

### 🟢 LOW RISK: Domain Module Changes

- **Concern:** Bug in `unwrap_url()` HTML capture breaks redirect resolution
- **Mitigation:**
  - HTML capture in separate try/except block
  - Redirect resolution continues even if HTML capture fails
  - Extensive error handling
- **Verification:** Chaos testing with network failures during HTML read

---

## Acceptance Criteria

### Functional Requirements

- [ ] HTML content available in `calculate_ensemble_score()` via `domain_result['html_content']`
- [ ] HTML captured only when `include_html=True` passed to `analyze_domain()`
- [ ] HTML captured from final URL (after all redirects resolved)
- [ ] Guardian invoked with HTML when available
- [ ] Guardian score contributed to ensemble fusion
- [ ] Guardian XAI payload included in final response
- [ ] Ensemble continues operating when HTML unavailable

### Security Requirements

- [ ] SSRF protection active for HTML retrieval (all private IPs blocked)
- [ ] Each redirect target SSRF-validated before following
- [ ] 5 MB HTML size limit enforced (matching `html_parser.py` limit)
- [ ] Content-Type validation (only `text/html` and `application/xhtml+xml` accepted)
- [ ] UTF-8 decoding with `errors="replace"` (no decoder crashes)
- [ ] Per-request timeout enforced (5 seconds)
- [ ] Total resolution timeout enforced (30 seconds)

### Performance Requirements

- [ ] HTML retrieval does not add >2 seconds to ensemble analysis (95th percentile)
- [ ] HTML included in domain analysis cache (no double retrieval)
- [ ] Memory usage <100 MB additional for 100 cached HTML entries

### Backward Compatibility Requirements

- [ ] All Phase I tests pass without modification
- [ ] `analyze_domain()` with no parameters behaves identically to Phase I
- [ ] Ensemble analysis without Guardian produces identical scores to Phase I

### Testing Requirements

- [ ] 168 existing Credential Guardian tests pass
- [ ] 6 new HTML retrieval tests added to `test_redirect_unwrapper.py`
- [ ] 4 new HTML integration tests added to `test_domain_service.py`
- [ ] 4 new ensemble integration tests added
- [ ] 4 new security tests added

---

## Alternative Approaches Rejected

### ❌ Option B: Fetch HTML in fusion_engine.py

**Rejection Reason:** Violates single responsibility principle. Fusion engine should orchestrate, not fetch.

**Concerns:**
- Duplicates SSRF validation logic
- Fusion engine becomes "fetcher" + "scorer"
- Two network requests to same URL (domain + HTML)
- Cache miss if domain analysis cached but HTML not

### ❌ Option C: Separate Guardian Endpoint

**Rejection Reason:** Requires double network request, breaks ensemble integration.

**Concerns:**
- Client calls `/api/analyze-ensemble/` then `/api/analyze-credential/`
- Two separate network fetches to same URL
- Guardian isolated from other ensemble engines
- No unified risk score

### ❌ Option D: Shared HTML Retrieval Service

**Rejection Reason:** Over-engineering for current needs. Major refactor required.

**Concerns:**
- Requires new `html_retrieval_service.py` module
- All modules must be updated to use new service
- Phase I regression risk (domain service must be refactored)
- No clear benefit over Option A for Guardian integration

---

## Verdict

### ✅ **MINIMAL RETRIEVAL EXTENSION REQUIRED**

**Status:** Existing `redirect_unwrapper.py` provides 80% of required functionality. Minimal extension needed:

1. **Extend `unwrap_url()`:** Add `capture_html` parameter to optionally return HTML
2. **Extend `analyze_domain()`:** Add `include_html` parameter to request HTML capture
3. **Update `calculate_ensemble_score()`:** Request HTML and pass to Guardian

**Advantages:**
- Reuses battle-tested SSRF protection
- Single network request (no duplication)
- Backward compatible (opt-in via parameter)
- Clean architecture (domain owns network operations)
- Minimal code changes (~150 lines)

**Security Posture:**
- ✅ SSRF protection inherited from `redirect_unwrapper.py`
- ✅ Redirect safety (manual follow with per-hop validation)
- ✅ Timeout enforcement (5s per-request, 30s total)
- ⚠️ **NEW REQUIRED:** HTML size limit enforcement (5 MB)
- ⚠️ **NEW REQUIRED:** Content-Type validation (HTML only)

**Implementation Effort:**
- Core changes: 3 files (~150 lines)
- Tests: 20 new test cases (~430 lines)
- Documentation: 2 files updated

**Risk Level:** 🟡 **LOW-MEDIUM**
- Low Phase I regression risk (opt-in parameter)
- Medium memory/performance risk (mitigated by size limits + caching)

---

## Implementation Summary (Task 3.5)

### Files Modified

**1. `domain_module/redirect_unwrapper.py`**
- Added `_MAX_HTML_BYTES` constant (5 MB)
- Added `capture_html: bool = False` parameter to `unwrap_url()`
- Added `_capture_html_content()` helper function (125 lines)
- Modified redirect resolution loop to capture HTML when enabled
- Added 6 new return fields when `capture_html=True`:
  - `html_content`: str | None
  - `html_size_bytes`: int
  - `html_content_type`: str | None
  - `html_encoding`: str | None
  - `html_capture_status`: str
  - `html_capture_error`: str | None
- **Lines added:** ~165 lines

**2. `domain_module/domain_service.py`**
- Added `include_html: bool = False` parameter to `analyze_domain()`
- Pass `capture_html=include_html` to `unwrap_url()` and `expand_short_url()`
- Include HTML fields in result dict when `include_html=True`
- HTML fields included in both successful and restricted results
- **Lines added:** ~20 lines

**3. `domain_module/shortener_expander.py`**
- Added `capture_html: bool = False` parameter to `expand_short_url()`
- Pass through to `unwrap_url()`
- **Lines added:** ~3 lines

**4. `tests/test_html_capture.py` (NEW)**
- 17 comprehensive tests covering:
  - Default behavior preservation
  - Successful HTML capture
  - XHTML capture
  - Non-HTML content rejection
  - Missing/misleading Content-Length handling
  - 5 MB size limit enforcement
  - Invalid encoding handling
  - Empty responses
  - Timeout handling
  - SSRF protection
  - Redirect loop/limit handling
  - Response closure
  - Multi-redirect HTML capture
  - Meta-refresh followed by HTML capture
- **Lines:** ~400 lines
- **Test Results:** 17/17 passing ✅

### Security Controls Implemented

| Control | Implementation | Verification |
|---------|---------------|--------------|
| **SSRF Protection** | `validate_url_for_fetch()` called before initial request and every redirect | ✅ Test: `test_redirect_destination_ssrf_rejection` passes |
| **Per-Redirect Validation** | Each redirect target validated before following | ✅ Verified in code: lines 334, 377 in redirect_unwrapper.py |
| **5 MB Size Limit** | Enforced during streaming, not from Content-Length | ✅ Test: `test_response_exceeding_5mb` passes |
| **Content-Type Validation** | Only text/html and application/xhtml+xml accepted | ✅ Test: `test_non_html_content_rejection` passes |
| **Encoding Safety** | `errors="replace"` prevents decoder crashes | ✅ Test: `test_invalid_encoding` passes |
| **Timeout Enforcement** | Per-request (5s) + total (30s) timeouts preserved | ✅ Test: `test_timeout_during_html_capture` passes |
| **Response Closure** | Response closed on both success and failure paths | ✅ Tests: `test_response_closure_on_success`, `test_response_closure_on_failure` pass |
| **No Network Expansion** | HTML capture uses existing response, never makes additional requests | ✅ Verified: `_capture_html_content()` accepts response object, not URL |

### Limitations

**1. Meta-Refresh Handling**
- When meta-refresh redirect detected, HTML is captured from FINAL destination (after meta-refresh)
- Intermediate page HTML is discarded
- This is intentional — Guardian needs to analyze the actual landing page

**2. Browser JavaScript Not Supported**
- JavaScript-injected forms not detected (static HTML parsing only)
- Dynamic form actions not captured
- This is a known limitation documented in `html_parser.py`

**3. HTML Not Cached Separately**
- HTML included in domain analysis cache (6-hour TTL)
- If cache hit, HTML not available unless original call requested it
- This is intentional — HTML caching would consume significant memory

**4. Binary Content Rejected**
- Images, PDFs, executables rejected at Content-Type check
- This is correct behavior — Guardian only analyzes HTML forms

### Regression Test Results

**✅ All Existing Tests Pass:**
- `test_redirect_unwrapper.py`: 19/19 tests passing
- `test_html_capture.py`: 17/17 tests passing (NEW)
- Full backend suite: 200/200 tests passing, 6 skipped

**Verified Phase I Behavior:**
- Default `capture_html=False` preserves exact original behavior
- No HTML fields added when capture not requested
- No performance impact when HTML capture disabled
- All 9 original return fields unchanged

### Performance Characteristics

**HTML Capture Disabled (Default):**
- Zero overhead — identical to Phase I
- Response read limited to 4096 bytes for meta-refresh detection

**HTML Capture Enabled:**
- Additional time: Reading full HTML response (streaming)
- Memory impact: Up to 5 MB per URL (cached for 6 hours)
- Network requests: No additional requests (reuses existing connection)

**Estimated Impact:**
- Small pages (<100 KB): +10-50ms
- Medium pages (500 KB - 1 MB): +50-200ms
- Large pages (2-5 MB): +200-1000ms
- Oversized pages (>5 MB): Rejected immediately when limit reached

---

## Next Steps

### ✅ COMPLETED (Task 3.5)

### ✅ COMPLETED (Task 3.5)

1. ✅ **Approved ADR** — Architecture Decision Record finalized
2. ✅ **Implemented Phase 1** — Extended `redirect_unwrapper.py` with HTML capture
   - Added `capture_html: bool = False` parameter to `unwrap_url()`
   - Added `_capture_html_content()` helper function
   - Implemented Content-Type validation (text/html, application/xhtml+xml)
   - Implemented 5 MB size limit with streaming enforcement
   - Implemented safe encoding handling (errors="replace")
   - Preserved all existing redirect resolution behavior
3. ✅ **Implemented Phase 2** — Extended `domain_service.py` with HTML inclusion
   - Added `include_html: bool = False` parameter to `analyze_domain()`
   - HTML fields passed through to result when requested
   - Updated `shortener_expander.py` to support `capture_html` parameter
4. ✅ **Wrote 17 comprehensive tests** (unit + security)
   - All 17 tests pass
   - 200 existing backend tests continue passing
   - SSRF protection verified active
   - Size limit enforcement verified
   - Content-Type validation verified
5. ✅ **Security review** — All controls implemented and verified
6. ✅ **Backward compatibility** — Phase I default behavior preserved

### ⏭️ NEXT: Task 4 Implementation

7. Create `guardian_engine.py` orchestrator
8. Integrate Guardian into `fusion_engine.py`
9. Add Guardian to ensemble scoring
10. Write Guardian integration tests

---

**Document Version:** 2.0  
**Last Updated:** 2025-01-XX  
**Status:** IMPLEMENTED (Task 3.5 Complete)
