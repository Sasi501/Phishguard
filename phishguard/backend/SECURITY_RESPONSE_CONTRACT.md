# PhishGuard API Response Security Contract

## Task 4.4.1.4.12 & 4.4.1.4.13 - Secure API Error Response & URL Sanitization

### Security Requirements

**NEVER expose to API clients:**
1. Raw exception messages
2. Embedded usernames/passwords in URLs (HTTP basic auth)
3. Query tokens (token=, api_key=, secret=, password=, session=, etc.)
4. Authorization headers or values
5. Local filesystem paths (/etc/, /opt/, /var/, /tmp/, C:\, %APPDATA%)
6. Internal network addresses or hostnames in exception traces
7. Stack traces or module paths
8. Any credential embedded in URL structures
9. Sensitive query parameter values

**ALWAYS preserve:**
1. Safe diagnostic error codes (bounded, predefined set)
2. API field structure and types (Phase I compatibility)
3. Meaningful error signals for client debugging
4. Failed operation status (never silently succeed)
5. SSRF protection boundaries
6. HTML privacy architecture (5MB limit, cache-only-metadata)
7. Guardian scoring behavior

### Implementation Strategy

**Sanitize at source:** Convert `redirect_analysis["errors"]` to safe codes before API response construction.

**Centralized function:** Use existing `_extract_safe_error_codes()` for all error list processing.

**Response paths to secure:**
1. `domain_service.py` - Restricted results (line 210)
2. `domain_service.py` - Available results (line 515)
3. `domain_service.py` - Internal helper `_analyze_domain_with_unwrap_result` (line 275)
4. `fusion_engine.py` - Ensemble responses (line 1132)
5. Any cached results containing `redirect_analysis`

**Fields to sanitize:**
- `redirect_analysis["errors"]` → Apply `_extract_safe_error_codes()` before including in ANY response
- Preserve all other `redirect_analysis` fields unchanged
- Keep `warnings` field (already sanitized)

**Logging strategy:**
- Internal logs MAY contain detailed exception messages (not client-facing)
- API response logs MUST NOT echo back raw errors
- Preserve detailed diagnostic logs for server-side debugging

### Safe Error Code Set

From `redirect_unwrapper.py` (12 predefined codes):

```python
SAFE_ERROR_CODES = {
    'total_timeout',           # Total resolution timeout exceeded
    'request_timeout',         # HTTP request timeout
    'request_error',           # HTTP request failed (connection, DNS)
    'response_timeout',        # Response body read timeout
    'response_read_error',     # Error reading response body
    'unsafe_url',              # URL blocked by SSRF protection
    'unsafe_redirect',         # Redirect target blocked
    'unsafe_meta_refresh',     # Meta-refresh target blocked
    'unsafe_browser_url',      # Browser-detected URL blocked
    'redirect_limit_exceeded', # Too many redirects
    'unwrap_error',            # Unexpected unwrapping error
    'browser_error',           # Browser resolution error (Selenium)
}
```

### Backward Compatibility

**Phase I API contract preserved:**
- `redirect_analysis` field remains in response
- Structure: `{original_url, final_url, redirect_chain, num_redirects, loop_detected, suspicious_redirects, has_meta_refresh, resolution_state, errors, blocked_reason}`
- `errors` field type remains `list[str]`
- Change: `errors` list contains ONLY safe codes, not raw exception messages
- `warnings` field unchanged (already sanitized, may overlap with errors)

**Breaking change assessment:** NONE
- Existing clients reading `redirect_analysis["errors"]` will receive safe codes instead of raw messages
- This is a **security fix**, not a feature change
- Detailed diagnostics remain in server logs

### Test Coverage Requirements

**Synthetic test values:**
1. HTTP basic authentication: `http://user:DEMO_PASSWORD_123@example.com`
2. URL-encoded credentials: `http://example.com/%75ser:%70ass`
3. Query parameter tokens: `?token=DEMO_TOKEN_456&api_key=DEMO_KEY_789`
4. Password parameters: `?password=SECRET&secret=API_VALUE`
5. Unix filesystem paths: `/etc/secrets/`, `/opt/config/`, `/var/credentials/`, `/tmp/keys/`
6. Windows filesystem paths: `C:\secrets\`, `%APPDATA%\tokens\`
7. Internal hostnames: `internal.corp`, `10.0.0.5`, `192.168.1.100`
8. Malformed exception messages: Strings without colons, unknown prefixes
9. Nested structures: Lists/dicts within errors

**Response path coverage:**
1. Normal domain analysis (available status)
2. Restricted/blocked URL analysis (restricted status)
3. Allowlist/cache paths
4. Ensemble fusion responses
5. Partial failures (some engines unavailable)
6. Exception/fallback responses

**Assertion requirements:**
- Synthetic secrets MUST NOT appear anywhere in serialized JSON response
- Safe error codes MUST be present where errors occurred
- API response structure MUST match Phase I contract
- Existing functionality MUST remain operational

### Implementation Plan

**Phase 1: Sanitize redirect_analysis.errors at construction**
- Modify `_build_redirect_analysis()` to sanitize errors before returning
- Apply `_extract_safe_error_codes()` to `unwrap_result.get("errors", [])`
- Result: All `redirect_analysis` dicts contain only safe codes

**Phase 2: Verify no raw errors leak through any path**
- Check ensemble fusion doesn't bypass sanitization
- Verify cached results don't contain raw errors
- Ensure exception handlers don't create new leakage paths

**Phase 3: Comprehensive regression testing**
- 44 existing secure warning architecture tests
- 173 existing domain/redirect/cache tests
- NEW: End-to-end API response security tests
- NEW: Ensemble response security tests
- NEW: All 25 credential leakage attack vectors

**Phase 4: Validation**
- Run full test suite
- Verify no synthetic credentials in ANY response
- Confirm Phase I compatibility maintained
- Document modified files and test results
