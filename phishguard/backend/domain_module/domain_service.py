import os
import time
import threading
import logging
import copy

from .redirect_unwrapper import unwrap_url
from .domain_intelligence import get_domain_metadata, calculate_domain_risk
from .shortener_expander import is_likely_shortener, expand_short_url
from .domain_cache_validation import construct_cache_payload
from .url_sanitizer import sanitize_url, sanitize_redirect_chain

logger = logging.getLogger(__name__)

# Simple in-memory TTL cache for domain analysis results.
# Keys: original URL string; Values: (expires_at_ts, payload)
_CACHE_LOCK = threading.Lock()
_CACHE = {}
# Default TTL (seconds) — 6 hours by default (matches README cache guidance)
_DEFAULT_TTL = int(os.environ.get("REDIRECT_CACHE_TTL_SECONDS", str(6 * 60 * 60)))
# F04 — hard entry cap: expiry alone is lazy (entries only drop on access),
# so a burst of distinct URLs could grow the dict without bound.
_CACHE_MAX_ENTRIES = int(os.environ.get("DOMAIN_CACHE_MAX_ENTRIES", "512"))


def _cache_get(key: str):
    now = time.time()
    with _CACHE_LOCK:
        item = _CACHE.get(key)
        if not item:
            return None
        expires_at, payload = item
        if expires_at < now:
            # Expired
            del _CACHE[key]
            return None
        # Return deep copy to prevent cache mutation through returned object
        return copy.deepcopy(payload)


def _cache_set(key: str, payload: dict, ttl: int = None):
    if ttl is None:
        ttl = _DEFAULT_TTL
    expires_at = time.time() + ttl
    with _CACHE_LOCK:
        if key not in _CACHE and len(_CACHE) >= _CACHE_MAX_ENTRIES:
            # Evict expired entries first, then the soonest-expiring ones.
            now = time.time()
            for k in [k for k, (exp, _) in _CACHE.items() if exp < now]:
                _CACHE.pop(k, None)
            while len(_CACHE) >= _CACHE_MAX_ENTRIES:
                oldest = min(_CACHE.items(), key=lambda kv: kv[1][0])
                _CACHE.pop(oldest[0], None)
        _CACHE[key] = (expires_at, payload)


def _cache_delete(key: str):
    """Delete a cache entry."""
    with _CACHE_LOCK:
        _CACHE.pop(key, None)


def _sanitize_blocked_reason(reason: str | None) -> str | None:
    """
    Sanitize blocked_reason to prevent leakage of sensitive exception details.
    
    blocked_reason contains the exception message from SSRF validation failures.
    While typically safe (blocked IP addresses), we sanitize to prevent any edge cases
    where exception details might contain sensitive information.
    
    Args:
        reason: Raw blocked reason string from exception
        
    Returns:
        Sanitized reason suitable for API exposure, or None
    """
    if not reason:
        return None
    
    # Return generic safe messages for different block types
    if "blocked address" in reason.lower() or "unsafe destination" in reason.lower():
        return "Unsafe destination blocked by security policy"
    elif "private" in reason.lower() or "internal" in reason.lower():
        return "Private network address blocked"
    elif "localhost" in reason.lower() or "127.0.0" in reason:
        return "Localhost address blocked"
    elif "scheme" in reason.lower():
        return "Invalid URL scheme"
    elif "hostname" in reason.lower():
        return "Invalid hostname"
    else:
        # Generic fallback for any unknown block reason
        return "URL blocked by security validation"


def _sanitize_service_error(exc: Exception) -> str:
    """
    Sanitize service exception messages to prevent credential/path leakage.
    
    Converts arbitrary exception messages into safe, generic error descriptions
    suitable for API responses. Detailed exception information remains in server logs.
    
    Args:
        exc: Exception object
        
    Returns:
        Safe generic error message
    """
    exc_str = str(exc).lower()
    exc_type = type(exc).__name__
    
    # Map specific exception types to safe messages
    if "timeout" in exc_str or "timed out" in exc_str:
        return "Service request timed out"
    elif "connect" in exc_str or "connection" in exc_str or "network" in exc_str or exc_type == "ConnectionError":
        return "Network connection failed"
    elif "permission" in exc_str or "forbidden" in exc_str or "denied" in exc_str or exc_type == "PermissionError":
        return "Service access denied"
    elif "not found" in exc_str or exc_type == "FileNotFoundError":
        return "Resource not found"
    elif exc_type == "ValueError":
        return "Invalid input or configuration"
    elif exc_type == "KeyError":
        return "Required data field missing"
    else:
        # Generic fallback
        return "Service temporarily unavailable"


def _extract_safe_error_codes(errors: list) -> list:
    """
    Convert internal error messages to safe, bounded warning codes for API responses.
    
    This function extracts error category prefixes from internal diagnostic messages
    and returns only the safe error code portion, stripping any potentially sensitive
    details like URLs, credentials, file paths, or exception messages.
    
    Args:
        errors: List of internal error strings from redirect_unwrapper
        
    Returns:
        List of safe error code strings suitable for API exposure
        
    Examples:
        "request_timeout:ConnectionError(...)" -> "request_timeout"
        "unsafe_url:blocked private IP" -> "unsafe_url"
        "total_timeout:redirect resolution budget exceeded" -> "total_timeout"
    
    Security:
        - Never exposes raw exception messages
        - Never exposes URLs, query parameters, or credentials
        - Never exposes file paths or stack traces
        - Returns bounded, predefined error categories only
    """
    # Known safe error code prefixes from redirect_unwrapper.py
    # These are the documented error categories that can be safely exposed
    SAFE_ERROR_CODES = {
        'total_timeout',           # Total resolution timeout exceeded
        'request_timeout',         # HTTP request timeout
        'request_error',           # HTTP request failed (connection, DNS, etc.)
        'response_timeout',        # Response body read timeout
        'response_read_error',     # Error reading response body
        'unsafe_url',              # URL blocked by SSRF protection
        'unsafe_redirect',         # Redirect target blocked by SSRF protection
        'unsafe_meta_refresh',     # Meta-refresh target blocked by SSRF protection
        'unsafe_browser_url',      # Browser-detected URL blocked by SSRF protection
        'redirect_limit_exceeded', # Too many redirects
        'unwrap_error',            # Unexpected error during unwrapping
        'browser_error',           # Browser resolution error (Selenium)
    }
    
    safe_codes = []
    seen = set()  # Deduplicate repeated codes
    
    for err in errors:
        if not err or not isinstance(err, str):
            continue
        
        # Strip whitespace
        err = err.strip()
        if not err:
            continue
            
        # Extract prefix before colon (error category)
        # Format: "error_code:details" -> extract "error_code"
        code = err.split(':', 1)[0] if ':' in err else err
        
        # Only include known safe codes
        if code in SAFE_ERROR_CODES and code not in seen:
            safe_codes.append(code)
            seen.add(code)
        elif ':' not in err:
            # Handle errors without colons - try to map to known codes
            err_lower = err.lower()
            if 'timeout' in err_lower and 'request_timeout' not in seen:
                safe_codes.append('request_timeout')
                seen.add('request_timeout')
            elif ('unsafe' in err_lower or 'blocked' in err_lower) and 'unsafe_url' not in seen:
                safe_codes.append('unsafe_url')
                seen.add('unsafe_url')
            elif 'redirect' in err_lower and 'limit' in err_lower and 'redirect_limit_exceeded' not in seen:
                safe_codes.append('redirect_limit_exceeded')
                seen.add('redirect_limit_exceeded')
            # Else: Unknown format without colon - skip it (don't add generic code)
    
    # Bound list length to prevent abuse
    return safe_codes[:20]


def _build_redirect_analysis(original_url: str, unwrap_result: dict) -> dict:
    """
    Normalize resolver output into the stable per-scan redirect contract.
    
    SECURITY: Sanitizes errors, blocked_reason, and ALL URLs to prevent credential/path 
    leakage in API responses. Raw exception messages from redirect_unwrapper are 
    converted to safe error codes and generic block messages. URLs with embedded 
    credentials or sensitive query parameters are sanitized.
    """
    chain = unwrap_result.get("redirect_chain", []) or []
    raw_errors = unwrap_result.get("errors", []) or []
    raw_blocked_reason = unwrap_result.get("blocked_reason")
    raw_original_url = unwrap_result.get("original_url", original_url)
    raw_final_url = unwrap_result.get("final_url", original_url)
    
    # CRITICAL: Sanitize errors before including in response
    # Convert raw exception messages to safe, bounded error codes
    safe_errors = _extract_safe_error_codes(raw_errors)
    
    # CRITICAL: Sanitize blocked_reason to prevent exception detail leakage
    safe_blocked_reason = _sanitize_blocked_reason(raw_blocked_reason)
    
    # CRITICAL: Sanitize all URLs to remove credentials and sensitive query params
    safe_original_url = sanitize_url(raw_original_url)
    safe_final_url = sanitize_url(raw_final_url)
    safe_chain = sanitize_redirect_chain(chain)
    
    return {
        "original_url": safe_original_url,
        "final_url": safe_final_url,
        "redirect_chain": safe_chain,
        "num_redirects": unwrap_result.get("num_redirects", max(0, len(chain) - 1)),
        "loop_detected": bool(unwrap_result.get("loop_detected", False)),
        "suspicious_redirects": bool(unwrap_result.get("suspicious_redirects", False)),
        "has_meta_refresh": any(hop.get("note") == "meta_refresh" for hop in chain),
        "resolution_state": unwrap_result.get("resolution_state", "failed"),
        "errors": safe_errors,  # Safe codes only, never raw exceptions
        "blocked_reason": safe_blocked_reason,  # Sanitized generic message
    }


def _analyze_domain_with_unwrap_result(
    url: str,
    unwrap_result: dict,
    include_html: bool = False,
    cache_ttl: int | None = None,
) -> dict:
    """
    Perform domain analysis using existing unwrap_result (avoid duplicate network calls).
    
    This is used when cache destination validation fails and we need to re-analyze
    with fresh data, reusing the already-obtained redirect result.
    
    Args:
        url: URL to analyze
        unwrap_result: Existing redirect resolution result
        include_html: Whether HTML is included in unwrap_result
        cache_ttl: Optional TTL in seconds to override default cache duration
    
    Returns:
        Complete analysis result with fresh metadata
    """
    redirect_analysis = _build_redirect_analysis(url, unwrap_result)
    final_url = redirect_analysis["final_url"]

    if redirect_analysis["resolution_state"] == "blocked":
        reason = redirect_analysis.get("blocked_reason") or "Unsafe destination blocked by URL validation."
        ti_details = None
        ti_status = {
            "status": "unavailable",
            "reason": "Threat-intelligence lookup was not completed.",
            "url_scope": "original_url",
        }
        try:
            from .ti_integration import check_url_against_feeds
            ti_details = check_url_against_feeds(url)
            ti_status = {
                "status": ti_details.get("status", "available"),
                "url_scope": "original_url",
            }
            if ti_details.get("reason"):
                ti_status["reason"] = ti_details["reason"]
            if ti_details.get("unavailable_sources"):
                ti_status["unavailable_sources"] = ti_details["unavailable_sources"]
        except Exception as exc:
            logger.error(f"Threat intelligence lookup failed for original URL: {exc}")
            ti_status = {"status": "error", "reason": _sanitize_service_error(exc), "url_scope": "original_url"}

        # Extract URLs from redirect chain
        redirect_urls = [hop.get("url", hop) if isinstance(hop, dict) else hop 
                        for hop in redirect_analysis["redirect_chain"]]
        
        restricted_result = {
            "status": "restricted",
            "reason": reason,
            "domain_score": None,
            "domain_risk_level": "unavailable",
            "domain_signals": [],
            "metadata": {"status": "restricted", "reason": reason},
            "ti_status": ti_status,
            "ti_details": ti_details,
            "redirect_chain": redirect_urls,  # Already sanitized
            "original_url": redirect_analysis["original_url"],  # Sanitized
            "final_url": redirect_analysis["final_url"],  # Sanitized
            "redirect_analysis": redirect_analysis,
            "warnings": _extract_safe_error_codes(redirect_analysis["errors"]),
        }
        
        # Include HTML fields even for restricted results (if requested)
        if include_html and unwrap_result:
            for html_field in ["html_content", "html_size_bytes", "html_content_type",
                               "html_encoding", "html_capture_status", "html_capture_error"]:
                if html_field in unwrap_result:
                    restricted_result[html_field] = unwrap_result[html_field]
        
        # Note: Restricted results not cached (security boundary)
        return dict(restricted_result)

    # Get Metadata for the final URL
    metadata = get_domain_metadata(final_url)

    # Check Threat Intelligence Feeds
    ti_status = {
        "status": "unavailable",
        "reason": "Threat-intelligence result was not returned.",
        "url_scope": "final_url",
    }
    ti_res: dict | None = None
    try:
        from .ti_integration import check_url_against_feeds
        ti_res = check_url_against_feeds(final_url)
        ti_status = {
            "status": ti_res.get("status", "available"),
            "url_scope": "final_url",
        }
        if ti_res.get("reason"):
            ti_status["reason"] = ti_res["reason"]
        if ti_res.get("unavailable_sources"):
            ti_status["unavailable_sources"] = ti_res["unavailable_sources"]
    except Exception as exc:
        logger.error(f"Threat intelligence lookup failed for final URL: {exc}")
        ti_status = {"status": "error", "reason": _sanitize_service_error(exc), "url_scope": "final_url"}

    # Calculate Risk
    risk_result = calculate_domain_risk(metadata, ti_result=ti_res)

    # Promote TI details into the top-level result
    if ti_res is not None and ti_res.get("ti_hits", 0) > 0:
        sources = ", ".join(ti_res.get("ti_sources", ["blacklisted"]))
        risk_result.setdefault("domain_signals", []).append(f"ti_sources:{sources}")
        risk_result["ti_details"] = ti_res

    # Combine redirect signals
    if redirect_analysis.get("suspicious_redirects"):
        risk_result["domain_score"] = min(risk_result["domain_score"] + 0.3, 1.0)
        risk_result.setdefault("domain_signals", []).append("suspicious_redirect_chain")

        # Re-evaluate risk level
        score = risk_result["domain_score"]
        if score >= 0.7:
            risk_result["domain_risk_level"] = "phishing"
        elif score >= 0.4:
            risk_result["domain_risk_level"] = "suspicious"

    # Extract URLs from redirect chain (already sanitized in redirect_analysis)
    redirect_urls = [hop.get("url", hop) if isinstance(hop, dict) else hop 
                     for hop in redirect_analysis["redirect_chain"]]
    risk_result["redirect_chain"] = redirect_urls  # Already sanitized
    risk_result["original_url"] = redirect_analysis["original_url"]  # Sanitized
    risk_result["final_url"] = redirect_analysis["final_url"]  # Sanitized
    risk_result["redirect_analysis"] = redirect_analysis  # All fields sanitized
    risk_result["status"] = "available"
    risk_result["ti_status"] = ti_status

    # Attach any unwrap errors for observability (Phase I compatibility)
    if redirect_analysis["errors"]:
        risk_result.setdefault("warnings", []).extend(_extract_safe_error_codes(redirect_analysis["errors"]))

    # Construct cache payload using schema-based validation
    cache_key = f"analyze_domain:{url}:html=False"  # Canonical metadata cache key
    try:
        cache_payload = construct_cache_payload(risk_result)
        _cache_set(cache_key, cache_payload, ttl=cache_ttl)
    except ValueError as e:
        # Validation failed (unexpected data structure)
        logger.error(f"Cache validation failed for {url}: {e}")
        # Continue without caching (security-first)

    # Include HTML content if it was captured (not cached)
    if include_html and unwrap_result:
        for html_field in ["html_content", "html_size_bytes", "html_content_type", 
                           "html_encoding", "html_capture_status", "html_capture_error"]:
            if html_field in unwrap_result:
                risk_result[html_field] = unwrap_result[html_field]

    return risk_result


def analyze_domain(
    url: str,
    use_browser: bool = False,
    cache_ttl: int | None = None,
    redirect_analysis: dict | None = None,
    include_html: bool = False,
) -> dict:
    """
    Orchestrates redirect unwrapping and domain intelligence.

    Adds a lightweight in-memory cache to avoid repeated external network calls
    for the same input URL. The cache key is the original URL string (so short
    URLs and their final landing pages are stored per-request).

    Cache Privacy Architecture:
    - Metadata cached using schema-based construction (no HTML)
    - HTML re-captured on cache hits when include_html=True
    - Destination validation: invalidate cache if destination changed

    Args:
        url: URL to analyze
        use_browser: if True, allows the redirect unwrapper to attempt browser-based
                     JS/meta-refresh detection (disabled by default)
        cache_ttl: optional TTL in seconds to override default cache duration
        redirect_analysis: pre-computed redirect analysis to avoid re-resolving
        include_html: if True, capture HTML content from final destination (default: False)
    """
    # Check cache first
    # Note: Cache key does NOT include include_html (metadata cache only)
    cache_key = f"analyze_domain:{url}:html=False"
    cached = _cache_get(cache_key)
    
    if cached is not None:
        # Cache hit: Load cached metadata (deep copied by _cache_get)
        result = cached
        cached_final_url = cached.get('final_url')
        
        # If Guardian enabled (include_html=True), re-capture HTML with destination validation
        if include_html:
            logger.debug(f"Cache hit for {url}, re-capturing HTML for Guardian")
            
            try:
                # Perform fresh redirect resolution
                if is_likely_shortener(url):
                    fresh_unwrap = expand_short_url(url, capture_html=True)
                else:
                    fresh_unwrap = unwrap_url(url, use_browser=use_browser, capture_html=True)
                
                if not fresh_unwrap:
                    # Redirect resolution failed
                    logger.warning(f"HTML re-capture failed for {url}, using cached metadata")
                    # Return cached metadata without HTML (Guardian skipped)
                    return result
                
                # CRITICAL: Validate destination consistency
                current_final_url = fresh_unwrap.get('final_url')
                
                if current_final_url != cached_final_url:
                    # Destination changed! Cache is stale
                    logger.warning(
                        f"Destination mismatch for {url}: "
                        f"cached={cached_final_url}, current={current_final_url}"
                    )
                    
                    # Invalidate stale cache
                    _cache_delete(cache_key)
                    
                    # Re-analyze with fresh redirect result (REUSE unwrap result)
                    return _analyze_domain_with_unwrap_result(
                        url, fresh_unwrap, include_html=True, cache_ttl=cache_ttl
                    )
                
                # Destination matches: Merge cached metadata + fresh HTML
                for html_field in ['html_content', 'html_size_bytes', 'html_content_type',
                                   'html_encoding', 'html_capture_status', 'html_capture_error']:
                    if html_field in fresh_unwrap:
                        result[html_field] = fresh_unwrap[html_field]
                
                # Return: cached metadata + fresh HTML
                return result
                
            except Exception as e:
                # HTML re-capture failed (network error, timeout, etc.)
                logger.error(f"HTML re-capture failed for {url}: {e}")
                # Return cached metadata without HTML (Guardian skipped, graceful degradation)
                return result
        
        # Guardian disabled: Return cached metadata only (no HTML re-capture)
        return result

    # 1. Resolve once for this analysis. The ensemble passes this result back
    # through XAI rather than resolving the same URL a second time.
    unwrap_result = None
    if redirect_analysis is None:
        if is_likely_shortener(url):
            unwrap_result = expand_short_url(url, capture_html=include_html)
        else:
            unwrap_result = unwrap_url(url, use_browser=use_browser, capture_html=include_html)
        redirect_analysis = _build_redirect_analysis(url, unwrap_result)
    else:
        redirect_analysis = _build_redirect_analysis(url, redirect_analysis)

    final_url = redirect_analysis["final_url"]

    if redirect_analysis["resolution_state"] == "blocked":
        reason = redirect_analysis.get("blocked_reason") or "Unsafe destination blocked by URL validation."
        ti_details = None
        ti_status = {
            "status": "unavailable",
            "reason": "Threat-intelligence lookup was not completed.",
            "url_scope": "original_url",
        }
        try:
            from .ti_integration import check_url_against_feeds
            ti_details = check_url_against_feeds(url)
            ti_status = {
                "status": ti_details.get("status", "available"),
                "url_scope": "original_url",
            }
            if ti_details.get("reason"):
                ti_status["reason"] = ti_details["reason"]
            if ti_details.get("unavailable_sources"):
                ti_status["unavailable_sources"] = ti_details["unavailable_sources"]
        except Exception as exc:
            logger.error(f"Threat intelligence lookup failed for original URL: {exc}")
            ti_status = {"status": "error", "reason": _sanitize_service_error(exc), "url_scope": "original_url"}

        # Extract URLs from redirect chain
        redirect_urls = [hop.get("url", hop) if isinstance(hop, dict) else hop 
                        for hop in redirect_analysis["redirect_chain"]]
        
        restricted_result = {
            "status": "restricted",
            "reason": reason,
            "domain_score": None,
            "domain_risk_level": "unavailable",
            "domain_signals": [],
            "metadata": {"status": "restricted", "reason": reason},
            "ti_status": ti_status,
            "ti_details": ti_details,
            "redirect_chain": redirect_urls,  # Already sanitized
            "original_url": redirect_analysis["original_url"],  # Sanitized
            "final_url": redirect_analysis["final_url"],  # Sanitized
            "redirect_analysis": redirect_analysis,
            "warnings": _extract_safe_error_codes(redirect_analysis["errors"]),
        }
        
        # Include HTML fields even for restricted results (if requested)
        if include_html and unwrap_result:
            for html_field in ["html_content", "html_size_bytes", "html_content_type",
                               "html_encoding", "html_capture_status", "html_capture_error"]:
                if html_field in unwrap_result:
                    restricted_result[html_field] = unwrap_result[html_field]
        
        # Note: Restricted results not cached (security boundary)
        return dict(restricted_result)

    # 2. Get Metadata for the final URL
    metadata = get_domain_metadata(final_url)

    # 3. Check Threat Intelligence Feeds (OpenPhish, PhishTank, URLhaus).
    #    This is the single TI lookup for a scan — the result is passed into
    #    calculate_domain_risk() so domain_intelligence never performs its own
    #    separate TI call (which previously used the wrong URL scope).
    ti_status = {
        "status": "unavailable",
        "reason": "Threat-intelligence result was not returned.",
        "url_scope": "final_url",
    }
    ti_res: dict | None = None
    try:
        from .ti_integration import check_url_against_feeds
        ti_res = check_url_against_feeds(final_url)
        ti_status = {
            "status": ti_res.get("status", "available"),
            "url_scope": "final_url",
        }
        if ti_res.get("reason"):
            ti_status["reason"] = ti_res["reason"]
        if ti_res.get("unavailable_sources"):
            ti_status["unavailable_sources"] = ti_res["unavailable_sources"]
    except Exception as exc:
        logger.error(f"Threat intelligence lookup failed for final URL: {exc}")
        ti_status = {"status": "error", "reason": _sanitize_service_error(exc), "url_scope": "final_url"}

    # 4. Calculate Risk — pass the TI result so domain_intelligence incorporates
    #    TI evidence without performing a second lookup.
    risk_result = calculate_domain_risk(metadata, ti_result=ti_res)

    # Promote TI details into the top-level result for ensemble consumption.
    # calculate_domain_risk() has already incorporated the TI evidence with proper
    # exact-URL vs domain-only and domain-age discrimination.
    if ti_res is not None and ti_res.get("ti_hits", 0) > 0:
        sources = ", ".join(ti_res.get("ti_sources", ["blacklisted"]))
        risk_result.setdefault("domain_signals", []).append(f"ti_sources:{sources}")
        risk_result["ti_details"] = ti_res

    # Combine redirect signals
    if redirect_analysis.get("suspicious_redirects"):
        risk_result["domain_score"] = min(risk_result["domain_score"] + 0.3, 1.0)
        risk_result.setdefault("domain_signals", []).append("suspicious_redirect_chain")

        # Re-evaluate risk level
        score = risk_result["domain_score"]
        if score >= 0.7:
            risk_result["domain_risk_level"] = "phishing"
        elif score >= 0.4:
            risk_result["domain_risk_level"] = "suspicious"

    # Extract URLs from redirect chain (already sanitized in redirect_analysis)
    redirect_urls = [hop.get("url", hop) if isinstance(hop, dict) else hop 
                     for hop in redirect_analysis["redirect_chain"]]
    risk_result["redirect_chain"] = redirect_urls  # Already sanitized
    risk_result["original_url"] = redirect_analysis["original_url"]  # Sanitized
    risk_result["final_url"] = redirect_analysis["final_url"]  # Sanitized
    risk_result["redirect_analysis"] = redirect_analysis  # All fields sanitized
    risk_result["status"] = "available"
    risk_result["ti_status"] = ti_status

    # Attach any unwrap errors for observability (Phase I compatibility)
    if redirect_analysis["errors"]:
        risk_result.setdefault("warnings", []).extend(_extract_safe_error_codes(redirect_analysis["errors"]))

    # Construct cache payload using schema-based validation
    try:
        cache_payload = construct_cache_payload(risk_result)
        # Cache validated metadata only (no HTML)
        _cache_set(cache_key, cache_payload, ttl=cache_ttl)
    except ValueError as e:
        # Validation failed (unexpected data structure)
        logger.error(f"Cache validation failed for {url}: {e}")
        # Continue without caching (security-first)

    # Include HTML content if it was captured (added AFTER caching, not cached)
    if include_html and unwrap_result:
        for html_field in ["html_content", "html_size_bytes", "html_content_type", 
                           "html_encoding", "html_capture_status", "html_capture_error"]:
            if html_field in unwrap_result:
                risk_result[html_field] = unwrap_result[html_field]

    # Return a copy
    return risk_result
