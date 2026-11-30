import ipaddress
import os
import re
import socket
import time
from urllib.parse import urljoin, urlparse

import requests

from netsec.pinning import UnsafeDestinationError, _is_unsafe_ip_strict, pinned_requests_session


_METADATA_IP = ipaddress.ip_address("169.254.169.254")
_DEFAULT_TOTAL_TIMEOUT = float(os.environ.get("REDIRECT_RESOLUTION_TIMEOUT_SECONDS", "30"))
_META_REFRESH_MAX_BYTES = 4096
_MAX_HTML_BYTES = 5 * 1024 * 1024  # 5 MB - matches credential_module/html_parser.py MAX_HTML_BYTES


def _is_unsafe_ip(ip: ipaddress._BaseAddress) -> bool:
    # M37: delegate to the strict classifier (rejects multicast, reserved,
    # NAT64-embedded IPv4 and anything non-globally-routable).
    return _is_unsafe_ip_strict(ip)


def validate_url_for_fetch(url: str) -> str:
    """Validate a user-supplied URL before any network fetch or redirect follow."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("URL must use http or https scheme")
    if not parsed.hostname:
        raise ValueError("URL hostname is required")

    try:
        infos = socket.getaddrinfo(
            parsed.hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror:
        return url

    resolved_ips = []
    for _, _, _, _, sockaddr in infos:
        ip_text = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_text)
        except ValueError:
            continue
        resolved_ips.append(ip_obj)
        if _is_unsafe_ip(ip_obj):
            raise ValueError(f"Unsafe destination resolved to blocked address: {ip_obj}")

    if not resolved_ips:
        return url
    return url


def _extract_meta_refresh(html: str) -> str | None:
    """Return the URL from a supported HTML meta-refresh tag, if present."""
    pattern = r'<meta[^>]+http-equiv\s*=\s*["\']?\s*refresh\s*["\']?[^>]+content\s*=\s*["\']?\s*\d+\s*;\s*(?:url\s*=\s*)?([^"\'>]+)'
    match = re.search(pattern, html, re.IGNORECASE)
    if match:
        url = match.group(1).strip().rstrip('"\'>')
        if url:
            return url
    return None


def _read_response_prefix(
    response,
    max_bytes: int = _META_REFRESH_MAX_BYTES,
    deadline: float | None = None,
) -> bytes:
    """Read only the bounded prefix needed to detect a meta refresh."""
    iterator = getattr(response, "iter_content", None)
    if callable(iterator):
        chunks = []
        total = 0
        for chunk in iterator(chunk_size=min(1024, max_bytes)):
            if deadline is not None and time.monotonic() >= deadline:
                raise requests.Timeout("total resolution budget exceeded")
            if not chunk:
                continue
            remaining = max_bytes - total
            chunks.append(chunk[:remaining])
            total += min(len(chunk), remaining)
            if total >= max_bytes:
                break
        return b"".join(chunks)

    content = getattr(response, "content", b"")
    if isinstance(content, str):
        content = content.encode("utf-8", errors="ignore")
    return content[:max_bytes]


def _capture_html_content(
    response,
    max_bytes: int = _MAX_HTML_BYTES,
    deadline: float | None = None,
) -> dict:
    """
    Capture full HTML content from response with safety limits.
    
    Returns:
        dict with keys:
            - html_content: str | None
            - html_size_bytes: int
            - html_content_type: str | None
            - html_encoding: str | None
            - html_capture_status: str
            - html_capture_error: str | None
    """
    result = {
        "html_content": None,
        "html_size_bytes": 0,
        "html_content_type": None,
        "html_encoding": None,
        "html_capture_status": "failed",
        "html_capture_error": None,
    }
    
    try:
        # Validate Content-Type
        content_type = response.headers.get("Content-Type", "").lower()
        result["html_content_type"] = content_type
        
        # Parse media type from Content-Type header
        # Extract base media type (before semicolon if present)
        media_type = content_type.split(";")[0].strip()
        
        # Only accept HTML and XHTML content
        # Exact match on media type (not substring) to reject false positives
        if media_type not in ("text/html", "application/xhtml+xml"):
            result["html_capture_status"] = "invalid_content_type"
            result["html_capture_error"] = f"Content-Type is not HTML: {content_type}"
            return result
        
        # Detect encoding from response
        encoding = response.encoding or "utf-8"
        result["html_encoding"] = encoding
        
        # Read response with strict size limit
        iterator = getattr(response, "iter_content", None)
        if not callable(iterator):
            # Fallback: response.content already loaded
            content = getattr(response, "content", b"")
            if isinstance(content, str):
                content = content.encode("utf-8", errors="ignore")
            
            if len(content) > max_bytes:
                result["html_capture_status"] = "size_exceeded"
                result["html_size_bytes"] = len(content)
                result["html_capture_error"] = f"HTML size {len(content)} bytes exceeds limit {max_bytes} bytes"
                return result
            
            result["html_size_bytes"] = len(content)
            result["html_content"] = content.decode(encoding, errors="replace")
            result["html_capture_status"] = "success"
            return result
        
        # Stream read with size enforcement
        chunks = []
        total_size = 0
        
        for chunk in iterator(chunk_size=8192):
            if deadline is not None and time.monotonic() >= deadline:
                result["html_capture_status"] = "failed"
                result["html_capture_error"] = "Total resolution budget exceeded during HTML capture"
                raise requests.Timeout("total resolution budget exceeded")
            
            if not chunk:
                continue
            
            # Enforce size limit DURING streaming (not after)
            if total_size + len(chunk) > max_bytes:
                result["html_capture_status"] = "size_exceeded"
                result["html_size_bytes"] = total_size + len(chunk)
                result["html_capture_error"] = f"HTML size exceeds limit {max_bytes} bytes"
                return result
            
            chunks.append(chunk)
            total_size += len(chunk)
        
        # Decode collected bytes
        html_bytes = b"".join(chunks)
        result["html_size_bytes"] = total_size
        
        # Handle encoding safely - never crash on invalid UTF-8
        try:
            result["html_content"] = html_bytes.decode(encoding, errors="replace")
        except Exception as decode_err:
            # Fallback to UTF-8 with replacement if declared encoding fails
            result["html_content"] = html_bytes.decode("utf-8", errors="replace")
            result["html_encoding"] = "utf-8"
        
        result["html_capture_status"] = "success"
        return result
        
    except requests.Timeout:
        # Propagate timeout to caller
        raise
    except Exception as exc:
        result["html_capture_status"] = "failed"
        result["html_capture_error"] = str(exc)
        return result


def unwrap_url(
    url: str,
    max_redirects: int = 5,
    timeout: int = 5,
    use_browser: bool = False,
    total_timeout: float | None = None,
    capture_html: bool = False,
) -> dict:
    """
    Safely resolve a URL's redirect chain.

    HTTP redirects are followed manually with bounded per-request and total
    timeouts. Browser navigation remains opt-in and is not used by the main scan.
    
    Args:
        url: URL to analyze
        max_redirects: Maximum redirects to follow (default: 5)
        timeout: Per-request timeout in seconds (default: 5)
        use_browser: Enable browser-based JavaScript redirect detection (default: False)
        total_timeout: Total resolution budget in seconds (default: 30)
        capture_html: Capture HTML content from final destination (default: False)
        
    Returns:
        dict with keys:
            - original_url: str
            - final_url: str
            - redirect_chain: list[dict]
            - num_redirects: int
            - loop_detected: bool
            - suspicious_redirects: bool
            - errors: list[str]
            - resolution_state: str
            - blocked_reason: str | None
            
            When capture_html=True, additional keys:
            - html_content: str | None (HTML text, None if capture failed)
            - html_size_bytes: int (actual bytes read, 0 if capture failed)
            - html_content_type: str | None (Content-Type header value)
            - html_encoding: str | None (detected/declared encoding)
            - html_capture_status: str ("success" | "failed" | "not_requested" | "size_exceeded" | "invalid_content_type")
            - html_capture_error: str | None (error message if capture failed)
    """
    if total_timeout is None:
        total_timeout = _DEFAULT_TOTAL_TIMEOUT

    path = []
    errors = []
    blocked_reason = None
    loop_detected = False
    resolution_state = "failed"
    html_capture_result = None  # Track HTML capture result
    # M37: pinned session — DNS is resolved+validated at connect time and the
    # socket dials a validated literal IP, closing the rebinding TOCTOU.
    session = pinned_requests_session()
    session.headers.update({"User-Agent": "PhishGuard/1.0 (+https://phishguard.local)"})

    current = url
    seen = set()
    redirects_followed = 0
    deadline = time.monotonic() + max(0.0, total_timeout)

    try:
        while True:
            if time.monotonic() >= deadline:
                errors.append("total_timeout:redirect resolution budget exceeded")
                resolution_state = "failed"
                break

            if current in seen:
                path.append({"url": current, "status_code": None, "note": "loop_detected"})
                loop_detected = True
                resolution_state = "loop"
                break
            seen.add(current)

            try:
                validate_url_for_fetch(current)
            except ValueError as exc:
                blocked_reason = str(exc)
                errors.append(f"unsafe_url:{blocked_reason}")
                path.append({"url": current, "status_code": None, "note": "unsafe_url"})
                resolution_state = "blocked"
                break

            response = None
            try:
                remaining = max(0.001, deadline - time.monotonic())
                response = session.get(
                    current,
                    allow_redirects=False,
                    timeout=min(timeout, remaining),
                    stream=True,
                )
                status = response.status_code
            except requests.Timeout as exc:
                errors.append(f"request_timeout:{exc}")
                path.append({"url": current, "status_code": None, "note": "request_timeout"})
                resolution_state = "failed"
                break
            except UnsafeDestinationError as exc:
                # DNS flipped to a disallowed address between validation and
                # connect — fail closed as a blocked destination.
                errors.append(f"unsafe_destination:{exc}")
                path.append({"url": current, "status_code": None, "note": "unsafe_url"})
                blocked_reason = str(exc)
                resolution_state = "blocked"
                break
            except Exception as exc:
                errors.append(f"request_error:{exc}")
                path.append({"url": current, "status_code": None, "note": "request_failed"})
                resolution_state = "failed"
                break

            path.append({"url": current, "status_code": status})

            try:
                if status in (301, 302, 303, 307, 308):
                    location = response.headers.get("Location")
                    if not location:
                        resolution_state = "completed"
                        break

                    next_url = urljoin(current, location)
                    if redirects_followed >= max_redirects:
                        errors.append("redirect_limit_exceeded:max_redirects reached")
                        path[-1]["note"] = "redirect_limit_exceeded"
                        resolution_state = "limit_exceeded"
                        break

                    try:
                        validate_url_for_fetch(next_url)
                    except ValueError as exc:
                        blocked_reason = str(exc)
                        errors.append(f"unsafe_redirect:{blocked_reason}")
                        path.append({"url": next_url, "status_code": None, "note": "unsafe_redirect"})
                        resolution_state = "blocked"
                        break

                    current = next_url
                    redirects_followed += 1
                    continue

                # Handle meta-refresh detection and HTML capture
                # When capture_html=True: capture full HTML, then check for meta-refresh
                # When capture_html=False: only read prefix for meta-refresh detection
                
                local_html_capture = None
                partial_body = None
                
                if capture_html:
                    # Capture full HTML content
                    local_html_capture = _capture_html_content(response, deadline=deadline)
                    if local_html_capture["html_capture_status"] == "success":
                        # Check for meta-refresh in the captured HTML
                        partial_body = local_html_capture["html_content"][:_META_REFRESH_MAX_BYTES]
                    else:
                        # HTML capture failed - still check for meta-refresh with prefix
                        partial_body = _read_response_prefix(response, deadline=deadline).decode("utf-8", errors="ignore")
                else:
                    # Only read prefix for meta-refresh detection
                    partial_body = _read_response_prefix(response, deadline=deadline).decode("utf-8", errors="ignore")
                
                meta_url = _extract_meta_refresh(partial_body) if partial_body else None
                
                if meta_url:
                    next_url = urljoin(current, meta_url)
                    if redirects_followed >= max_redirects:
                        errors.append("redirect_limit_exceeded:max_redirects reached")
                        path[-1]["note"] = "redirect_limit_exceeded"
                        resolution_state = "limit_exceeded"
                        break

                    try:
                        validate_url_for_fetch(next_url)
                    except ValueError as exc:
                        blocked_reason = str(exc)
                        errors.append(f"unsafe_meta_refresh:{blocked_reason}")
                        path[-1]["note"] = "unsafe_meta_refresh"
                        resolution_state = "blocked"
                        break

                    path[-1]["note"] = "meta_refresh"
                    current = next_url
                    redirects_followed += 1
                    # Note: HTML capture is discarded when meta-refresh is detected
                    # This is intentional - we want HTML from the final destination
                    continue

                # Final destination reached - no more redirects
                # Store HTML capture result for return if we captured HTML
                if local_html_capture:
                    html_capture_result = local_html_capture
                
                resolution_state = "completed"
                break
            except requests.Timeout as exc:
                if "total resolution budget" in str(exc):
                    errors.append(f"total_timeout:{exc}")
                    path[-1]["note"] = "total_timeout"
                else:
                    errors.append(f"response_timeout:{exc}")
                    path[-1]["note"] = "response_timeout"
                resolution_state = "failed"
                break
            except Exception as exc:
                errors.append(f"response_read_error:{exc}")
                path[-1]["note"] = "response_read_failed"
                resolution_state = "failed"
                break
            finally:
                if response is not None:
                    try:
                        response.close()
                    except Exception:
                        pass
    except Exception as exc:
        errors.append(f"unwrap_error:{exc}")
        resolution_state = "failed"

    final_url = current

    if use_browser and resolution_state == "completed":
        try:
            validate_url_for_fetch(final_url)
            # Lazy-import Selenium — only required when browser mode is enabled.
            from selenium import webdriver
            from selenium.webdriver.chrome.options import Options
            from selenium.webdriver.chrome.service import Service
            from webdriver_manager.chrome import ChromeDriverManager

            chrome_options = Options()
            chrome_options.add_argument("--headless=new" if hasattr(Options(), "add_argument") else "--headless")
            chrome_options.add_argument("--no-sandbox")
            chrome_options.add_argument("--disable-dev-shm-usage")
            chrome_options.add_argument("--disable-gpu")

            driver = webdriver.Chrome(service=Service(ChromeDriverManager().install()), options=chrome_options)
            try:
                driver.set_page_load_timeout(timeout)
                driver.get(final_url)
                time.sleep(1.5)
                current_browser_url = driver.current_url
                if current_browser_url and current_browser_url != final_url:
                    validate_url_for_fetch(current_browser_url)
                    path.append({"url": current_browser_url, "status_code": "JS/Meta"})
                    final_url = current_browser_url
            finally:
                driver.quit()
        except ImportError as exc:
            errors.append(f"browser_error:Selenium not installed: {exc}")
            resolution_state = "unavailable"
        except ValueError as exc:
            blocked_reason = str(exc)
            errors.append(f"unsafe_browser_url:{blocked_reason}")
            resolution_state = "blocked"
        except Exception as exc:
            errors.append(f"browser_error:{exc}")
            resolution_state = "unavailable"

    suspicious = len(path) >= 3 or loop_detected
    
    # Build base result
    result = {
        "original_url": url,
        "final_url": final_url,
        "redirect_chain": path,
        "num_redirects": max(0, len(path) - 1),
        "loop_detected": bool(loop_detected),
        "suspicious_redirects": suspicious,
        "errors": errors,
        "resolution_state": resolution_state,
        "blocked_reason": blocked_reason,
    }
    
    # Add HTML capture fields when capture_html=True
    if capture_html:
        if html_capture_result:
            # HTML capture was attempted and may have succeeded or failed
            result["html_content"] = html_capture_result.get("html_content")
            result["html_size_bytes"] = html_capture_result.get("html_size_bytes", 0)
            result["html_content_type"] = html_capture_result.get("html_content_type")
            result["html_encoding"] = html_capture_result.get("html_encoding")
            result["html_capture_status"] = html_capture_result.get("html_capture_status", "failed")
            result["html_capture_error"] = html_capture_result.get("html_capture_error")
        else:
            # HTML capture was requested but not attempted (e.g., resolution failed before final destination)
            result["html_content"] = None
            result["html_size_bytes"] = 0
            result["html_content_type"] = None
            result["html_encoding"] = None
            result["html_capture_status"] = "not_captured"
            result["html_capture_error"] = f"Resolution did not reach final destination (state: {resolution_state})"
    
    return result
