"""
M28 — Static JavaScript Risk Analysis.

Scans inline <script> bodies and (optionally, env-gated) a bounded number of
external scripts for risk *patterns*. JavaScript is NEVER executed — this is
purely lexical/static analysis over source text.

External script fetching is OFF by default (``PHISHGUARD_ADVANCED_FETCH_JS``)
because Phase II already performs one SSRF-validated page fetch; fetching
additional attacker-controlled resources expands the request surface. When
enabled, fetches reuse ``validate_url_for_fetch`` per hop, are capped at
``MAX_EXTERNAL_SCRIPTS`` scripts of ``MAX_EXTERNAL_SCRIPT_BYTES`` each with a
short timeout, and every fetched byte is treated as untrusted text.
"""

import os
import re
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse

from .contract import (
    EXTERNAL_SCRIPT_TIMEOUT, MAX_EXTERNAL_SCRIPT_BYTES,
    MAX_EXTERNAL_SCRIPTS, MAX_HOSTS_REPORTED,
    MAX_INLINE_SCRIPT_BYTES, add_signal,
    base_result, failed, finish, unavailable,
)

DETECTOR_ID = "js_static"

# Pattern → (signal_id, severity). All matches are lexical; severity reflects
# how strongly the pattern correlates with credential theft / evasion.
_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"\beval\s*\("), "js_eval_usage", "medium"),
    (re.compile(r"\bnew\s+Function\s*\("), "js_dynamic_function", "medium"),
    (re.compile(r"\batob\s*\("), "js_base64_decode", "low"),
    (re.compile(r"unescape\s*\(|decodeURIComponent\s*\("), "js_string_decode", "low"),
    (re.compile(r"String\.fromCharCode|\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}\\x"), "js_charcode_obfuscation", "medium"),
    (re.compile(r"document\.write(ln)?\s*\("), "js_document_write", "low"),
    (re.compile(r"navigator\.sendBeacon|\.sendBeacon\s*\("), "js_send_beacon", "medium"),
    (re.compile(r"\bfetch\s*\(|\bXMLHttpRequest\b|\$\.(ajax|post|get)\b|axios\.(post|get)"), "js_network_submission", "info"),
    (re.compile(r"addEventListener\s*\(\s*['\"](keydown|keypress|keyup|input)['\"]"), "js_input_listeners", "medium"),
    (re.compile(r"\.on(keydown|keypress|keyup|input)\s*="), "js_input_handler_props", "medium"),
    (re.compile(r"document\.cookie"), "js_cookie_access", "low"),
    (re.compile(r"localStorage|sessionStorage"), "js_web_storage_access", "info"),
    (re.compile(r"navigator\.credentials|credentials\.get\s*\("), "js_credential_api", "medium"),
    (re.compile(r"location\.(href|replace|assign)\s*=|location\.replace\s*\(|window\.open\s*\("), "js_navigation_redirect", "low"),
    (re.compile(r"WebSocket\s*\(|new\s+WebSocket"), "js_websocket", "info"),
    (re.compile(r"password['\"\s]*[=:]|\.password\b|type\s*=\s*['\"]?password|querySelector[^)]*password|getElementById\(['\"][^'\"]*pass", re.I), "js_password_reference", "medium"),
    (re.compile(r"setTimeout\s*\(\s*['\"]|setInterval\s*\(\s*['\"]"), "js_string_timer", "low"),
    (re.compile(r"while\s*\(\s*true\s*\)|for\s*\(\s*;;\s*\)"), "js_infinite_loop", "medium"),
]

_LONG_B64_RE = re.compile(r"['\"]([A-Za-z0-9+/=]{200,})['\"]")
_HIGH_ESCAPES_RE = re.compile(r"(\\x[0-9a-fA-F]{2}){20,}")


def _fetch_external_script(url: str) -> Optional[str]:
    """SSRF-guarded, bounded fetch of one external script. Returns text or None."""
    try:
        from domain_module.redirect_unwrapper import validate_url_for_fetch
        from netsec.pinning import pinned_requests_session
        safe_url = validate_url_for_fetch(url)
        with pinned_requests_session() as session:
            resp = session.get(
                safe_url, timeout=EXTERNAL_SCRIPT_TIMEOUT,
                headers={"User-Agent": "PhishGuard-StaticAnalysis/1.0"},
                stream=True, allow_redirects=False,
            )
            # Only direct 200 responses; redirects are not followed for scripts.
            if resp.status_code != 200:
                resp.close()
                return None
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if ctype and not any(t in ctype for t in ("javascript", "ecmascript", "text/plain", "application/octet-stream", "text/html")):
                resp.close()
                return None
            chunks, total = [], 0
            for chunk in resp.iter_content(8192):
                total += len(chunk)
                if total > MAX_EXTERNAL_SCRIPT_BYTES:
                    break
                chunks.append(chunk)
            resp.close()
            return b"".join(chunks).decode("utf-8", "ignore")
    except Exception:
        return None


def _external_fetch_enabled() -> bool:
    return os.environ.get("PHISHGUARD_ADVANCED_FETCH_JS", "0").lower() in ("1", "true", "yes")


def _extract_scripts(soup) -> tuple[str, list[str]]:
    """Return (inline_js_concatenated, external_srcs) with hard caps."""
    inline_parts: list[str] = []
    external: list[str] = []
    inline_bytes = 0
    for s in soup.find_all("script")[:500]:
        src = s.get("src")
        if src:
            external.append(str(src))
            continue
        text = s.string if s.string is not None else s.get_text()
        if text and text.strip():
            encoded = text.encode("utf-8", "ignore")
            if inline_bytes + len(encoded) > MAX_INLINE_SCRIPT_BYTES:
                break
            inline_parts.append(text)
            inline_bytes += len(encoded)
    return "\n".join(inline_parts), external[:MAX_EXTERNAL_SCRIPTS * 4]


def _scan_text(res: dict, label: str, text: str, page_host: str) -> dict[str, int]:
    """Run all patterns over one script blob; returns hit counts per signal."""
    counts: dict[str, int] = {}
    for pattern, sid, sev in _PATTERNS:
        n = len(pattern.findall(text))
        if n:
            counts[sid] = counts.get(sid, 0) + n
            add_signal(res, f"{sid}@{label}", sev,
                       f"Static pattern '{sid}' matched {n}x in {label}.",
                       {"source": label, "matches": n})
    # Obfuscation density heuristics.
    b64 = _LONG_B64_RE.findall(text)
    if b64:
        add_signal(res, "js_long_base64_blobs@" + label, "medium",
                   f"{len(b64)} long base64-looking literal(s) in {label} (possible packed payload).",
                   {"source": label, "count": len(b64)})
        counts["js_long_base64_blobs"] = len(b64)
    if _HIGH_ESCAPES_RE.search(text):
        add_signal(res, "js_hex_escape_density@" + label, "medium",
                   f"Dense \\xNN escape sequences in {label} (possible obfuscated payload).",
                   {"source": label})
        counts["js_hex_escape_density"] = 1
    return counts


def analyze_javascript(
    html: Optional[str],
    page_url: str = "",
    soup=None,
    fetcher: Optional[Callable[[str], Optional[str]]] = None,
) -> dict[str, Any]:
    """Static JS risk analysis. ``fetcher`` may inject a script fetcher for tests."""
    if not html:
        return unavailable(DETECTOR_ID, "no_html_captured")

    if soup is None:
        try:
            from credential_module.html_parser import parse_html_safely
            soup = parse_html_safely(html)
        except Exception as exc:
            return failed(DETECTOR_ID, f"html_parse_failed: {exc}")

    res = base_result(DETECTOR_ID)
    page_host = ""
    try:
        page_host = (urlparse(page_url).hostname or "").lower()
    except Exception:
        pass

    inline_js, external_srcs = _extract_scripts(soup)
    metrics: dict[str, Any] = {
        "inline_script_bytes": len(inline_js.encode("utf-8", "ignore")),
        "external_script_count": len(external_srcs),
        "external_scripts_fetched": 0,
    }
    res["metrics"] = metrics

    pattern_counts: dict[str, int] = {}
    if inline_js.strip():
        for sid, n in _scan_text(res, "inline", inline_js, page_host).items():
            pattern_counts[sid] = pattern_counts.get(sid, 0) + n

    # External script handling: list hosts always; fetch only when enabled.
    ext_hosts: set[str] = set()
    for src in external_srcs:
        try:
            h = (urlparse(urljoin(page_url, src)).hostname or "").lower()
            if h:
                ext_hosts.add(h)
        except Exception:
            continue
    if ext_hosts:
        add_signal(res, "js_external_script_hosts", "info",
                   "Page references external script host(s); contents not executed or fetched by default.",
                   {"hosts": sorted(ext_hosts)[:MAX_HOSTS_REPORTED]})

    want_fetch = fetcher is not None or _external_fetch_enabled()
    fetcher = fetcher or _fetch_external_script
    fetched = 0
    if want_fetch and external_srcs:
        for src in external_srcs[:MAX_EXTERNAL_SCRIPTS]:
            try:
                abs_url = urljoin(page_url, src)
                # Never fetch non-http(s) or credential-bearing URLs.
                pu = urlparse(abs_url)
                if pu.scheme not in ("http", "https") or pu.username or pu.password:
                    continue
                text = fetcher(abs_url)
            except Exception:
                text = None
            if text:
                fetched += 1
                label = f"external:{(urlparse(abs_url).hostname or 'unknown')}"
                for sid, n in _scan_text(res, label, text[:MAX_EXTERNAL_SCRIPT_BYTES], page_host).items():
                    pattern_counts[sid] = pattern_counts.get(sid, 0) + n
        metrics["external_scripts_fetched"] = fetched
        if fetched < min(len(external_srcs), MAX_EXTERNAL_SCRIPTS):
            res["limitations"].append(
                "Some external scripts could not be fetched; static coverage is partial.")
    else:
        res["limitations"].append(
            "External script bodies were not fetched (PHISHGUARD_ADVANCED_FETCH_JS off); "
            "only inline scripts were analysed.")

    # Correlation upgrade: credential references + network submission in same blob
    # is a stronger harvesting indicator than either alone.
    cred = pattern_counts.get("js_password_reference", 0)
    net = sum(pattern_counts.get(k, 0) for k in
              ("js_network_submission", "js_send_beacon"))
    if cred and net:
        add_signal(res, "js_credential_exfil_correlation", "high",
                   "Script references password fields AND network submission APIs — "
                   "consistent with credential-exfiltration behaviour.",
                   {"password_refs": cred, "network_apis": net})
    if pattern_counts.get("js_input_listeners") or pattern_counts.get("js_input_handler_props"):
        add_signal(res, "js_input_capture", "low",
                   "Script attaches input/keystroke listeners — common in both legitimate "
                   "and malicious pages; corroborate with credential signals.",
                   {"listener_matches": pattern_counts.get("js_input_listeners", 0) +
                    pattern_counts.get("js_input_handler_props", 0)})

    res["metrics"]["pattern_counts"] = pattern_counts
    res["limitations"].append(
        "Lexical pattern matching only — obfuscated or dynamically generated code "
        "may evade detection; no JavaScript was executed.")
    return finish(res)
