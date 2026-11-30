"""
M47 — Browser Runtime & Malicious JavaScript Intelligence.

Deep lexical/static analysis of page JavaScript for browser-based attack
techniques that complement the M28 ``js_static`` pattern scanner:

* credential harvesting & form hijacking
* suspicious event listeners (beyond plain input capture)
* obfuscation & packed payloads
* dynamic script/DOM injection
* clipboard abuse
* web storage abuse
* redirect manipulation
* browser fingerprinting
* anti-analysis / anti-debugging behaviour

SAFETY CONTRACT
---------------
* JavaScript is NEVER executed — pure regex/lexical analysis over source.
* No external script is fetched here (``js_static`` owns the bounded,
  env-gated fetch path); external ``src`` hosts are recorded as evidence.
* No credentials are collected — password references are counted, values
  are never read (the shared HTML parser already strips input values).
* No browser interaction — this module sees only the already-captured
  transient HTML.

Every signal carries confidence, provenance (detector id, signature id,
signature-set version, source, page host) and the detector-level
``limitations`` list. Signals are qualitative evidence, never scores.
"""

import re
from typing import Any, Optional
from urllib.parse import urlparse

from .contract import (
    MAX_HTML_INPUT_BYTES, MAX_HOSTS_REPORTED, MAX_INLINE_SCRIPT_BYTES,
    add_signal, base_result, failed, finish, unavailable,
)

DETECTOR_ID = "browser_intel"
SIGNATURE_SET_VERSION = "1.0.0"
DETECTOR_VERSION = "1.0.0"

# Confidence reflects pattern specificity: unique APIs (getBattery,
# execCommand) are "high"; generic tokens (localStorage) are "low".
# Tuple: (signature_id, category, severity, confidence, regex, detail)
_SIGNATURES: list[tuple[str, str, str, str, "re.Pattern", str]] = [
    # ── Credential harvesting ────────────────────────────────────────────
    ("cred_password_dom_ref", "credential_harvesting", "medium", "high",
     re.compile(r"(?:getElementById|querySelector(?:All)?)\s*\([^)]*pass|"
                r"\.elements\s*\[\s*['\"][^'\"]*pass|"
                r"getElementsByName\s*\(\s*['\"][^'\"]*pass", re.I),
     "Script queries DOM for password-like fields."),
    ("cred_submit_handler", "credential_harvesting", "medium", "medium",
     re.compile(r"addEventListener\s*\(\s*['\"]submit['\"]|"
                r"\.onsubmit\s*=|['\"]submit['\"]\s*,\s*function", re.I),
     "Script attaches submit interception — possible credential capture on form submit."),
    ("cred_input_serialise", "credential_harvesting", "high", "medium",
     re.compile(r"(?:serialize|JSON\.stringify|FormData)\s*\([^)]*(?:pass|form|input)|"
                r"new\s+FormData\s*\(", re.I),
     "Script serialises form/input data — consistent with credential exfiltration staging."),
    ("cred_autocomplete_strip", "credential_harvesting", "low", "low",
     re.compile(r"autocomplete\s*=\s*['\"]off['\"]|setAttribute\s*\(\s*['\"]autocomplete", re.I),
     "Script disables autocomplete — weak indicator, common on legit login pages."),

    # ── Form hijacking ───────────────────────────────────────────────────
    ("form_action_overwrite", "form_hijacking", "high", "high",
     re.compile(r"\.action\s*=[^=]|setAttribute\s*\(\s*['\"]action['\"]|"
                r"formaction|\.formaction\s*=", re.I),
     "Script rewrites form action/formaction — destination may differ from markup."),
    ("form_target_blank_inject", "form_hijacking", "low", "low",
     re.compile(r"\.target\s*=\s*['\"]_blank|setAttribute\s*\(\s*['\"]target", re.I),
     "Script sets form/link target — minor hijack-enabling primitive."),
    ("form_clone_inject", "form_hijacking", "medium", "medium",
     re.compile(r"cloneNode\s*\([^)]*\)[\s\S]{0,200}(?:appendChild|insertBefore)|"
                r"createElement\s*\(\s*['\"]form['\"]", re.I),
     "Script creates or clones form elements dynamically."),

    # ── Event listeners ──────────────────────────────────────────────────
    ("evt_clipboard_listeners", "event_listeners", "low", "medium",
     re.compile(r"addEventListener\s*\(\s*['\"](?:copy|paste|cut|clipboard)['\"]|"
                r"on(?:copy|paste|cut)\s*=", re.I),
     "Clipboard event listeners attached."),
    ("evt_visibility_blur", "event_listeners", "low", "low",
     re.compile(r"addEventListener\s*\(\s*['\"](?:visibilitychange|blur|focus|pagehide|beforeunload)['\"]", re.I),
     "Lifecycle/blur listeners — may gate behaviour on tab visibility."),
    ("evt_contextmenu_block", "event_listeners", "info", "medium",
     re.compile(r"addEventListener\s*\(\s*['\"]contextmenu['\"]|oncontextmenu\s*=\s*(?:function|\()", re.I),
     "Right-click suppression — anti-analysis UX signal."),

    # ── Obfuscation ──────────────────────────────────────────────────────
    ("obf_eval_blob", "obfuscation", "high", "high",
     re.compile(r"eval\s*\(\s*(?:atob|unescape|decodeURIComponent|\w+\()", re.I),
     "eval() wrapping a decoder — classic packed-payload shape."),
    ("obf_jsfuck_density", "obfuscation", "high", "high",
     re.compile(r"[\[\]\(\)\{\}!+]{120,}"),
     "Extreme bracket/operator density — JSFuck-style obfuscation."),
    ("obf_string_array", "obfuscation", "medium", "medium",
     re.compile(r"var\s+_0x[0-9a-fA-F]{4,}|function\s+_0x[0-9a-fA-F]{4,}\s*\(", re.I),
     "Hex-named identifier cluster — typical obfuscator.io output."),
    ("obf_charcode_chain", "obfuscation", "medium", "medium",
     re.compile(r"(?:String\.fromCharCode|\\x[0-9a-fA-F]{2})[\s\S]{0,80}(?:String\.fromCharCode|\\x[0-9a-fA-F]{2})"),
     "Chained character-code construction — string obfuscation."),
    ("obf_base64_exec", "obfuscation", "medium", "medium",
     re.compile(r"(?:atob|Base64)\s*\([^)]{40,}\)\s*\)?\s*;?\s*(?:eval|Function|setTimeout)", re.I),
     "Base64 blob feeding an executor."),

    # ── Dynamic injection ────────────────────────────────────────────────
    ("inj_script_element", "dynamic_injection", "high", "high",
     re.compile(r"createElement\s*\(\s*['\"]script['\"]|"
                r"document\.createElement\s*\(\s*['\"]script", re.I),
     "Script element created dynamically — remote code loading primitive."),
    ("inj_innerhtml_script", "dynamic_injection", "high", "medium",
     re.compile(r"innerHTML\s*=|outerHTML\s*=", re.I),
     "innerHTML/outerHTML assignment — markup injection sink (script may or may not survive)."),
    ("inj_document_write", "dynamic_injection", "low", "low",
     re.compile(r"document\.write(?:ln)?\s*\("),
     "document.write — legacy injection/document-rewrite primitive."),
    ("inj_src_assignment", "dynamic_injection", "medium", "medium",
     re.compile(r"\.src\s*=\s*[^=][^;]{0,120}(?:http|\/\/|\.js)", re.I),
     "Dynamic src assignment to script-like resource."),
    ("inj_import_dynamic", "dynamic_injection", "medium", "medium",
     re.compile(r"\bimport\s*\(\s*['\"`][^'\"`]+['\"`]\s*\)|"
                r"importScripts\s*\(", re.I),
     "Dynamic import()/importScripts — runtime module loading."),
    ("inj_iframe_inject", "dynamic_injection", "medium", "medium",
     re.compile(r"createElement\s*\(\s*['\"]iframe['\"]|"
                r"<iframe[^>]+src\s*=\s*['\"]?https?://", re.I),
     "Dynamically injected iframe — possible UI redress / credential overlay."),

    # ── Clipboard abuse ──────────────────────────────────────────────────
    ("clip_read", "clipboard", "medium", "high",
     re.compile(r"navigator\.clipboard\.readText|clipboard\.read\s*\(|"
                r"execCommand\s*\(\s*['\"]paste", re.I),
     "Clipboard READ access — unusual for phishing pages; possible crypto-wallet/seed theft pattern."),
    ("clip_write", "clipboard", "low", "low",
     re.compile(r"navigator\.clipboard\.writeText|clipboard\.write\s*\(|"
                r"execCommand\s*\(\s*['\"]copy", re.I),
     "Clipboard write — clipboard hijack (crypto-address swap) indicator."),

    # ── Storage access ───────────────────────────────────────────────────
    ("store_cred_keys", "storage", "medium", "medium",
     re.compile(r"(?:localStorage|sessionStorage)\.(?:setItem|getItem)\s*\([^)]*(?:pass|user|login|token|cred|email)", re.I),
     "Web storage accessed with credential-like keys."),
    ("store_cookie_write", "storage", "low", "low",
     re.compile(r"document\.cookie\s*=[^;]{20,}"),
     "Large cookie write — session/token planting indicator."),
    ("store_indexeddb", "storage", "low", "low",
     re.compile(r"indexedDB\.open\s*\("),
     "IndexedDB usage — persistent client-side storage."),

    # ── Redirect manipulation ────────────────────────────────────────────
    ("redir_location_set", "redirect_manipulation", "low", "low",
     re.compile(r"(?:window\.)?location\.(?:href|replace|assign)\s*=|"
                r"location\.replace\s*\(|location\.assign\s*\(", re.I),
     "Programmatic navigation — may bounce victims to credential pages."),
    ("redir_top_frame", "redirect_manipulation", "medium", "medium",
     re.compile(r"top\.location|window\.top\.location|parent\.location", re.I),
     "Cross-frame navigation — iframe-busting / frame hijack primitive."),
    ("redir_history_spoof", "redirect_manipulation", "low", "low",
     re.compile(r"history\.(?:pushState|replaceState)\s*\("),
     "History API manipulation — URL-bar spoofing support."),
    ("redir_meta_inject", "redirect_manipulation", "medium", "medium",
     re.compile(r"createElement\s*\(\s*['\"]meta['\"]|http-equiv", re.I),
     "Meta element created in script — possible refresh-tag injection."),

    # ── Browser fingerprinting ───────────────────────────────────────────
    ("fp_canvas", "fingerprinting", "medium", "high",
     re.compile(r"getContext\s*\(\s*['\"]2d['\"]|toDataURL\s*\([^)]*canvas|canvas\.toDataURL", re.I),
     "Canvas 2D readback — canvas fingerprinting primitive."),
    ("fp_webgl_vendor", "fingerprinting", "medium", "high",
     re.compile(r"UNMASKED_VENDOR_WEBGL|UNMASKED_RENDERER_WEBGL|getParameter\s*\(\s*['\"]", re.I),
     "WebGL parameter read — GPU/renderer fingerprinting."),
    ("fp_device_props", "fingerprinting", "low", "medium",
     re.compile(r"navigator\.(?:deviceMemory|hardwareConcurrency|userAgentData|plugins|mimeTypes|connection)", re.I),
     "Device-capability enumeration — fingerprinting surface."),
    ("fp_audio", "fingerprinting", "medium", "high",
     re.compile(r"OfflineAudioContext|AudioContext|createOscillator|getChannelData", re.I),
     "WebAudio graph usage — audio fingerprinting primitive."),
    ("fp_fonts", "fingerprinting", "low", "medium",
     re.compile(r"measureText\s*\(|offsetWidth[^;]{0,60}font|document\.fonts", re.I),
     "Font metric probing — font-fingerprint enumeration."),
    ("fp_battery", "fingerprinting", "medium", "high",
     re.compile(r"getBattery\s*\(|navigator\.battery", re.I),
     "Battery Status API — device fingerprinting."),
    ("fp_permissions", "fingerprinting", "low", "medium",
     re.compile(r"permissions\.query\s*\(", re.I),
     "Permissions API probing — fingerprinting/feature detection."),

    # ── Anti-analysis ────────────────────────────────────────────────────
    ("aa_debugger_stmt", "anti_analysis", "medium", "high",
     re.compile(r"\bdebugger\b"),
     "debugger statement(s) — anti-debugging or leftover instrumentation."),
    ("aa_devtools_detect", "anti_analysis", "high", "high",
     re.compile(r"outerWidth\s*-\s*innerWidth|outerHeight\s*-\s*innerHeight|"
                r"Firebug|__REACT_DEVTOOLS|devtools", re.I),
     "DevTools-detection heuristic — anti-analysis behaviour."),
    ("aa_console_timing", "anti_analysis", "low", "low",
     re.compile(r"console\.(?:log|debug|time|timeEnd)\s*\([^)]{0,80}(?:debugger|devtools|inspect)", re.I),
     "Console calls referencing devtools — possible environment probing."),
]

# Sort so the most severe signatures emit first (bounded signal list keeps
# the highest-value findings when the 25-signal cap is hit).
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SIGNATURES.sort(key=lambda s: -_SEVERITY_RANK.get(s[2], 0))

_PASSWORD_REF_RE = re.compile(
    r"\.password\b|type\s*=\s*['\"]?password|querySelector[^)]*password|"
    r"getElementById\(['\"][^'\"]*pass", re.I)
_NETWORK_RE = re.compile(
    r"\bfetch\s*\(|\bXMLHttpRequest\b|sendBeacon|\$\.(?:ajax|post|get)\b|"
    r"axios\.|new\s+Image\s*\(|\.src\s*=\s*[^;]{0,80}https?://", re.I)
_URL_LITERAL_RE = re.compile(r"https?://[^\s'\"<>(){}\[\]]{4,200}")
_PROXIMITY = 2000


def _extract_inline_js(soup) -> tuple[str, list[str]]:
    """Reuse the M28 bounded extractor: capped inline JS + external srcs."""
    from .js_analyzer import _extract_scripts
    return _extract_scripts(soup)


def _host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def _registrable(host: str) -> str:
    try:
        from domain_module.domain_intelligence import _get_registrable_domain
        return _get_registrable_domain(host)[0]
    except Exception:
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _exfil_correlation(js: str) -> list[dict]:
    """Password-reference positions within ±_PROXIMITY chars of a network
    API — heuristic credential-exfil correlation. Returns evidence dicts."""
    pw_pos = [m.start() for m in _PASSWORD_REF_RE.finditer(js)]
    net_pos = [m.start() for m in _NETWORK_RE.finditer(js)]
    hits = []
    for pp in pw_pos[:50]:
        for np_ in net_pos:
            if abs(np_ - pp) <= _PROXIMITY:
                hits.append({"password_ref_offset": pp,
                             "network_api_offset": np_,
                             "distance": abs(np_ - pp)})
                break
        if len(hits) >= 10:
            break
    return hits


def analyze_browser_intelligence(
    html: Optional[str],
    page_url: str = "",
    soup=None,
    context: Optional[dict] = None,
) -> dict[str, Any]:
    """M47 browser-JS intelligence detector. Evidence-only."""
    if not html:
        return unavailable(DETECTOR_ID, "no_html_captured")
    if not isinstance(html, str):
        return unavailable(DETECTOR_ID, "html_not_text")
    if len(html.encode("utf-8", "ignore")) > MAX_HTML_INPUT_BYTES:
        return unavailable(DETECTOR_ID, "html_exceeds_size_limit")

    if soup is None:
        try:
            from credential_module.html_parser import parse_html_safely
            soup = parse_html_safely(html)
        except Exception as exc:
            return failed(DETECTOR_ID, f"html_parse_failed: {exc}")

    res = base_result(DETECTOR_ID)
    res["detector_version"] = DETECTOR_VERSION
    res["metrics"]["signature_set_version"] = SIGNATURE_SET_VERSION

    page_host = _host_of(page_url)
    page_reg = _registrable(page_host) if page_host else ""

    inline_js, external_srcs = _extract_inline_js(soup)
    js_bytes = len(inline_js.encode("utf-8", "ignore"))
    res["metrics"].update({
        "inline_script_bytes": js_bytes,
        "inline_script_truncated": js_bytes >= MAX_INLINE_SCRIPT_BYTES,
        "external_script_count": len(external_srcs),
        "page_registrable_domain": page_reg,
    })
    if not inline_js.strip() and not external_srcs:
        res["status"] = "completed"
        res["metrics"]["signatures_matched"] = 0
        res["metrics"]["signature_hit_counts"] = {}
        res["limitations"].append("No inline or external scripts present.")
        return finish(res)

    # ── Signature scan ───────────────────────────────────────────────────
    sig_hits: dict[str, int] = {}
    for sig_id, category, severity, confidence, pattern, detail in _SIGNATURES:
        try:
            matches = list(pattern.finditer(inline_js))
        except Exception:
            continue
        if not matches:
            continue
        n = len(matches)
        sig_hits[sig_id] = n
        add_signal(
            res, f"{sig_id}@inline", severity,
            f"{detail} ({n} match{'es' if n != 1 else ''})",
            {"signature": sig_id, "signature_set_version": SIGNATURE_SET_VERSION,
             "category": category, "confidence": confidence,
             "matches": n, "source": "inline_script",
             "page_host": page_host},
        )
    res["metrics"]["signatures_matched"] = len(sig_hits)
    res["metrics"]["signature_hit_counts"] = sig_hits

    # ── Credential-exfil proximity correlation ───────────────────────────
    if inline_js:
        corr = _exfil_correlation(inline_js)
        if corr:
            add_signal(res, "cred_exfil_proximity@inline", "high",
                       "Password-field references appear within "
                       f"{_PROXIMITY} chars of network-submission APIs "
                       f"({len(corr)} correlated site(s)) — possible "
                       "real-time credential interception/exfiltration.",
                       {"correlations": corr[:10],
                        "signature_set_version": SIGNATURE_SET_VERSION,
                        "confidence": "medium",
                        "note": "Lexical proximity heuristic — not proof of exfiltration."})
            res["metrics"]["exfil_correlations"] = len(corr)

    # ── External endpoint extraction ─────────────────────────────────────
    endpoint_hosts: set[str] = set()
    for m in _URL_LITERAL_RE.finditer(inline_js):
        h = _host_of(m.group(0))
        if h:
            endpoint_hosts.add(h)
    third_party = sorted(
        h for h in endpoint_hosts
        if page_reg and _registrable(h) != page_reg)[:MAX_HOSTS_REPORTED]
    same_party = sorted(
        h for h in endpoint_hosts
        if not page_reg or _registrable(h) == page_reg)[:MAX_HOSTS_REPORTED]
    ext_script_hosts = sorted({
        _host_of(s) for s in external_srcs if _host_of(s)})[:MAX_HOSTS_REPORTED]
    res["metrics"].update({
        "js_endpoint_hosts": sorted(endpoint_hosts)[:MAX_HOSTS_REPORTED],
        "third_party_endpoint_hosts": third_party,
        "same_origin_endpoint_hosts": same_party,
        "external_script_hosts": ext_script_hosts,
    })
    if third_party:
        add_signal(res, "js_third_party_endpoints", "low",
                   "Script references absolute URLs on host(s) outside the "
                   "page's registrable domain — possible exfil/C2 endpoints.",
                   {"hosts": third_party,
                    "signature_set_version": SIGNATURE_SET_VERSION,
                    "confidence": "low",
                    "note": "Third-party endpoints are common on legit pages "
                            "(CDNs, analytics); evidence only."})

    # ── Cross-context correlation (Campaign DNA / TI / brand inputs) ─────
    ctx = context or {}
    ti_hits = int((ctx.get("ti_details") or {}).get("ti_hits") or 0)
    if ti_hits:
        res["metrics"]["context_ti_hits"] = ti_hits
        if third_party or ext_script_hosts:
            add_signal(res, "js_endpoints_with_ti_context", "info",
                       f"Page already has {ti_hits} threat-feed hit(s); JS "
                       "references additional external hosts not covered by "
                       "feed matching — correlation evidence for analysts.",
                       {"ti_hits": ti_hits,
                        "third_party_endpoints": third_party,
                        "external_script_hosts": ext_script_hosts})
    domain_signals = ctx.get("domain_signals") or []
    if domain_signals:
        res["metrics"]["context_domain_signal_count"] = len(domain_signals)

    # ── Category roll-up metrics ─────────────────────────────────────────
    cats: dict[str, int] = {}
    for sig_id, n in sig_hits.items():
        cat = next((c for s, c, *_ in _SIGNATURES if s == sig_id), "other")
        cats[cat] = cats.get(cat, 0) + n
    res["metrics"]["category_match_counts"] = cats

    res["limitations"].extend([
        "Lexical analysis only — JavaScript is never executed; dynamically "
        "constructed strings may evade regex signatures.",
        "External scripts are NOT fetched by this detector (bounded fetch "
        "lives in js_static behind PHISHGUARD_ADVANCED_FETCH_JS).",
        "Fingerprinting and storage APIs are legitimate on many sites — "
        "signals indicate capability, not intent.",
        "Proximity correlation is a heuristic window, not data-flow analysis.",
    ])
    return finish(res)
