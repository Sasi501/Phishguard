"""
M28 — DOM Behaviour Analysis (static, evidence-only).

Analyses the already-captured page HTML for structural risk indicators:
credential fields, hidden inputs, iframe/script embedding, base-tag hijack,
obfuscated markup attributes and DOM complexity anomalies.

SAFETY
------
* HTML is parsed exclusively through ``credential_module.html_parser``
  (lxml ``no_network``, entity-expansion limits, size caps). JavaScript is
  never executed and external resources are never fetched here.
* Input values are never collected — the shared parser already guarantees
  password values are excluded.
"""

import re
from typing import Any, Optional
from urllib.parse import urlparse

from .contract import (
    MAX_HOSTS_REPORTED, MAX_HTML_INPUT_BYTES, add_signal, base_result,
    failed, finish, unavailable,
)

DETECTOR_ID = "dom_behavior"

# DOM complexity thresholds (tunable; evidence signals, not verdicts).
LARGE_DOM_TAGS = 5000
VERY_LARGE_DOM_TAGS = 20000
MAX_IFRAMES_REPORTED = 10

_OBFUSCATION_RE = re.compile(r"(eval\s*\(|atob\s*\(|unescape\s*\(|fromcharcode)", re.I)
_JS_SCHEME_RE = re.compile(r"^\s*javascript\s*:", re.I)
_CREDENTIAL_NAME_RE = re.compile(
    r"(pass|pwd|user|login|email|mail|token|secret|credential|ssn|card)", re.I)


def _registrable(host: str) -> str:
    try:
        from domain_module.domain_intelligence import _get_registrable_domain
        return _get_registrable_domain(host)[0]
    except Exception:
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def _attr_has_js_scheme(value: Optional[str]) -> bool:
    return bool(value) and bool(_JS_SCHEME_RE.match(str(value)))


def analyze_dom(html: Optional[str], page_url: str = "") -> dict[str, Any]:
    """Run DOM behaviour analysis. ``html`` may be None → unavailable."""
    if not html:
        return unavailable(DETECTOR_ID, "no_html_captured")
    if not isinstance(html, str):
        return unavailable(DETECTOR_ID, "html_not_text")
    if len(html.encode("utf-8", "ignore")) > MAX_HTML_INPUT_BYTES:
        return unavailable(DETECTOR_ID, "html_exceeds_size_limit")

    try:
        from credential_module.html_parser import (
            detect_javascript_dependency, extract_forms, parse_html_safely,
        )
        soup = parse_html_safely(html)
    except Exception as exc:
        return failed(DETECTOR_ID, f"html_parse_failed: {exc}")

    res = base_result(DETECTOR_ID)
    page_host = _host_of(page_url)
    page_reg = _registrable(page_host) if page_host else ""

    metrics: dict[str, Any] = {}

    # ── Element census ──────────────────────────────────────────────────
    all_tags = soup.find_all(True)
    metrics["dom_node_count"] = len(all_tags)

    forms = []
    try:
        forms = extract_forms(html)
    except Exception:
        res["status"] = "partial"
        res["reason"] = "form_extraction_failed"

    password_inputs = 0
    hidden_credential_inputs = 0
    hidden_inputs = 0
    credential_named_hidden = 0
    forms_with_password = 0
    external_form_actions: set[str] = set()
    same_origin_actions = 0
    for form in forms:
        has_pw = False
        for inp in form.get("inputs") or []:
            itype = (inp.get("type") or "").lower()
            if itype == "password":
                password_inputs += 1
                has_pw = True
            if inp.get("is_hidden"):
                hidden_inputs += 1
                name = str(inp.get("name") or inp.get("id") or "")
                if _CREDENTIAL_NAME_RE.search(name):
                    credential_named_hidden += 1
                    hidden_credential_inputs += 1
        if has_pw:
            forms_with_password += 1
        action = (form.get("action") or "").strip()
        if action and not _attr_has_js_scheme(action):
            ahost = _host_of(action)
            if ahost:
                areg = _registrable(ahost)
                if page_reg and areg != page_reg:
                    external_form_actions.add(ahost)
                else:
                    same_origin_actions += 1

    metrics.update({
        "form_count": len(forms),
        "password_input_count": password_inputs,
        "forms_with_password": forms_with_password,
        "hidden_input_count": hidden_inputs,
        "hidden_credential_input_count": hidden_credential_inputs,
        "external_form_action_hosts": sorted(external_form_actions),
    })

    # ── Embedded content census ─────────────────────────────────────────
    iframes = soup.find_all("iframe")
    scripts = soup.find_all("script")
    inline_scripts = 0
    external_script_hosts: set[str] = set()
    external_resource_hosts: set[str] = set()  # script+link+img+iframe src
    for s in scripts[:2000]:
        src = s.get("src")
        if src:
            h = _host_of(src)
            if h:
                external_script_hosts.add(h)
        elif (s.string or s.get_text() or "").strip():
            inline_scripts += 1
    for tag, attr in (("iframe", "src"), ("img", "src"), ("link", "href")):
        for el in soup.find_all(tag)[:2000]:
            v = el.get(attr)
            h = _host_of(str(v)) if v else ""
            if h and page_host and _registrable(h) != page_reg:
                external_resource_hosts.add(h)
    for h in external_script_hosts:
        external_resource_hosts.add(h)

    metrics.update({
        "iframe_count": len(iframes),
        "script_count": len(scripts),
        "inline_script_count": inline_scripts,
        "external_script_hosts": sorted(external_script_hosts)[:MAX_HOSTS_REPORTED],
        "external_resource_host_count": len(external_resource_hosts),
    })

    # ── Signals ─────────────────────────────────────────────────────────
    if password_inputs:
        add_signal(res, "password_fields_present", "info",
                   f"{password_inputs} password field(s) across {forms_with_password} form(s).",
                   {"password_inputs": password_inputs,
                    "forms_with_password": forms_with_password})
    if password_inputs > 3:
        add_signal(res, "multiple_password_fields", "medium",
                   "Unusually many password fields — possible credential-stuffing or multi-step harvest page.",
                   {"password_inputs": password_inputs})
    if hidden_credential_inputs:
        add_signal(res, "hidden_credential_inputs", "medium",
                   "Hidden input(s) with credential-like names detected.",
                   {"count": hidden_credential_inputs})
    if external_form_actions:
        sev = "high" if forms_with_password else "medium"
        add_signal(res, "external_form_actions", sev,
                   "Form(s) submit credentials to host(s) different from the page domain.",
                   {"hosts": sorted(external_form_actions)[:MAX_HOSTS_REPORTED]})
    if iframes:
        sev = "low" if len(iframes) <= 3 else "medium"
        add_signal(res, "iframe_embeds", sev,
                   f"{len(iframes)} iframe(s) embedded; iframes can mask credential prompts.",
                   {"iframe_count": len(iframes)})
    if external_script_hosts:
        add_signal(res, "external_scripts", "info",
                   "Page loads script(s) from external host(s).",
                   {"hosts": sorted(external_script_hosts)[:MAX_HOSTS_REPORTED]})

    # Base-tag hijack: <base href> pointing off-domain rewrites all relative URLs.
    for base in soup.find_all("base")[:5]:
        href = base.get("href") or ""
        bh = _host_of(href)
        if bh and page_reg and _registrable(bh) != page_reg:
            add_signal(res, "base_tag_hijack", "medium",
                       "<base> tag points to a different registrable domain, rewriting relative URLs.",
                       {"base_host": bh})
            break

    # javascript: URIs in actionable attributes.
    js_uri_count = 0
    for el in all_tags[:8000]:
        for attr in ("href", "src", "action", "formaction", "xlink:href"):
            if _attr_has_js_scheme(el.get(attr)):
                js_uri_count += 1
                break
        if js_uri_count >= 10:
            break
    if js_uri_count:
        add_signal(res, "javascript_uri_attributes", "medium",
                   "javascript: URI(s) found in markup attributes.",
                   {"count": js_uri_count})

    # Obfuscation markers inside attribute values (bounded scan).
    obf_count = 0
    for el in all_tags[:8000]:
        for v in el.attrs.values():
            vals = v if isinstance(v, list) else [v]
            for item in vals:
                if isinstance(item, str) and _OBFUSCATION_RE.search(item):
                    obf_count += 1
                    break
            if obf_count >= 10:
                break
        if obf_count >= 10:
            break
    if obf_count:
        add_signal(res, "obfuscated_attributes", "medium",
                   "Markup attributes contain script-execution markers (eval/atob/unescape/fromCharCode).",
                   {"count": obf_count})

    # Meta refresh (defence-in-depth; redirect_intel covers chain detail).
    meta_refresh = sum(1 for m in soup.find_all("meta") if (m.get("http-equiv") or "").lower() == "refresh")
    if meta_refresh:
        add_signal(res, "meta_refresh_tag", "low",
                   "Page contains meta-refresh redirect(s).",
                   {"count": meta_refresh})

    # DOM complexity anomalies.
    if metrics["dom_node_count"] >= VERY_LARGE_DOM_TAGS:
        add_signal(res, "excessive_dom_size", "medium",
                   "Extremely large DOM — possible obfuscation or generated content.",
                   {"dom_node_count": metrics["dom_node_count"]})
    elif metrics["dom_node_count"] >= LARGE_DOM_TAGS:
        add_signal(res, "large_dom_size", "low",
                   "Large DOM size relative to typical pages.",
                   {"dom_node_count": metrics["dom_node_count"]})

    # Autofocus on password fields (markup scan — input dicts lack raw attrs).
    if re.search(r"<input[^>]+type=[\"']?password[\"']?[^>]*autofocus", html, re.I) or \
       re.search(r"<input[^>]+autofocus[^>]+type=[\"']?password", html, re.I):
        add_signal(res, "password_autofocus", "low",
                   "Password field uses autofocus — minor credential-harvest UX indicator.")

    # JS dependency warning (reuses Guardian-side detector).
    try:
        jsdep = detect_javascript_dependency(html)
        if jsdep.get("javascript_dependent"):
            res["metrics"]["javascript_dependent"] = True
            res["limitations"].append(
                "Page uses JavaScript form handling; static analysis may be incomplete.")
    except Exception:
        pass

    res["metrics"].update(metrics)
    res["limitations"].extend([
        "Static analysis only — no JavaScript execution, no CSS cascade, no external resource fetch.",
        "Hidden-field detection covers inline styles only; external stylesheets are not resolved.",
    ])
    res["metrics"]["same_origin_form_actions"] = same_origin_actions
    return finish(res)
