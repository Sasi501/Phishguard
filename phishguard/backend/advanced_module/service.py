"""
M28 — Advanced detection orchestrator.

Runs all M28 detectors over the HTML already captured by the Phase I domain
pipeline (transient — never persisted) plus existing redirect/Guardian
metadata. Each detector is isolated: one failure cannot break the others,
and the whole block is additive evidence for Phase II / forensics.
"""

import time
from typing import Any, Optional

from .contract import DETECTOR_VERSION, failed, now_ms

ADVANCED_MODULE_VERSION = "1.0.0"


def run_advanced_detection(
    html: Optional[str],
    page_url: str = "",
    original_url: str = "",
    redirect_analysis: Optional[dict] = None,
    guardian: Optional[dict] = None,
    metadata: Optional[dict] = None,
    dom_result: Optional[dict] = None,
    js_result: Optional[dict] = None,
    soup=None,
    context: Optional[dict] = None,
) -> dict[str, Any]:
    """Execute all advanced detectors; return the shared result envelope.

    ``soup`` may be injected (parsed once by the caller) to avoid re-parsing;
    detectors fall back to parsing internally when it is None.
    """
    started = now_ms()
    detectors: dict[str, Any] = {}

    def _run(det_id: str, fn):
        try:
            detectors[det_id] = fn()
        except Exception as exc:  # detector isolation — never propagate
            detectors[det_id] = failed(det_id, f"unhandled: {exc}")

    _run("redirect_intel", lambda: _redirect(redirect_analysis, original_url or page_url))

    if html:
        # Parse once for detectors that accept a soup; dom_analyzer uses the
        # shared extract_forms path which parses internally regardless.
        if soup is None:
            try:
                from credential_module.html_parser import parse_html_safely
                soup = parse_html_safely(html)
            except Exception:
                soup = None  # detectors degrade to their own error paths
        _run("dom_behavior", lambda: _dom(html, page_url))
        _run("js_static", lambda: _js(html, page_url, soup))
        _run("brand_similarity", lambda: _brand(html, page_url, detectors, soup))
        _run("browser_intel", lambda: _browser(html, page_url, soup, context))
        _run("credential_behavior", lambda: _cred(
            guardian, detectors.get("dom_behavior"), detectors.get("js_static"), page_url))
    else:
        for det_id, reason in (
            ("dom_behavior", "no_html_captured"),
            ("js_static", "no_html_captured"),
            ("brand_similarity", "no_html_captured"),
            ("browser_intel", "no_html_captured"),
            ("credential_behavior", "no_credential_evidence"),
        ):
            from .contract import unavailable
            detectors[det_id] = unavailable(det_id, reason)

    # Overall roll-up (counts only — no score).
    total_signals = 0
    high_signals = 0
    completed = 0
    for d in detectors.values():
        m = d.get("metrics") or {}
        total_signals += int(m.get("signal_count") or len(d.get("signals") or []))
        high_signals += int(m.get("high_severity_count") or sum(
            1 for s in (d.get("signals") or []) if s.get("severity") in ("high", "critical")))
        if d.get("status") == "completed":
            completed += 1

    return {
        "schema_version": "1.0",
        "module_version": ADVANCED_MODULE_VERSION,
        "detector_contract_version": DETECTOR_VERSION,
        "status": "completed" if completed else "unavailable",
        "detectors": detectors,
        "overall": {
            "detectors_completed": completed,
            "detectors_total": len(detectors),
            "total_signals": total_signals,
            "high_severity_signals": high_signals,
            "elapsed_ms": round(now_ms() - started, 2),
        },
        "limitations": [
            "Advanced detectors emit labelled evidence signals only; they do not "
            "contribute to ensemble fusion scores.",
            "Static analysis cannot execute JavaScript, resolve CSS, or observe "
            "runtime network behaviour.",
        ],
    }


def _redirect(redirect_analysis, url):
    from .redirect_intel import analyze_redirects
    return analyze_redirects(redirect_analysis, url)


def _dom(html, page_url):
    from .dom_analyzer import analyze_dom
    return analyze_dom(html, page_url)


def _js(html, page_url, soup):
    from .js_analyzer import analyze_javascript
    return analyze_javascript(html, page_url, soup=soup)


def _brand(html, page_url, detectors, soup):
    from .brand_signals import analyze_brand_similarity
    dom = detectors.get("dom_behavior") or {}
    return analyze_brand_similarity(
        html, page_url, dom_metrics=dom.get("metrics"), soup=soup)


def _browser(html, page_url, soup, context):
    from .browser_intel import analyze_browser_intelligence
    return analyze_browser_intelligence(html, page_url, soup=soup,
                                        context=context)


def _cred(guardian, dom_result, js_result, page_url):
    from .credential_behavior import analyze_credential_behavior
    return analyze_credential_behavior(guardian, dom_result, js_result, page_url)
