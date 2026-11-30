"""
M28 — Redirect Intelligence Enhancement.

Pure-function analysis over the *existing* ``redirect_analysis`` evidence
produced by ``domain_module`` — no additional network fetches. Enriches the
redirect picture with chain-shape signals that the base analysis does not
surface individually: scheme downgrades, IP-literal hops, shortener hops,
open-redirect parameters, registrable-domain drift and meta-refresh use.

All hop URLs are already sanitised by ``domain_service._build_redirect_analysis``
before they reach this detector.
"""

import re
from typing import Any, Optional
from urllib.parse import parse_qsl, urlparse

from .contract import add_signal, base_result, finish

DETECTOR_ID = "redirect_intel"

# Query parameters commonly abused for open-redirect / token laundering.
_OPEN_REDIRECT_PARAMS = {
    "url", "u", "redirect", "redirect_uri", "redirect_url", "next", "continue",
    "target", "dest", "destination", "return", "returnto", "return_to",
    "goto", "out", "to", "r", "redir", "forward", "forwarded", "callback",
    "continue_url", "redirect_to",
}

_LONG_CHAIN_THRESHOLD = 5
_CROSS_DOMAIN_THRESHOLD = 3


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


def _is_ip_literal(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except Exception:
        return False


def analyze_redirects(
    redirect_analysis: Optional[dict],
    original_url: str = "",
) -> dict[str, Any]:
    if not redirect_analysis:
        res = base_result(DETECTOR_ID)
        res["status"] = "unavailable"
        res["reason"] = "no_redirect_analysis"
        return res

    res = base_result(DETECTOR_ID)
    chain = redirect_analysis.get("redirect_chain") or []
    metrics: dict[str, Any] = {
        "hop_count": len(chain),
        "num_redirects": redirect_analysis.get("num_redirects"),
        "resolution_state": redirect_analysis.get("resolution_state"),
        "loop_detected": bool(redirect_analysis.get("loop_detected")),
        "has_meta_refresh": bool(redirect_analysis.get("has_meta_refresh")),
        "suspicious_redirects": bool(redirect_analysis.get("suspicious_redirects")),
    }
    res["metrics"] = metrics

    if redirect_analysis.get("resolution_state") == "blocked":
        add_signal(res, "redirect_blocked", "info",
                   "Redirect resolution was blocked by SSRF protection.",
                   {"blocked_reason_present": bool(redirect_analysis.get("blocked_reason"))})
    if redirect_analysis.get("loop_detected"):
        add_signal(res, "redirect_loop", "medium",
                   "Redirect loop detected in chain.")
    if metrics["has_meta_refresh"]:
        add_signal(res, "meta_refresh_redirect", "low",
                   "Redirect chain includes a meta-refresh hop.")

    orig_host = _host_of(original_url or redirect_analysis.get("original_url") or "")
    orig_reg = _registrable(orig_host) if orig_host else ""

    cross_domain_hops = 0
    scheme_downgrades = 0
    ip_literal_hops = 0
    shortener_hops = 0
    open_redirect_params: set[str] = set()
    seen_hosts: set[str] = set()
    host_changes = 0
    prev_reg = orig_reg

    try:
        from domain_module.shortener_expander import is_likely_shortener
    except Exception:
        is_likely_shortener = lambda h: False  # noqa: E731

    prev_scheme = ""
    for hop in chain[:50]:
        u = hop.get("url") if isinstance(hop, dict) else hop
        if not u:
            continue
        try:
            pu = urlparse(u)
        except Exception:
            continue
        host = (pu.hostname or "").lower()
        scheme = (pu.scheme or "").lower()
        if not host:
            continue
        seen_hosts.add(host)
        reg = _registrable(host)

        if orig_reg and reg and reg != orig_reg:
            host_changes += 1
        if prev_reg and reg != prev_reg:
            cross_domain_hops += 1
        prev_reg = reg

        if prev_scheme == "https" and scheme == "http":
            scheme_downgrades += 1
        prev_scheme = scheme or prev_scheme

        if _is_ip_literal(host):
            ip_literal_hops += 1
        if is_likely_shortener(u):
            shortener_hops += 1

        # Open-redirect parameter inspection (bounded).
        try:
            for key, _val in parse_qsl(pu.query, keep_blank_values=True)[:50]:
                if key.lower() in _OPEN_REDIRECT_PARAMS:
                    open_redirect_params.add(key.lower())
        except Exception:
            pass

    metrics.update({
        "unique_hosts": len(seen_hosts),
        "cross_domain_hops": cross_domain_hops,
        "registrable_domain_changes": host_changes,
        "scheme_downgrades": scheme_downgrades,
        "ip_literal_hops": ip_literal_hops,
        "shortener_hops": shortener_hops,
        "open_redirect_params": sorted(open_redirect_params)[:20],
    })

    if len(chain) > _LONG_CHAIN_THRESHOLD:
        add_signal(res, "long_redirect_chain", "low",
                   f"{len(chain)}-hop redirect chain — longer than typical navigation.",
                   {"hops": len(chain)})
    if cross_domain_hops >= _CROSS_DOMAIN_THRESHOLD:
        add_signal(res, "multi_domain_redirect_chain", "medium",
                   f"Chain crosses {cross_domain_hops} registrable-domain boundaries.",
                   {"cross_domain_hops": cross_domain_hops})
    elif host_changes and orig_reg:
        final_host = _host_of(redirect_analysis.get("final_url") or "")
        final_reg = _registrable(final_host) if final_host else ""
        if final_reg and final_reg != orig_reg:
            add_signal(res, "cross_domain_destination", "medium",
                       "Redirect destination is on a different registrable domain than the submitted URL.",
                       {"original_registrable": orig_reg, "final_registrable": final_reg})
    if scheme_downgrades:
        add_signal(res, "https_to_http_downgrade", "medium",
                   f"{scheme_downgrades} HTTPS→HTTP downgrade(s) in redirect chain.",
                   {"downgrades": scheme_downgrades})
    if ip_literal_hops:
        add_signal(res, "ip_literal_redirect_hop", "medium",
                   "Redirect chain includes IP-literal host(s) — common in phishing infrastructure.",
                   {"ip_literal_hops": ip_literal_hops})
    if shortener_hops:
        add_signal(res, "shortener_hop", "low",
                   "Chain includes known URL-shortener hop(s).",
                   {"shortener_hops": shortener_hops})
    if open_redirect_params:
        add_signal(res, "open_redirect_parameters", "medium",
                   "Redirect hop URL(s) carry open-redirect-style parameters.",
                   {"params": sorted(open_redirect_params)[:20]})

    res["limitations"].extend([
        "Analysis covers only the already-resolved redirect chain; timing, TLS details and "
        "per-hop content are not available in this evidence.",
        "Meta-refresh and JavaScript-driven redirects may be undercounted.",
    ])
    return finish(res)
