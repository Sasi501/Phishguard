"""
PhishGuard Aegis — Phase II shared scan-context builder.

Builds a single ``ScanContext`` dict consumed by the Phase II modules
(Campaign DNA, Behaviour Change, Predictive Intelligence, Forensics) so each
module reuses the same underlying evidence instead of re-fetching pages.

The context is assembled from existing Phase I services only:

* ``domain_module.domain_service.analyze_domain`` (redirect chain, domain
  intelligence, TI details, optional secure HTML capture)
* ``credential_module.risk_engine.CredentialRiskEngine`` (credential forms)
* ``domain_module.url_sanitizer`` for safe URL fields in reports

HTML content is used transiently for analysis and is NEVER persisted or
returned to API clients.
"""

import logging
from typing import Any, Optional
from urllib.parse import urlparse

from infra_module import inference_pool as _inference_pool

logger = logging.getLogger("phishguard.phase2_context")


def _registrable_domain(url: str) -> str:
    try:
        from domain_module.domain_intelligence import _get_registrable_domain
        return _get_registrable_domain(url)[0]
    except Exception:
        try:
            host = urlparse(url).netloc.split(":")[0].lower()
            parts = host.split(".")
            return ".".join(parts[-2:]) if len(parts) >= 2 else host
        except Exception:
            return url


async def build_scan_context(url: str, include_html: bool = True,
                             include_infra: Optional[bool] = None) -> dict[str, Any]:
    """Run the Phase I analysis stack once and return a Phase II context.

    ``include_infra`` enables M31 infrastructure collection (DNS/ASN/TLS +
    change monitoring).  Defaults to the ``PHISHGUARD_INFRA_COLLECT`` env flag
    so the added latency is opt-in; failures degrade to ``unavailable``
    states, never fabricated data.

    Returns a dict with keys:
        url, final_url, registrable_domain, hostname,
        domain_result, redirect_analysis, metadata, ti_details,
        domain_score, domain_signals, guardian (assessment or None),
        html_available (bool), errors (list),
        infrastructure (dict|None), infra_changes (dict|None)
    """
    ctx: dict[str, Any] = {
        "url": url,
        "final_url": url,
        "registrable_domain": _registrable_domain(url),
        "hostname": "",
        "domain_result": None,
        "redirect_analysis": None,
        "metadata": {},
        "ti_details": None,
        "domain_score": None,
        "domain_signals": [],
        "guardian": None,
        "html_available": False,
        "infrastructure": None,
        "infra_changes": None,
        "errors": [],
    }
    try:
        ctx["hostname"] = urlparse(url).netloc.split(":")[0].lower()
    except Exception:
        pass

    # 1. Domain intelligence + redirect chain + optional HTML capture
    domain_result = None
    try:
        from domain_module.domain_service import analyze_domain
        # analyze_domain is fully synchronous (blocking HTTP/DNS/whois) —
        # it MUST run on the bounded inference pool or it stalls the event
        # loop (and every other request) for the whole fetch+parse.
        domain_result = await _inference_pool.run_inference(
            analyze_domain, url, include_html=include_html)
    except Exception as exc:
        logger.warning("Phase II context: analyze_domain failed for %s: %s", url, exc)
        ctx["errors"].append("domain_analysis_failed")

    if domain_result:
        ctx["domain_result"] = domain_result
        ctx["redirect_analysis"] = domain_result.get("redirect_analysis") or {}
        ctx["final_url"] = (
            ctx["redirect_analysis"].get("final_url")
            or domain_result.get("final_url")
            or url
        )
        ctx["metadata"] = domain_result.get("metadata") or {}
        ctx["domain_signals"] = domain_result.get("domain_signals") or []
        score = domain_result.get("domain_score")
        ctx["domain_score"] = float(score) if isinstance(score, (int, float)) else None
        ctx["ti_details"] = (
            domain_result.get("ti_details")
            or (ctx["metadata"].get("ti_summary"))
            or {}
        )
        # Recompute registrable domain from the final URL when redirects moved host
        ctx["registrable_domain"] = _registrable_domain(ctx["final_url"])
        try:
            ctx["hostname"] = urlparse(ctx["final_url"]).netloc.split(":")[0].lower()
        except Exception:
            pass

        # M31 — Infrastructure intelligence (opt-in via include_infra/env).
        if include_infra is None:
            import os as _os
            include_infra = _os.environ.get(
                "PHISHGUARD_INFRA_COLLECT", "").strip().lower() in ("1", "true", "yes")
        if include_infra:
            try:
                from infra_module.service import collect_and_record
                infra_result = await collect_and_record(
                    ctx["final_url"] or url,
                    ti_details=ctx.get("ti_details"))
                ctx["infrastructure"] = infra_result.get("report")
                ctx["infra_changes"] = infra_result.get("diff")
                ctx["network_analysis"] = infra_result.get("network_analysis")
            except Exception as exc:
                logger.warning("Phase II context: infra collection failed for %s: %s", url, exc)
                ctx["errors"].append("infra_failed")

        # 2. Credential Guardian on captured HTML (transient — never persisted)
        html = domain_result.get("html_content")
        if html:
            ctx["html_available"] = True
            # Content hash for change detection — raw HTML is never retained.
            try:
                import hashlib
                normalized = " ".join(str(html).split())
                ctx["html_hash"] = hashlib.sha256(normalized.encode("utf-8", "ignore")).hexdigest()
                ctx["html_size"] = len(html)
            except Exception:
                pass
            try:
                from credential_module.risk_engine import CredentialRiskEngine
                engine = CredentialRiskEngine()
                # BeautifulSoup parse is CPU-bound — keep it off the loop.
                ctx["guardian"] = await _inference_pool.run_inference(
                    engine.assess_page,
                    page_url=ctx["final_url"], html_content=html,
                )
            except Exception as exc:
                logger.warning("Phase II context: guardian failed for %s: %s", url, exc)
                ctx["errors"].append("guardian_failed")

            # M28 — Advanced detection (DOM/JS/brand/redirect/credential-behaviour).
            # Static analysis over the transient HTML; evidence-only, additive.
            try:
                from advanced_module.service import run_advanced_detection
                ctx["advanced_detection"] = await _inference_pool.run_inference(
                    run_advanced_detection,
                    html=html,
                    page_url=ctx["final_url"],
                    original_url=url,
                    redirect_analysis=ctx["redirect_analysis"],
                    guardian=ctx.get("guardian"),
                    metadata=ctx.get("metadata"),
                    context={
                        "ti_details": ctx.get("ti_details"),
                        "domain_signals": ctx.get("domain_signals"),
                        "registrable_domain": ctx.get("registrable_domain"),
                    },
                )
            except Exception as exc:
                logger.warning("Phase II context: advanced detection failed for %s: %s", url, exc)
                ctx["errors"].append("advanced_detection_failed")

    if "advanced_detection" not in ctx:
        # Explicit unavailable state — never silently absent.
        ctx["advanced_detection"] = {
            "schema_version": "1.0",
            "status": "unavailable",
            "reason": "no_html_captured" if not ctx.get("html_available") else "not_run",
            "detectors": {},
            "overall": {"detectors_completed": 0, "detectors_total": 0,
                        "total_signals": 0, "high_severity_signals": 0,
                        "elapsed_ms": 0.0},
        }

    return ctx


def extract_form_hosts(ctx: dict[str, Any]) -> list[str]:
    """Collect distinct form-action hostnames seen by the Guardian."""
    hosts: set[str] = set()
    guardian = ctx.get("guardian") or {}
    for form in guardian.get("form_assessments", []) or []:
        url_ev = form.get("url_evidence") or {}
        origin = url_ev.get("origin_comparison") or {}
        host = origin.get("action_hostname")
        if host:
            hosts.add(host.lower())
    return sorted(hosts)


def extract_redirect_hosts(ctx: dict[str, Any]) -> list[str]:
    """Distinct hostnames appearing in the redirect chain."""
    hosts: set[str] = set()
    ra = ctx.get("redirect_analysis") or {}
    for hop in ra.get("redirect_chain") or []:
        u = hop.get("url") if isinstance(hop, dict) else hop
        if not u:
            continue
        try:
            h = urlparse(u).netloc.split(":")[0].lower()
            if h:
                hosts.add(h)
        except Exception:
            continue
    return sorted(hosts)
