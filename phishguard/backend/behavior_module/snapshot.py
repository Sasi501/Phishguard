"""
Website Behaviour Change Detection — snapshot builder.

Produces a normalized, privacy-safe signature of an observed website:
content hash, form/field structure, submission destinations, redirect hosts,
domain-intelligence signals, TI hits and Guardian risk. Raw HTML and field
values are never stored.
"""

import hashlib
import time
from typing import Any

from phase2_context import extract_form_hosts, extract_redirect_hosts


def _form_signatures(guardian: dict | None) -> list[dict[str, Any]]:
    """Per-form structural signature: destination host + field categories."""
    sigs = []
    for form in (guardian or {}).get("form_assessments") or []:
        url_ev = form.get("url_evidence") or {}
        origin = url_ev.get("origin_comparison") or {}
        action_host = (origin.get("action_hostname") or "").lower() or None
        # Only keep categories that actually had detections.
        cf = (form.get("field_evidence") or {}).get("credential_fields") or {}
        cats = sorted(c for c, items in cf.items() if items)
        sigs.append({
            "action_host": action_host,
            "field_categories": cats,
            "has_credentials": bool(
                (form.get("field_evidence") or {}).get("has_credentials")
            ),
        })
    return sigs


def build_snapshot(ctx: dict[str, Any]) -> dict[str, Any]:
    """Build a normalized behaviour snapshot from a Phase II scan context."""
    guardian = ctx.get("guardian") or {}
    ti = ctx.get("ti_details") or {}

    return {
        "url": ctx.get("url"),
        "registrable_domain": ctx.get("registrable_domain"),
        "hostname": ctx.get("hostname"),
        "final_url": ctx.get("final_url"),
        "observed_at": time.time(),
        "html_hash": ctx.get("html_hash"),
        "html_size": ctx.get("html_size"),
        "forms": _form_signatures(ctx.get("guardian")),
        "redirect_hosts": extract_redirect_hosts(ctx),
        "form_hosts": extract_form_hosts(ctx),
        "domain_score": ctx.get("domain_score"),
        "domain_signals": sorted(ctx.get("domain_signals") or []),
        "ti_hits": int(ti.get("ti_hits") or 0),
        "ti_sources": sorted(ti.get("ti_sources") or []),
        "guardian_risk_score": guardian.get("overall_risk_score"),
        "guardian_credential_forms": guardian.get("credential_forms", 0),
        "guardian_analysis_status": guardian.get("analysis_status"),
        # M31 — infrastructure digest (absent when collection disabled/failed;
        # diff engine treats missing coverage honestly).
        "infrastructure": _infra_digest(ctx.get("infrastructure")),
    }


def _infra_digest(infra: dict | None) -> dict | None:
    """Compact infrastructure signature for change detection."""
    if not infra:
        return None
    dns = infra.get("dns") or {}
    tls = infra.get("tls") or {}

    def vals(key):
        v = (dns.get(key) or {}).get("value")
        return sorted(v) if isinstance(v, list) else []

    asns = sorted({
        (a.get("value") or {}).get("asn")
        for a in (infra.get("asn") or [])
        if isinstance(a, dict) and isinstance(a.get("value"), dict)
        and a["value"].get("asn") is not None
    })
    return {
        "ips": sorted(set(vals("a") + vals("aaaa"))),
        "nameservers": vals("ns"),
        "mx": vals("mx"),
        "asns": asns,
        "cert_fingerprint": tls.get("certificate_fingerprint"),
        "tls_issuer": (tls.get("issuer") or "").lower() or None,
        "observed_at": infra.get("observed_at"),
    }
