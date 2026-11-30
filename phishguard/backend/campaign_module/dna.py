"""
Campaign DNA extraction.

Builds a structured "DNA" fingerprint for a scanned URL from evidence already
collected by Phase I engines and the Credential Guardian: infrastructure
(IPs, rDNS, TLS issuer, MX), URL structure, redirect hosts, form-action
hosts, impersonated-brand tokens, and page/form structure.

The DNA is deliberately multi-dimensional: campaign matching never relies on
URL similarity alone.
"""

import hashlib
import re
from typing import Any
from urllib.parse import urlparse

# Well-known brand tokens frequently impersonated by phishing kits. This is a
# detection aid, not a trust whitelist — a brand token in a hostname is a
# *signal*, never proof of legitimacy or impersonation by itself.
BRAND_TOKENS = {
    "paypal", "microsoft", "google", "apple", "icloud", "amazon", "aws",
    "netflix", "facebook", "instagram", "whatsapp", "meta", "linkedin",
    "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc", "barclays",
    "binance", "coinbase", "kraken", "metamask", "trustwallet",
    "dropbox", "docusign", "adobe", "zoom", "slack", "spotify", "netflix",
    "ebay", "shopify", "stripe", "wise", "revolut", "paypal", "venmo",
}

_URL_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = {
    "the", "and", "for", "with", "login", "signin", "sign", "auth", "account",
    "verify", "secure", "update", "confirm", "index", "home", "www", "com",
    "html", "php", "asp", "aspx", "jsp", "cgi", "page", "main", "default",
}


def _tokens(text: str) -> set[str]:
    return {t for t in _URL_TOKEN_RE.findall((text or "").lower()) if t not in _STOPWORDS}


def _path_tokens(url: str) -> set[str]:
    try:
        path = urlparse(url).path or ""
    except Exception:
        path = ""
    return _tokens(path)


def _brand_tokens(*texts: str) -> set[str]:
    found: set[str] = set()
    for text in texts:
        if not text:
            continue
        low = text.lower()
        for brand in BRAND_TOKENS:
            if brand in low:
                found.add(brand)
    return found


def _guardian_page_features(guardian: dict | None) -> dict[str, Any]:
    g = guardian or {}
    forms = g.get("form_assessments") or []
    password_fields = 0
    credential_forms = 0
    field_categories: set[str] = set()
    for form in forms:
        fe = form.get("field_evidence") or {}
        cats = fe.get("credential_fields") or {}
        for cat, items in cats.items():
            if items:
                field_categories.add(cat)
                if cat == "password":
                    password_fields += len(items)
        if form.get("has_credentials") or fe.get("has_credentials"):
            credential_forms += 1
    return {
        "total_forms": g.get("total_forms", 0),
        "credential_forms": g.get("credential_forms", credential_forms),
        "password_fields": password_fields,
        "field_categories": sorted(field_categories),
        "overall_risk_score": g.get("overall_risk_score"),
        "overall_confidence": g.get("overall_confidence"),
        "analysis_status": g.get("analysis_status"),
    }


def build_dna(ctx: dict[str, Any]) -> dict[str, Any]:
    """Extract a Campaign DNA fingerprint from a Phase II scan context."""
    from phase2_context import extract_form_hosts, extract_redirect_hosts

    url = ctx.get("url") or ""
    final_url = ctx.get("final_url") or url
    metadata = ctx.get("metadata") or {}
    guardian = ctx.get("guardian")

    hostname = (ctx.get("hostname") or "").lower()
    registrable = (ctx.get("registrable_domain") or "").lower()

    resolved_ips = sorted(metadata.get("resolved_ips") or [])
    mx_records = sorted(metadata.get("mx_records") or [])
    ssl_issuer = (metadata.get("ssl_issuer") or "").strip().lower() or None
    rdns = (metadata.get("rdns") or "").strip().lower() or None
    age_days = metadata.get("age_days")

    # M31 — infrastructure intelligence (collected on demand; absent → the
    # features stay explicitly unavailable rather than fabricated).
    infra = ctx.get("infrastructure") or {}
    infra_dns = infra.get("dns") or {}
    infra_tls = infra.get("tls") or {}

    def _dns_vals(key):
        f = infra_dns.get(key) or {}
        v = f.get("value")
        return sorted(v) if isinstance(v, list) else []

    nameservers = _dns_vals("ns") or None
    infra_ips = sorted(set(_dns_vals("a") + _dns_vals("aaaa")))
    if infra_ips:
        resolved_ips = sorted(set(resolved_ips) | set(infra_ips))
    infra_mx = _dns_vals("mx")
    if infra_mx:
        mx_records = sorted(set(mx_records) | set(infra_mx))
    cert_fp = infra_tls.get("certificate_fingerprint")
    asn_values = []
    for a in infra.get("asn") or []:
        v = (a or {}).get("value") or {}
        if isinstance(v, dict) and v.get("asn") is not None:
            asn_values.append(v["asn"])
    asn = sorted(set(asn_values)) or None
    infra_rdns = (infra.get("rdns") or {}).get("value")
    if infra_rdns and not rdns:
        rdns = str(infra_rdns).strip().lower()

    redirect_hosts = extract_redirect_hosts(ctx)
    form_hosts = extract_form_hosts(ctx)

    page = _guardian_page_features(guardian)

    # Brand tokens collected from every URL-ish surface we observed.
    brand = _brand_tokens(hostname, final_url, url, *redirect_hosts, *form_hosts)

    # Structural page hash: form/field shape only (no raw HTML retained).
    structure = "|".join([
        str(page["total_forms"]),
        ",".join(page["field_categories"]),
        str(page["password_fields"]),
        ",".join(sorted(form_hosts)),
    ])
    page_hash = hashlib.sha256(structure.encode("utf-8")).hexdigest()[:16]

    # Evidence not collected → represented explicitly so similarity scoring
    # can distinguish "missing" from "different".
    unavailable_features = [
        f for f, v in (("nameservers", nameservers), ("asn", asn),
                       ("certificate_fingerprint", cert_fp)) if v is None
    ]

    try:
        path = urlparse(final_url).path or "/"
    except Exception:
        path = "/"

    return {
        "version": 2,
        "unavailable_features": unavailable_features,
        "nameservers": nameservers,
        "asn": asn,
        "certificate_fingerprint": cert_fp,
        "url": url,
        "final_url": final_url,
        "hostname": hostname,
        "registrable_domain": registrable,
        "subdomain_labels": [p for p in hostname.split(".") if p and p != registrable.split(".")[0]],
        "resolved_ips": resolved_ips,
        "rdns": rdns,
        "ssl_issuer": ssl_issuer,
        "mx_records": mx_records,
        "age_days": age_days,
        "redirect_hosts": redirect_hosts,
        "form_hosts": form_hosts,
        "brand_tokens": sorted(brand),
        "path_tokens": sorted(_path_tokens(final_url) | _path_tokens(url)),
        "page": page,
        "page_hash": page_hash,
        "domain_score": ctx.get("domain_score"),
        "domain_signals": ctx.get("domain_signals") or [],
        "ti_hits": int((ctx.get("ti_details") or {}).get("ti_hits") or 0),
        "ti_sources": sorted((ctx.get("ti_details") or {}).get("ti_sources") or []),
    }
