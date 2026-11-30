"""
M29 — Email URL extraction and classification.

Extracts URLs from decoded body text and HTML anchor hrefs collected by the
MIME parser, then classifies each statically. Optionally scores a bounded
subset with the existing URL ML model (``ml.ml_service``) — reusing the
production engine rather than duplicating it.

Every URL is sanitised for display/storage via ``url_sanitizer``; credentials,
fragments and sensitive query parameters are redacted before reporting.
"""

import re
from typing import Any, Optional
from urllib.parse import urlparse

from .limits import MAX_URLS_ML_SCORED, MAX_URLS_REPORTED

_URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]{}]+", re.I)
_TRAILING = ".,;:!?)]}>\"'"

_OPEN_REDIRECT_PARAMS = {
    "url", "u", "redirect", "redirect_uri", "next", "continue", "target",
    "dest", "return", "returnto", "goto", "out", "to", "r", "redir",
    "forward", "callback", "continue_url", "redirect_to",
}
def _shortener_hosts() -> set:
    try:
        from domain_module.shortener_expander import KNOWN_SHORTENERS
        return KNOWN_SHORTENERS
    except Exception:
        return set()


def _registrable(host: str) -> str:
    try:
        from domain_module.domain_intelligence import _get_registrable_domain
        return _get_registrable_domain(host)[0]
    except Exception:
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _is_ip(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except Exception:
        return False


def _ml_score(url: str) -> Optional[float]:
    try:
        from ml.ml_service import is_ml_available, predict_url
        if not is_ml_available():
            return None
        res = predict_url(url)
        score = res.get("ml_score")
        return float(score) if isinstance(score, (int, float)) else None
    except Exception:
        return None


def classify_url(url: str, anchor_text: str = "", from_domain: str = "") -> dict[str, Any]:
    """Static classification of one URL. Returns evidence dict (no verdict)."""
    signals: list[dict] = []

    def sig(sid, sev, detail, evidence=None):
        signals.append({"id": sid, "severity": sev, "detail": detail[:300],
                        "evidence": evidence or {}})

    try:
        pu = urlparse(url)
    except Exception:
        return {"url": url, "signals": [{"id": "unparseable_url", "severity": "low",
                                         "detail": "URL could not be parsed.", "evidence": {}}]}

    host = (pu.hostname or "").lower()
    scheme = (pu.scheme or "").lower()
    entry = {
        "url": url[:2000],
        "scheme": scheme,
        "host": host,
        "registrable_domain": _registrable(host) if host else "",
        "has_credentials": bool(pu.username or pu.password),
        "signals": signals,
    }

    if scheme not in ("http", "https"):
        sig("non_http_scheme", "medium", f"Non-HTTP(S) URL scheme '{scheme}'.")
    if scheme == "http":
        sig("cleartext_http", "low", "URL uses cleartext HTTP.")
    if entry["has_credentials"]:
        sig("credentials_in_url", "high", "URL embeds username/password credentials.")
    if _is_ip(host):
        sig("ip_literal_host", "medium", "URL uses an IP-literal host.")
    if host.startswith("xn--"):
        sig("punycode_host", "medium", "Punycode (IDN) host — check for homoglyph spoofing.")
    if host and host in _shortener_hosts():
        sig("url_shortener", "low", "Known URL-shortener host obscures the destination.")
    try:
        port = pu.port
        if port and port not in (80, 443):
            sig("nonstandard_port", "low", f"Non-standard port {port}.")
    except ValueError:
        sig("invalid_port", "medium", "URL contains an invalid port.")
    if pu.query:
        try:
            from urllib.parse import parse_qsl
            params = {k.lower() for k, _ in parse_qsl(pu.query, keep_blank_values=True)}
            overlap = params & _OPEN_REDIRECT_PARAMS
            if overlap:
                sig("open_redirect_params", "medium",
                    "URL carries open-redirect-style parameters.",
                    {"params": sorted(overlap)[:10]})
        except Exception:
            pass
    if from_domain:
        fd = _registrable(from_domain)
        rd = entry["registrable_domain"]
        if fd and rd and fd != rd:
            sig("foreign_domain_link", "info",
                f"Link destination domain '{rd}' differs from sender domain '{fd}'.")
    if anchor_text:
        # Anchor-text/domain mismatch: text claims a brand the host doesn't own.
        try:
            from discovery_module.brand_intel import BRANDS
            text_low = anchor_text.lower()
            for b in BRANDS:
                for tok in b.get("tokens", [b.get("name", "")]):
                    t = str(tok).lower()
                    if len(t) >= 4 and re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", text_low):
                        official = {d.lower() for d in b.get("domains", [])}
                        if not any(host == d or host.endswith("." + d) for d in official):
                            sig("anchor_brand_domain_mismatch", "medium",
                                f"Anchor text references '{t}' but link host '{host}' "
                                "is not an official domain for that brand.",
                                {"brand_token": t, "host": host})
        except Exception:
            pass
    return entry


def extract_and_classify(parsed: dict, from_domain: str = "") -> dict[str, Any]:
    """Full URL pipeline: dedupe, classify, optional ML scoring."""
    res = {
        "detector_id": "email_url_extract",
        "detector_version": "1.0.0",
        "status": "completed",
        "reason": None,
        "signals": [],
        "metrics": {},
        "limitations": [
            "URL list comes from body text and HTML anchors only; URLs inside "
            "attachments are not extracted (attachments are never opened).",
            "Classification is static; ML scores are the existing URL model's "
            "output, not an email-specific verdict.",
        ],
        "urls": [],
    }

    def sig(sid, sev, detail, evidence=None):
        if len(res["signals"]) < 25:
            res["signals"].append({"id": sid, "severity": sev,
                                   "detail": detail[:500], "evidence": evidence or {}})

    raw: list[tuple[str, str]] = []  # (url, anchor_text)
    for u in parsed.get("body_urls_raw") or []:
        raw.append((u, ""))
    for link in parsed.get("html_links") or []:
        href = link.get("href") or ""
        if href.lower().startswith(("http://", "https://")):
            raw.append((href, link.get("text") or ""))
        elif href and not href.startswith(("mailto:", "#", "javascript:", "data:")):
            # Relative/protocol-relative links resolve against nothing here —
            # record as unresolved evidence only if http(s) after // prefix.
            if href.startswith("//"):
                raw.append(("https:" + href, link.get("text") or ""))

    # Dedupe on raw URL, cap input.
    seen = set()
    unique = []
    for u, anchor in raw:
        u = u.strip().rstrip(_TRAILING)
        if not u or u in seen:
            continue
        seen.add(u)
        unique.append((u, anchor))
        if len(unique) >= MAX_URLS_REPORTED * 2:
            break

    from domain_module.url_sanitizer import sanitize_url
    classified = []
    ml_count = 0
    foreign_hosts = set()
    risky_hosts = set()
    for u, anchor in unique[:MAX_URLS_REPORTED]:
        entry = classify_url(u, anchor, from_domain)
        entry["url"] = sanitize_url(u)[:2000]
        entry["anchor_text"] = anchor[:200]
        # Optional bounded ML scoring.
        if ml_count < MAX_URLS_ML_SCORED:
            score = _ml_score(u)
            if score is not None:
                entry["ml_score"] = round(score, 4)
                ml_count += 1
        sev_max = max((s["severity"] for s in entry["signals"]),
                      key=lambda s: {"info": 0, "low": 1, "medium": 2,
                                     "high": 3, "critical": 4}.get(s, 0), default="info")
        if sev_max in ("high", "critical"):
            risky_hosts.add(entry.get("host") or "")
        if any(s["id"] == "foreign_domain_link" for s in entry["signals"]):
            foreign_hosts.add(entry.get("registrable_domain") or "")
        classified.append(entry)

    res["urls"] = classified
    res["metrics"] = {
        "raw_url_count": len(raw),
        "unique_url_count": len(classified),
        "ml_scored": ml_count,
        "foreign_domain_count": len(foreign_hosts),
        "high_risk_url_count": len(risky_hosts),
    }

    if not classified:
        sig("no_urls_found", "info", "No HTTP(S) URLs found in message body or links.")
    if len(classified) > 10:
        sig("many_urls", "low",
            f"{len(classified)} unique URLs — high link density can indicate a "
            "credential-harvesting page or tracking-heavy marketing mail.")
    if risky_hosts:
        sig("risky_url_hosts", "medium",
            f"{len(risky_hosts)} URL(s) carry high-severity static indicators.",
            {"hosts": sorted(risky_hosts)[:10]})

    return res
