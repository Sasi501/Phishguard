"""M30 — Extracted-entity correlation.

Collects URLs, emails and hosts from all extraction channels and runs them
through the existing URL classifier (``email_module.url_extract.classify_url``)
so document findings share the same evidence vocabulary as email/URL scans.
"""

import re
from typing import Any
from urllib.parse import urlparse

from . import limits

_URL_RE = re.compile(r"https?://[^\s<>()\[\]\"'\]}>]+", re.I)
# OCR often drops the ':' in 'https://' — tolerate 'https//' and 'https:/'.
_URL_LOOSE_RE = re.compile(r"https?[:/]?//[^\s<>()\[\]\"'\]}>]+", re.I)
_BARE_DOMAIN_RE = re.compile(
    r"(?<![\w@.])((?:[a-z0-9-]+\.)+(?:com|net|org|io|co|info|biz|xyz|top|site|online|club|live|store|tech|support|security|account|login|verify|update))\b",
    re.I)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _registrable(host: str) -> str:
    try:
        import tldextract
        ext = tldextract.extract(host)
        return f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else host
    except Exception:
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host


def extract_entities(text: str, raw_urls: list[str] | None = None) -> dict[str, Any]:
    """Pull URLs/emails/domains out of extracted text + parser-reported URLs."""
    urls: set[str] = set()
    for u in raw_urls or []:
        u = (u or "").strip()
        if u.lower().startswith(("http://", "https://")):
            urls.add(u[:2000])
    if text:
        sample = text[:limits.MAX_PDF_TEXT_CHARS]
        urls.update(u[:2000] for u in _URL_RE.findall(sample))
        for m in _URL_LOOSE_RE.findall(sample):
            fixed = re.sub(r"^(https?)[:/]*", r"\1://", m, count=1)
            if fixed not in urls:
                urls.add(fixed[:2000])
        # Bare suspicious domains mentioned without scheme — recorded as
        # domains, not fetched.
    emails = sorted(set(_EMAIL_RE.findall(text or "")))[:limits.MAX_EMAILS_REPORTED]
    hosts = sorted({_registrable(urlparse(u).hostname or "")
                    for u in urls if urlparse(u).hostname})
    return {
        "urls": sorted(urls)[:limits.MAX_URLS_REPORTED],
        "emails": emails,
        "hosts": hosts[:limits.MAX_ENTITIES_REPORTED],
    }


def correlate_entities(entities: dict, qr_result: dict | None = None,
                       from_domain: str = "") -> dict[str, Any]:
    """Classify every extracted URL with the shared classifier."""
    from email_module.url_extract import classify_url
    from domain_module.url_sanitizer import sanitize_url

    classified = []
    all_signals: list[dict] = []
    risky = 0
    for u in entities.get("urls") or []:
        entry = classify_url(u, "", from_domain)
        entry["url"] = sanitize_url(u)[:2000]
        sev = max((s.get("severity", "info") for s in entry.get("signals", [])),
                  key=lambda s: {"critical": 4, "high": 3, "medium": 2,
                                 "suspicious": 2, "low": 1, "info": 0}.get(s, 0),
                  default="info")
        if sev in ("high", "critical", "medium", "suspicious"):
            risky += 1
        classified.append({"url": entry["url"], "host": entry.get("host"),
                           "signals": entry.get("signals", [])})
        for s in entry.get("signals", []):
            all_signals.append({**s, "evidence": {**(s.get("evidence") or {}),
                                                 "source_url": entry["url"][:200]}})

    # QR http(s) payloads join the same classification pool.
    if qr_result:
        from .qr import qr_urls
        for u in qr_urls(qr_result):
            if u not in entities.get("urls", []):
                entry = classify_url(u, "", from_domain)
                entry["url"] = sanitize_url(u)[:2000]
                classified.append({"url": entry["url"], "host": entry.get("host"),
                                   "signals": entry.get("signals", []),
                                   "source": "qr"})
                for s in entry.get("signals", []):
                    all_signals.append({**s, "evidence": {**(s.get("evidence") or {}),
                                                         "source_url": entry["url"][:200]}})

    return {
        "detector_id": "entity_correlation", "detector_version": "1.0.0",
        "status": "completed",
        "urls_classified": classified[:limits.MAX_URLS_REPORTED],
        "signals": all_signals[:limits.MAX_ENTITIES_REPORTED],
        "metrics": {
            "url_count": len(entities.get("urls") or []),
            "unique_hosts": len(entities.get("hosts") or []),
            "email_count": len(entities.get("emails") or []),
            "risky_url_count": risky,
        },
        "limitations": [
            "URL classification is static (same classifier as email intake); "
            "no live fetch is performed on extracted links.",
        ],
    }
