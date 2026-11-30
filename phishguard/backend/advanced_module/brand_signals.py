"""
M28 — Visual/Contextual Brand Similarity Enhancement.

Extends the existing hostname-level brand-impersonation analysis
(``discovery_module.brand_intel``) with *page-content* signals extracted
from the already-captured HTML: <title>, og:site_name and related meta tags.

FALSE-POSITIVE GUARDS (by design)
---------------------------------
* A brand token appearing in page text is NEVER sufficient evidence —
  legitimate reviews, news and comparison pages mention brands constantly.
* Brand signals only gain severity when corroborated by independent evidence:
  credential fields, cross-domain form actions, or a suspicious host.
* Official brand domains are protective (delegated to brand_intel, which
  skips them entirely).
* Severity is qualitative; nothing here produces a probability.
"""

import re
from typing import Any, Optional
from urllib.parse import urlparse

from .contract import add_signal, base_result, failed, finish, unavailable

DETECTOR_ID = "brand_similarity"

# Credential-ish page vocabulary used for corroboration (NOT for detection
# by itself — brand mention + login words on an unrelated host is still weak).
_LOGIN_VOCAB_RE = re.compile(
    r"(sign\s*in|log\s*in|verify|confirm|update\s+(your\s+)?(password|account|payment)|"
    r"unusual\s+activity|security\s+alert|suspended|limited\s+access|"
    r"password\s+(expired|required)|two[- ]factor|2fa|otp)", re.I)


def _text_of(tag) -> str:
    try:
        return " ".join(str(tag.get_text() or "").split())[:300]
    except Exception:
        return ""


def _meta_content(soup, *names: str) -> str:
    for name in names:
        for m in soup.find_all("meta"):
            key = (m.get("property") or m.get("name") or "").lower()
            if key == name.lower():
                return str(m.get("content") or "")[:300]
    return ""


def _has_password_field(soup) -> bool:
    return any((i.get("type") or "").lower() == "password"
               for i in soup.find_all("input")[:2000])


def _fold(text: str) -> str:
    try:
        from discovery_module.brand_intel import _fold as bf
        return bf(text)
    except Exception:
        return text.lower()


def analyze_brand_similarity(
    html: Optional[str],
    page_url: str,
    dom_metrics: Optional[dict] = None,
    soup=None,
) -> dict[str, Any]:
    if not html:
        return unavailable(DETECTOR_ID, "no_html_captured")

    if soup is None:
        try:
            from credential_module.html_parser import parse_html_safely
            soup = parse_html_safely(html)
        except Exception as exc:
            return failed(DETECTOR_ID, f"html_parse_failed: {exc}")

    res = base_result(DETECTOR_ID)

    try:
        host = (urlparse(page_url).hostname or "").lower()
    except Exception:
        host = ""

    # ── 1. Hostname-level impersonation (existing engine, reused) ────────
    host_matches: list[dict] = []
    try:
        from discovery_module.brand_intel import analyze_brand_impersonation
        bi = analyze_brand_impersonation(page_url)
        host_matches = bi.get("matches") or []
    except Exception:
        res["limitations"].append("brand_intel host analysis unavailable")

    for m in host_matches[:5]:
        conf = str(m.get("confidence") or "low").lower()
        sev = {"high": "high", "medium": "medium"}.get(conf, "low")
        add_signal(res, "brand_impersonation_domain", sev,
                   f"Hostname shows brand-impersonation indicators for '{m.get('brand')}': "
                   f"{m.get('summary', '')[:200]}",
                   {"brand": m.get("brand"), "confidence": conf,
                    "indicators": m.get("indicators") or []})

    # ── 2. Page-content brand signals ────────────────────────────────────
    title = _text_of(soup.find("title")) if soup.find("title") else ""
    og_site = _meta_content(soup, "og:site_name")
    app_title = _meta_content(soup, "apple-mobile-web-app-title")
    page_text_sample = " ".join([title, og_site, app_title]).lower()

    has_credentials = bool((dom_metrics or {}).get("forms_with_password")) or _has_password_field(soup)
    login_vocab = bool(_LOGIN_VOCAB_RE.search(page_text_sample))
    res["metrics"] = {
        "title_present": bool(title),
        "og_site_name_present": bool(og_site),
        "login_vocabulary": login_vocab,
        "credential_fields": has_credentials,
        "host_brand_matches": len(host_matches),
    }

    # Brand tokens from the shared dataset (single source of truth).
    try:
        from discovery_module.brand_intel import BRANDS
        brand_tokens = []
        for b in BRANDS:
            for tok in b.get("tokens", [b.get("name", "")]):
                t = str(tok).lower()
                if len(t) >= 4:
                    brand_tokens.append((t, b.get("name", t)))
    except Exception:
        brand_tokens = []

    title_folded = _fold(page_text_sample)
    matched_brands: set[str] = set()
    for tok, bname in brand_tokens:
        ft = _fold(tok)
        # Word-boundary-ish containment on folded text.
        if ft and re.search(r"(?<![a-z0-9])" + re.escape(ft) + r"(?![a-z0-9])", title_folded):
            matched_brands.add(bname)

    res["metrics"]["title_brand_matches"] = sorted(matched_brands)

    if matched_brands:
        corroborated = has_credentials or login_vocab or bool(host_matches)
        sev = "medium" if corroborated else "info"
        add_signal(res, "brand_token_in_page_title", sev,
                   f"Page title/meta references brand(s) {sorted(matched_brands)}"
                   + (" with corroborating credential/login signals." if corroborated
                      else " without corroborating signals — likely benign mention."),
                   {"brands": sorted(matched_brands), "corroborated": corroborated})
        if corroborated and host_matches:
            add_signal(res, "brand_title_domain_corroboration", "high",
                       "Brand token in page identity AND impersonation-grade hostname indicators — "
                       "strong brand-abuse evidence.",
                       {"brands": sorted(matched_brands)})
    elif login_vocab and has_credentials:
        add_signal(res, "credential_page_no_brand", "info",
                   "Credential-collection page detected without brand impersonation signals.")

    res["limitations"].extend([
        "Brand analysis is lexical over title/meta fields only — body copy, images and "
        "logos are not analysed (no OCR in this detector).",
        "Brand mention alone is informational; severity requires corroboration by "
        "credential fields, login vocabulary, or hostname impersonation indicators.",
        "Official brand domains are treated as protective evidence by brand_intel.",
    ])
    return finish(res)
