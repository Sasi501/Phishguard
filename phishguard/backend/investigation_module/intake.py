"""M45 — Multi-channel intake helpers.

Channel-specific *extraction* only — every extracted item still flows
through the SAME M34 investigation pipeline.  No channel gets a
private detection path.

Privacy: snippets are length-capped and passed through the existing
``sanitize_evidence_text`` redaction before storage.
"""

import hashlib
import re
import time
from typing import Any, Optional
from urllib.parse import urlparse

from intelligence_module.evidence import sanitize_evidence_text

INTAKE_VERSION = "intake-1.0.0"
MAX_MESSAGE_URLS = 3
MAX_SNIPPET = 280
MAX_TEXT = 20000

_URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>'\"()\[\]{}]+", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(
    r"(?<![\w@.])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|co|me|info|biz|xyz|top|club|online|site|live|"
    r"store|tech|app|dev|ru|cn|tk|ml|ga|cf|gq|pw|cc|su|biz|cam|rest|"
    r"quest|cfd|sbs|bond|click|link|live|monster|icu|cyou|lat|web|"
    r"buzz|vip|win|bid|stream|download|review|party|trade|gdn|science|"
    r"work|date|faith|loan|men|party|review|racing|win|cricket|faith)"
    r")(?![\w@.])", re.IGNORECASE)

# Obfuscation markers seen in SMS smuggling — detected, not decoded
# beyond safe bracket/dot restoration for *detection* purposes.
_OBFUSCATION_PATTERNS = [
    (re.compile(r"hxxp[s]?://", re.I), "hxxp_scheme"),
    (re.compile(r"\[dot\]", re.I), "bracket_dot"),
    (re.compile(r"\(dot\)", re.I), "paren_dot"),
    (re.compile(r"\s*\.\s*", re.I), None),  # handled below, needs context
]
_SHORTENER_HINTS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl",
                    "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy",
                    "shorturl.at", "tiny.cc", "rebrand.ly", "t.ly")
_SUSPICIOUS_LANGUAGE = re.compile(
    r"(verify|suspended|urgent|account.*(lock|limit|expired)|"
    r"unusual.*(sign|activity)|confirm.*(identity|account)|"
    r"package.*(held|deliver|redeliver)|claim.*(prize|reward)|"
    r"password.*(expire|reset)|last\s+(chance|warning)|"
    r"final\s+notice|act\s+now|limited\s+time)", re.I)

_SAFE_SCHEMES = {"http", "https"}


def content_hash(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "replace")
                          ).hexdigest()


def _scheme_ok(url: str) -> bool:
    try:
        return (urlparse(url).scheme or "").lower() in _SAFE_SCHEMES
    except Exception:
        return False


def extract_message_urls(text: str) -> dict:
    """Extract candidate URLs from SMS/message text.

    Returns ``{urls, obfuscation_flags, suspicious_language,
    snippet, truncated}``.  URLs are normalized lowercase http(s)
    where possible; dangerous schemes and non-http tokens are dropped.
    """
    if not isinstance(text, str) or not text.strip():
        return {"urls": [], "obfuscation_flags": [], "suspicious_language":
                False, "snippet": "", "truncated": False}
    truncated = len(text) > MAX_TEXT
    body = text[:MAX_TEXT]

    flags = []
    for pat, name in _OBFUSCATION_PATTERNS:
        if name and pat.search(body):
            flags.append(name)
    # bracket/dot de-obfuscation for detection only
    probe = re.sub(r"\[dot\]|\(dot\)", ".", body, flags=re.I)
    probe = re.sub(r"hxxp", "http", probe, flags=re.I)

    found: list[str] = []
    for m in _URL_RE.finditer(probe):
        u = m.group(0).rstrip(".,;:!?)]}")
        if _scheme_ok(u) and u not in found:
            found.append(u.lower())
    # bare domains (no scheme) — prepend https for analysis
    for m in _BARE_DOMAIN_RE.finditer(probe):
        d = m.group(1).lower()
        u = f"https://{d}/"
        if u not in found:
            found.append(u)

    # shortener + language signals (metadata only — never a verdict)
    shorteners = [u for u in found
                  if any(h in urlparse(u).netloc.lower()
                         for h in _SHORTENER_HINTS)]
    if shorteners:
        flags.append("url_shortener")
    suspicious = bool(_SUSPICIOUS_LANGUAGE.search(body))

    snippet = sanitize_evidence_text(body)[:MAX_SNIPPET]
    return {
        "urls": found[:MAX_MESSAGE_URLS],
        "total_found": len(found),
        "dropped_over_limit": max(0, len(found) - MAX_MESSAGE_URLS),
        "obfuscation_flags": flags,
        "suspicious_language": suspicious,
        "shorteners": shorteners[:5],
        "snippet": snippet,
        "truncated": truncated,
        "content_hash": content_hash(body),
        "submitted_at": time.time(),
        "intake_version": INTAKE_VERSION,
    }


def envelope(client_type: str, input_type: str,
             client_request_id: Optional[str],
             target: str, extra: Optional[dict] = None) -> dict:
    """Versioned intake envelope stored on the investigation record.
    Server-derived auth context is added by the caller — never trust
    client-supplied tenant/role/verdict fields."""
    env = {
        "intake_version": INTAKE_VERSION,
        "client_type": client_type if client_type in
        {"web", "extension", "android", "email", "sms", "document",
         "image", "qr", "api", "unknown"} else "unknown",
        "input_type": input_type,
        "client_request_id": client_request_id,
        "content_hash": content_hash(target or ""),
        "submitted_at": time.time(),
    }
    if extra:
        env.update({k: v for k, v in extra.items()
                    if k in {"obfuscation_flags", "suspicious_language",
                             "shorteners", "snippet", "truncated",
                             "total_found", "dropped_over_limit"}})
    return env
