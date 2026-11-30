"""
M29 — Safe .eml MIME parser.

Parses untrusted email into a JSON-safe ``ParsedEmail`` dict. Performs ZERO
network I/O and never executes or unpacks attachment content.

Defences
--------
* Input size cap (``MAX_EML_BYTES``).
* Bounded MIME walk: depth, part count, per-part payload reads.
* Header unfolding with per-name count caps; oversized headers truncated.
* Body text capped; HTML reduced to text + bounded (href, anchor) pairs.
* Attachments recorded as metadata + SHA-256 only — payload bytes are hashed
  in memory (message already ≤ cap) and never persisted or returned.
* Malformed input degrades to ``parse_status="partial"`` with warnings —
  never raises for bad mail.
"""

import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from typing import Any, Optional

from .limits import (
    MAX_ATTACHMENT_HASH_BYTES, MAX_ATTACHMENTS_REPORTED, MAX_BODY_TEXT_CHARS,
    MAX_EML_BYTES, MAX_HEADER_BYTES, MAX_HEADERS_PER_NAME, MAX_HTML_LINKS,
    MAX_MIME_DEPTH, MAX_MIME_PARTS, MAX_SUBJECT_CHARS,
)

_URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]{}]+", re.I)
_WS_RE = re.compile(r"\s+")

# Content types treated as message bodies rather than attachments.
_BODY_TYPES = {"text/plain", "text/html"}


def _header_map(msg) -> dict[str, list[str]]:
    """Collect headers (unfolded) with count caps; truncates giant values."""
    headers: dict[str, list[str]] = {}
    total = 0
    try:
        items = list(msg.items())
    except Exception:
        items = []
    for name, value in items:
        lname = (name or "").strip().lower()
        if not lname:
            continue
        vals = headers.setdefault(lname, [])
        if len(vals) >= MAX_HEADERS_PER_NAME:
            continue
        text = _WS_RE.sub(" ", str(value or "")).strip()
        total += len(text)
        if total > MAX_HEADER_BYTES:
            break
        vals.append(text[:8192])
    return headers


def _first(headers: dict, *names: str) -> Optional[str]:
    for n in names:
        vals = headers.get(n)
        if vals:
            return vals[0]
    return None


def _addresses(headers: dict, *names: str) -> list[dict]:
    raw = []
    for n in names:
        raw.extend(headers.get(n) or [])
    out = []
    for name, addr in getaddresses([r for r in raw])[:50]:
        real_name, email = parseaddr(addr if addr else name)
        if email:
            out.append({"name": (real_name or name or "").strip()[:200],
                        "address": email.strip()[:320]})
    return out


def _decode_part(part) -> Optional[bytes]:
    """Best-effort payload decode; returns None on failure."""
    try:
        payload = part.get_payload(decode=True)
        if payload is None:
            payload = part.get_payload()
            if isinstance(payload, str):
                return payload.encode("utf-8", "ignore")
            if isinstance(payload, list):
                return None
            return None
        return payload if isinstance(payload, (bytes, bytearray)) else bytes(payload)
    except Exception:
        return None


def _part_filename(part) -> Optional[str]:
    try:
        fn = part.get_filename()
        if fn:
            return str(fn)[:300]
    except Exception:
        pass
    cdp = part.get("Content-Disposition") or ""
    m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)', cdp, re.I)
    if m:
        return m.group(1).strip()[:300]
    return None


def _html_to_text_and_links(html: str) -> tuple[str, list[tuple[str, str]]]:
    """Reduce untrusted HTML to visible text + bounded (href, text) pairs."""
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html[:MAX_BODY_TEXT_CHARS * 4], "lxml")
        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()
        links = []
        for a in soup.find_all("a", href=True)[:MAX_HTML_LINKS]:
            href = str(a.get("href") or "")[:2000]
            text = _WS_RE.sub(" ", a.get_text() or "").strip()[:200]
            if href:
                links.append((href, text))
        text = soup.get_text(" ", strip=True)[:MAX_BODY_TEXT_CHARS]
        return text, links
    except Exception:
        # Fallback: crude tag strip, no link extraction.
        text = re.sub(r"<[^>]+>", " ", html)
        text = _WS_RE.sub(" ", text)[:MAX_BODY_TEXT_CHARS]
        return text, []


def parse_eml(data: bytes, filename: str = "") -> dict[str, Any]:
    """Parse raw .eml bytes into the ParsedEmail contract. Never raises."""
    result: dict[str, Any] = {
        "parse_status": "ok",
        "warnings": [],
        "filename": (filename or "")[:300],
        "headers": {},
        "from_addresses": [],
        "to_addresses": [],
        "cc_addresses": [],
        "reply_to": [],
        "return_path": None,
        "subject": "",
        "date": None,
        "message_id": None,
        "authentication_results": [],
        "precedence": None,
        "list_unsubscribe": False,
        "x_mailer": None,
        "x_originating_ip": None,
        "received_count": 0,
        "body_text": "",
        "body_html_present": False,
        "html_links": [],
        "body_urls_raw": [],
        "attachments": [],
        "stats": {"mime_parts": 0, "mime_depth_max": 0, "body_bytes": 0},
    }

    if not isinstance(data, (bytes, bytearray)) or not data:
        result["parse_status"] = "failed"
        result["warnings"].append("empty_input")
        return result
    if len(data) > MAX_EML_BYTES:
        result["parse_status"] = "failed"
        result["warnings"].append("message_exceeds_size_limit")
        return result
    if filename.lower().endswith(".msg"):
        result["parse_status"] = "unsupported"
        result["warnings"].append("msg_format_unsupported_no_safe_parser")
        return result

    try:
        msg = BytesParser(policy=policy.default).parsebytes(bytes(data))
    except Exception as exc:
        result["parse_status"] = "failed"
        result["warnings"].append(f"parse_error:{type(exc).__name__}")
        return result

    # Defects reported by the parser (harmless but worth recording).
    try:
        defects = list(getattr(msg, "defects", []) or [])[:20]
        if defects:
            result["warnings"].append(
                f"mime_defects:{len(defects)}")
            result["parse_status"] = "partial"
    except Exception:
        pass

    headers = _header_map(msg)
    result["headers"] = {k: v[:5] for k, v in headers.items()}

    result["from_addresses"] = _addresses(headers, "from")
    result["to_addresses"] = _addresses(headers, "to")[:50]
    result["cc_addresses"] = _addresses(headers, "cc")[:50]
    result["reply_to"] = _addresses(headers, "reply-to")[:20]
    result["return_path"] = _first(headers, "return-path")
    subject = _first(headers, "subject") or ""
    result["subject"] = subject[:MAX_SUBJECT_CHARS]
    result["date"] = _first(headers, "date")
    result["message_id"] = _first(headers, "message-id")
    result["authentication_results"] = (headers.get("authentication-results") or [])[:10]
    result["precedence"] = _first(headers, "precedence")
    result["list_unsubscribe"] = bool(headers.get("list-unsubscribe"))
    result["x_mailer"] = _first(headers, "x-mailer")
    result["x_originating_ip"] = _first(headers, "x-originating-ip")
    result["received_count"] = min(len(headers.get("received") or []), MAX_HEADERS_PER_NAME)

    # ── Bounded MIME walk ────────────────────────────────────────────────
    body_text_parts: list[str] = []
    body_bytes = 0
    html_seen = False
    parts_seen = 0
    depth_max = 0
    attachments: list[dict] = []

    def walk(part, depth: int) -> None:
        nonlocal parts_seen, body_bytes, depth_max, html_seen
        if depth > MAX_MIME_DEPTH or parts_seen >= MAX_MIME_PARTS:
            if depth > MAX_MIME_DEPTH:
                result["warnings"].append("mime_depth_limit")
            return
        depth_max = max(depth_max, depth)
        parts_seen += 1
        ctype = (part.get_content_type() or "").lower()
        maintype = ctype.split("/")[0]
        filename = _part_filename(part)
        is_body_candidate = (
            maintype == "text" and ctype in _BODY_TYPES
            and not filename
            and "attachment" not in (part.get_content_disposition() or "")
        )
        if part.is_multipart():
            try:
                children = part.iter_parts()
            except Exception:
                children = []
            for child in children:
                walk(child, depth + 1)
            return

        payload = _decode_part(part)
        size = len(payload) if payload is not None else 0

        if is_body_candidate and payload is not None:
            charset = part.get_content_charset() or "utf-8"
            try:
                text = payload.decode(charset, "ignore")
            except Exception:
                text = payload.decode("utf-8", "ignore")
            if ctype == "text/html":
                html_seen = True
                plain, links = _html_to_text_and_links(text)
                for href, anchor in links:
                    if len(result["html_links"]) < MAX_HTML_LINKS:
                        result["html_links"].append({"href": href, "text": anchor})
                text = plain
            remaining = MAX_BODY_TEXT_CHARS - sum(len(p) for p in body_text_parts)
            if remaining > 0:
                body_text_parts.append(text[:remaining])
            body_bytes += size
        elif len(attachments) < MAX_ATTACHMENTS_REPORTED:
            # Attachment or non-body part → metadata only.
            sha = ""
            if payload is not None:
                sha = hashlib.sha256(payload[:MAX_ATTACHMENT_HASH_BYTES]).hexdigest()
            attachments.append({
                "filename": filename,
                "content_type": ctype,
                "size_bytes": size,
                "sha256": sha,
                "content_disposition": part.get_content_disposition(),
                "is_inline": part.get_content_disposition() == "inline",
            })

    try:
        walk(msg, 0)
    except Exception as exc:
        result["warnings"].append(f"walk_error:{type(exc).__name__}")
        result["parse_status"] = "partial"

    result["stats"].update({
        "mime_parts": parts_seen,
        "mime_depth_max": depth_max,
        "body_bytes": body_bytes,
        "attachment_count": len(attachments),
    })
    if parts_seen >= MAX_MIME_PARTS:
        result["warnings"].append("mime_part_limit")
        result["parse_status"] = "partial"

    result["body_text"] = "\n".join(body_text_parts)
    result["body_html_present"] = html_seen
    result["attachments"] = attachments[:MAX_ATTACHMENTS_REPORTED]

    # Raw URL harvest (bounded; classification happens in url_extract).
    seen = set()
    urls = []
    for m in _URL_RE.finditer(result["body_text"]):
        u = m.group(0).rstrip(".,;:!?)").strip()
        if u and u not in seen:
            seen.add(u)
            urls.append(u)
        if len(urls) >= 200:
            break
    result["body_urls_raw"] = urls

    return result
