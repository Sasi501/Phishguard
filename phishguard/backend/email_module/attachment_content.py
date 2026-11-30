"""
M39 — Safe email attachment content inspection.

Re-walks the already-parsed MIME structure, retains bounded payload bytes
for non-body parts, verifies the real file signature, and dispatches to the
existing document_module analyzers (PDF / image+OCR / QR / HTML / DOCX /
text). Nothing is executed: no macros, scripts, embedded objects, archive
extraction or network fetches. All output is sanitised and carries
provenance back to the email and attachment.

Resource bounds (in addition to the MIME parser's own caps):
* at most ``MAX_ATTACHMENTS_CONTENT`` attachments are deep-inspected;
* each inspected payload is capped at ``MAX_ATTACHMENT_CONTENT_BYTES``;
* an aggregate byte and wall-clock budget bound the whole pass;
* unsupported / dangerous container formats are reported, never opened.
"""

import hashlib
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

from intelligence_module.evidence import sanitize_evidence_text

from document_module import signatures

from .mime_parser import _BODY_TYPES, _decode_part, _part_filename
from . import limits as email_limits

# ── Bounds ──────────────────────────────────────────────────────────────────
MAX_ATTACHMENTS_CONTENT = 4
MAX_ATTACHMENT_CONTENT_BYTES = 8 * 1024 * 1024      # per inspected payload
MAX_ATTACHMENT_CONTENT_TOTAL = 20 * 1024 * 1024     # aggregate inspected bytes
CONTENT_BUDGET_SECONDS = 60.0                        # wall-clock for the pass
MAX_TEXT_SAMPLE_CHARS = 4000                         # retained text excerpt
MAX_CONTENT_URLS = 50                                # per-attachment URL cap
MAX_CONTENT_SIGNALS = 40                             # merged signal cap

_CONTENT_ENABLED = os.environ.get(
    "PHISHGUARD_EMAIL_ATTACHMENT_CONTENT", "1").strip().lower() \
    not in ("0", "false", "off", "no")

_URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]{}]+", re.I)

# Credential / payment / brand language scanned over extracted text.
_CRED_RE = re.compile(
    r"(verify your (account|identity|email)|confirm your (password|identity|"
    r"account)|enter (your )?(password|passwd|credentials|otp|one[- ]time|"
    r"verification code)|update your (payment|billing)|password (reset|"
    r"expir)|account (has been |will be )?(suspend|lock|restrict))", re.I)
_PAYMENT_RE = re.compile(
    r"(invoice|payment|wire transfer|routing number|account number|card "
    r"number|cvv|iban|bitcoin|crypto|gift ?card|unpaid (balance|invoice)|"
    r"overdue (payment|invoice)|final notice)", re.I)
_BRANDS = ("microsoft", "office 365", "office365", "paypal", "apple",
           "icloud", "google", "gmail", "netflix", "dhl", "fedex", "usps",
           "irs", "intuit", "quickbooks", "dropbox", "adobe", "docusign",
           "linkedin", "facebook", "instagram", "whatsapp", "telegram",
           "amazon", "wells fargo", "chase", "bank of america", "coinbase")

# Assignment-style secrets redacted from retained excerpts/details.
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|session[_-]?id)\b(\s*[:=]\s*)([^\s,;&'\"]{4,})")


def _redact_secrets(text: str) -> str:
    return _SECRET_ASSIGN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]",
                                 text)


def _clean(text: Any, limit: int = 400) -> str:
    """Sanitise + redact + bound free text before it is stored/returned."""
    s = _redact_secrets(sanitize_evidence_text(text))
    return s[:limit]


def _host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def content_enabled() -> bool:
    return _CONTENT_ENABLED


# ── Bounded payload extraction ──────────────────────────────────────────────

def _iter_attachment_payloads(data: bytes):
    """Yield ``(meta, payload)`` for every non-body MIME part, in the same
    order ``mime_parser`` reports attachments.  Mirrors its bounded walk so
    payload bytes stay aligned with ``parsed['attachments']`` indices."""
    from email import policy
    from email.parser import BytesParser

    try:
        msg = BytesParser(policy=policy.default).parsebytes(bytes(data))
    except Exception:
        return

    parts_seen = 0
    budget_hit = False

    def walk(part, depth: int):
        nonlocal parts_seen, budget_hit
        if budget_hit:
            return
        if depth > email_limits.MAX_MIME_DEPTH or parts_seen >= email_limits.MAX_MIME_PARTS:
            return
        parts_seen += 1
        ctype = (part.get_content_type() or "").lower()
        maintype = ctype.split("/")[0]
        filename = _part_filename(part)
        is_body = (maintype == "text" and ctype in _BODY_TYPES
                   and not filename
                   and "attachment" not in (part.get_content_disposition() or ""))
        if part.is_multipart():
            try:
                children = list(part.iter_parts())
            except Exception:
                children = []
            for child in children:
                yield from walk(child, depth + 1)
            return
        if is_body:
            return
        payload = _decode_part(part)
        meta = {
            "filename": filename,
            "content_type": ctype,
            "size_bytes": len(payload) if payload is not None else 0,
            "sha256": (hashlib.sha256(payload).hexdigest()
                       if payload is not None else ""),
            "content_disposition": part.get_content_disposition(),
            "is_inline": part.get_content_disposition() == "inline",
        }
        yield meta, payload

    try:
        yield from walk(msg, 0)
    except Exception:
        return


# ── Per-format dispatch ─────────────────────────────────────────────────────

def _urls_from_text(text: str, cap: int = MAX_CONTENT_URLS) -> list[str]:
    seen, out = set(), []
    for m in _URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(".,;:!?)").strip()[:2000]
        if u and u not in seen:
            seen.add(u)
            out.append(u)
        if len(out) >= cap:
            break
    return out


def _analyzer_urls(res: dict) -> list[str]:
    """Collect URL-ish strings an analyzer surfaced (never fetched)."""
    urls: list[str] = []
    for u in res.get("body_urls_raw") or []:
        urls.append(str(u)[:2000])
    for lk in res.get("links") or []:
        if isinstance(lk, (list, tuple)) and lk:
            urls.append(str(lk[0])[:2000])
        elif isinstance(lk, dict):
            u = lk.get("uri") or lk.get("href") or ""
            if u:
                urls.append(str(u)[:2000])
        elif isinstance(lk, str):
            urls.append(lk[:2000])
    for u in res.get("external_rels") or []:
        urls.append(str(u)[:2000])
    for p in (res.get("qr") or {}).get("payloads") or []:
        if isinstance(p, dict) and p.get("classification") == "url":
            urls.append(str(p.get("payload") or "")[:2000])
    return urls


def _qr_payloads(res: dict) -> list[dict]:
    out = []
    for p in (res.get("qr") or {}).get("payloads") or []:
        if isinstance(p, dict):
            out.append({
                "payload": str(p.get("payload") or "")[:2000],
                "scheme": p.get("scheme") or "",
                "classification": p.get("classification") or "opaque",
            })
    return out[:10]


def _extraction_method(res: dict, kind: str) -> str:
    if kind == "pdf":
        if res.get("scanned") and (res.get("ocr") or {}).get("text"):
            return "text_layer+ocr"
        if res.get("scanned"):
            return "ocr"
        return "text_layer"
    if kind in ("png", "jpeg", "gif", "bmp", "webp"):
        return "ocr+signature"
    if kind == "html":
        return "html_parse"
    if kind == "docx":
        return "ooxml_parse"
    if kind == "text":
        return "text_scan"
    return "metadata"


def _language_signals(text: str, sender_domain: str) -> list[dict]:
    """Credential/payment/brand language over extracted text (bounded)."""
    sigs: list[dict] = []
    sample = (text or "")[:50000]
    if not sample.strip():
        return sigs
    if _CRED_RE.search(sample):
        sigs.append({"id": "att_credential_language", "severity": "medium",
                     "detail": "Attachment text contains credential-request "
                               "language (account/identity/password/OTP).",
                     "evidence": {}})
    if _PAYMENT_RE.search(sample):
        sigs.append({"id": "att_payment_language", "severity": "low",
                     "detail": "Attachment text contains payment/invoice "
                               "language that may accompany fraud.",
                     "evidence": {}})
    low = sample.lower()
    sender_l = (sender_domain or "").lower()
    for brand in _BRANDS:
        if brand in low and brand.replace(" ", "") not in sender_l.replace("-", ""):
            sigs.append({"id": "att_brand_reference", "severity": "low",
                         "detail": f"Attachment references brand '{brand}' "
                                   "not matching the sender domain.",
                         "evidence": {"brand": brand}})
            break  # one brand signal per attachment is enough
    return sigs


def _declared_vs_detected(declared_ctype: str, kind: str,
                          mime: str) -> tuple[str, Optional[str]]:
    """Compare declared MIME with signature-detected type."""
    declared = (declared_ctype or "").lower()
    if kind in ("unknown", "") or not declared or declared == "application/octet-stream":
        return "unknown", None
    # Kind→acceptable declared families.
    agree = {
        "pdf": {"application/pdf"},
        "png": {"image/png"}, "jpeg": {"image/jpeg", "image/jpg", "image/pjpeg"},
        "gif": {"image/gif"}, "bmp": {"image/bmp", "image/x-ms-bmp"},
        "webp": {"image/webp"},
        "html": {"text/html"}, "text": {"text/plain", "text/csv", "text/tab-separated-values"},
        "docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
        "docm": {"application/vnd.ms-word.document.macroenabled.12"},
        "xlsx": {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
        "xlsm": {"application/vnd.ms-excel.sheet.macroenabled.12"},
        "zip": {"application/zip", "application/x-zip-compressed"},
        "pe": {"application/vnd.microsoft.portable-executable",
               "application/x-msdownload", "application/x-executable",
               "application/x-dosexec", "application/octet-stream"},
        "elf": {"application/x-elf", "application/octet-stream"},
        "macho": {"application/x-mach-binary", "application/octet-stream"},
        "macho_fat": {"application/x-mach-binary", "application/octet-stream"},
        "rar": {"application/vnd.rar", "application/x-rar-compressed",
                "application/octet-stream"},
        "sevenz": {"application/x-7z-compressed", "application/octet-stream"},
        "gzip": {"application/gzip", "application/x-gzip",
                 "application/octet-stream"},
        "script": {"text/x-shellscript", "application/x-sh",
                   "text/plain", "application/octet-stream"},
        "legacy_office": {"application/msword", "application/vnd.ms-excel",
                          "application/vnd.ms-powerpoint", "application/x-ole-storage"},
    }
    allowed = agree.get(kind)
    if allowed is None:
        return "unknown", None
    if declared in allowed or declared.split(";")[0].strip() in allowed:
        return "match", None
    return "mismatch", (
        f"Declared type '{declared}' does not match signature-detected "
        f"'{kind}' ({mime or 'unknown mime'}).")


def _inspect_one(payload: bytes, meta: dict, idx: int, email_id: str,
                 sender_domain: str, do_ocr: bool,
                 deadline: float) -> dict[str, Any]:
    """Inspect a single bounded attachment payload. Never raises."""
    from document_module import pdf_analysis, image_pipeline, html_attachment, docx_analysis

    entry: dict[str, Any] = {
        "attachment_index": idx,
        "filename": _clean(meta.get("filename") or "(unnamed)", 200),
        "content_type": (meta.get("content_type") or "")[:120],
        "size_bytes": meta.get("size_bytes") or 0,
        "sha256": (meta.get("sha256") or "")[:64],
        "inspection_status": "completed",
        "detected_format": "unknown",
        "signature_confidence": "none",
        "declared_type_check": "unknown",
        "extraction_method": "metadata",
        "ocr_mean_score": None,
        "page_count": None,
        "urls": [],
        "qr_payloads": [],
        "signals": [],
        "text_excerpt": "",
        "provenance": {
            "email_id": email_id,
            "attachment_index": idx,
            "filename": _clean(meta.get("filename") or "(unnamed)", 200),
            "sha256": (meta.get("sha256") or "")[:64],
            "location": {"kind": "attachment"},
            "extraction_method": "metadata",
            "ocr_confidence": None,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        },
        "limitations": [],
    }

    sniff = signatures.sniff(payload)
    kind = sniff.get("kind") or "unknown"
    entry["detected_format"] = kind
    entry["signature_confidence"] = sniff.get("confidence") or "none"

    check, mismatch_detail = _declared_vs_detected(
        meta.get("content_type"), kind, sniff.get("mime") or "")
    entry["declared_type_check"] = check
    if mismatch_detail:
        entry["signals"].append({
            "id": "att_declared_type_mismatch", "severity": "medium",
            "detail": _clean(mismatch_detail, 300), "evidence": {}})
    if not signatures.extension_agrees(meta.get("filename") or "", kind):
        entry["signals"].append({
            "id": "att_extension_mismatch", "severity": "low",
            "detail": "Filename extension does not match the "
                      "signature-detected format.",
            "evidence": {"filename": _clean(meta.get("filename"), 200)}})

    res: Optional[dict] = None
    extracted_text = ""
    try:
        if kind == "pdf":
            res = pdf_analysis.analyze_pdf(payload, do_ocr=do_ocr)
            extracted_text = res.get("extracted_text") or ""
            entry["page_count"] = res.get("pages")
            if res.get("ocr"):
                entry["ocr_mean_score"] = (res["ocr"].get("mean_score"))
            entry["provenance"]["location"] = {
                "kind": "pdf", "pages": f"1-{entry['page_count'] or '?'}"}
        elif kind in ("png", "jpeg", "gif", "bmp", "webp"):
            res = image_pipeline.analyze_image(payload)
            extracted_text = res.get("extracted_text") or ""
            ocr = res.get("ocr") or {}
            entry["ocr_mean_score"] = ocr.get("mean_score")
            entry["provenance"]["location"] = {"kind": "image"}
        elif kind == "html":
            res = html_attachment.analyze_html(payload)
            extracted_text = res.get("extracted_text") or ""
            entry["provenance"]["location"] = {"kind": "html"}
        elif kind == "docx":
            res = docx_analysis.analyze_docx(payload)
            extracted_text = res.get("extracted_text") or ""
            entry["provenance"]["location"] = {"kind": "docx"}
        elif kind == "text":
            text = payload[:email_limits.MAX_BODY_TEXT_CHARS].decode(
                "utf-8", "replace")
            res = {"signals": [], "limitations": [],
                   "body_urls_raw": _urls_from_text(text)}
            extracted_text = text
            entry["provenance"]["location"] = {"kind": "text"}
            # M49 — script-extension text gets heuristic script analysis
            # (never executed); signals merge into this attachment entry.
            _fn_ext = (meta.get("filename") or "").rsplit(".", 1)[-1].lower() \
                if "." in (meta.get("filename") or "") else ""
            if _fn_ext in ("js", "jse", "vbs", "vbe", "wsf", "ps1", "bat",
                           "cmd", "hta", "py", "pl", "rb"):
                from document_module import file_intel
                sdet = file_intel.analyze_script(payload,
                                                 meta.get("filename") or "")
                for s in (sdet.get("signals") or [])[:15]:
                    entry["signals"].append({
                        "id": str(s.get("id", "att_script"))[:80],
                        "severity": str(s.get("severity", "info"))[:20],
                        "detail": _clean(s.get("detail"), 400),
                        "evidence": s.get("evidence") or {},
                    })
                res["body_urls_raw"] = sorted(set(
                    (res.get("body_urls_raw") or []) +
                    (sdet.get("urls_found") or [])))
        elif kind in ("docm", "xlsm"):
            entry["inspection_status"] = "rejected"
            entry["limitations"].append(
                "Macro-enabled format detected by signature; content is "
                "never opened (macros are never executed).")
            entry["signals"].append({
                "id": "att_macro_enabled_content", "severity": "high",
                "detail": "Signature indicates a macro-enabled Office "
                          "document; contents were not inspected.",
                "evidence": {"detected_format": kind}})
        elif kind in ("pe", "elf", "macho", "macho_fat", "macho64",
                      "macho_le", "macho64_le", "java_class", "dex",
                      "rar", "sevenz", "gzip", "bzip2", "xz", "zip",
                      "script"):
            # M49 — static file intelligence: binaries are parsed for
            # headers/sections/strings only; archives are never extracted.
            from document_module import file_intel
            res = file_intel.analyze_file(payload, meta.get("filename") or "", kind)
            if res is not None:
                res["body_urls_raw"] = res.get("urls_found") or []
                entry["provenance"]["location"] = {"kind": kind}
            else:
                res = None
        elif kind == "legacy_office":
            entry["inspection_status"] = "unsupported"
            entry["limitations"].append(
                "Legacy Office formats are not parsed; contents are never "
                "opened.")
        else:
            entry["inspection_status"] = "unsupported"
            entry["limitations"].append(
                f"Detected format '{kind}' is not supported for content "
                "inspection; metadata-only analysis applies.")
    except Exception as exc:
        entry["inspection_status"] = "failed"
        entry["limitations"].append(
            f"Content inspection failed safely: {type(exc).__name__}.")
        res = None

    if time.monotonic() > deadline:
        entry["inspection_status"] = "partial"
        entry["limitations"].append("Global inspection time budget reached.")

    if res is not None:
        if res.get("status") in ("failed", "unavailable"):
            entry["inspection_status"] = (
                "failed" if res.get("status") == "failed" else "partial")
            entry["limitations"].extend(
                _clean(l, 300) for l in (res.get("limitations") or [])[:5])
        else:
            entry["limitations"].extend(
                _clean(l, 300) for l in (res.get("limitations") or [])[:5])
        for s in (res.get("signals") or [])[:20]:
            entry["signals"].append({
                "id": str(s.get("id", "att_signal"))[:80],
                "severity": str(s.get("severity", "info"))[:20],
                "detail": _clean(s.get("detail"), 400),
                "evidence": s.get("evidence") or {},
            })
        # URLs: analyzer-reported + regex over extracted/OCR text.
        urls = _analyzer_urls(res)
        urls.extend(_urls_from_text(extracted_text))
        seen, uniq = set(), []
        for u in urls:
            if u not in seen:
                seen.add(u)
                uniq.append(u)
            if len(uniq) >= MAX_CONTENT_URLS:
                break
        entry["urls"] = uniq
        entry["qr_payloads"] = _qr_payloads(res)
        # Language scan over whatever text was extracted (any format).
        for ls in _language_signals(extracted_text, sender_domain):
            entry["signals"].append(ls)
        if extracted_text.strip():
            entry["text_excerpt"] = _clean(extracted_text, MAX_TEXT_SAMPLE_CHARS)
        if kind == "pdf" and (res.get("scanned")):
            entry["provenance"]["location"]["note"] = "scanned_pages_ocr"

    entry["extraction_method"] = _extraction_method(res or {}, kind)
    entry["provenance"]["extraction_method"] = entry["extraction_method"]
    entry["provenance"]["ocr_confidence"] = entry["ocr_mean_score"]
    # Cap stored signals; keep the most severe.
    _SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    entry["signals"].sort(key=lambda s: -_SEV.get(s.get("severity"), 0))
    entry["signals"] = entry["signals"][:20]
    for s in entry["signals"]:
        s["provenance"] = {
            "attachment_index": idx,
            "filename": entry["filename"],
            "sha256": entry["sha256"],
        }
    return entry


# ── Public entry point ──────────────────────────────────────────────────────

def inspect_attachment_content(
    data: bytes,
    parsed: dict,
    *,
    investigation_id: str = "",
    sender_domain: str = "",
    body_urls: Optional[list[str]] = None,
    do_ocr: bool = True,
) -> dict[str, Any]:
    """Inspect bounded attachment contents of a parsed .eml.

    ``parsed`` is the ``mime_parser.parse_eml`` result; ``data`` the raw
    message bytes (payloads are re-decoded under the same bounds).  Returns
    a detector-style report; never raises.
    """
    res: dict[str, Any] = {
        "detector_id": "email_attachment_content",
        "detector_version": "1.0.0",
        "status": "completed",
        "reason": None,
        "signals": [],
        "metrics": {},
        "limitations": [
            "Attachment contents are statically inspected only — nothing is "
            "executed, unpacked, rendered or fetched.",
            "OCR output is best-effort recognition, not ground truth; low "
            "confidence is reported explicitly.",
            "Page-level URL provenance inside PDFs is aggregated per "
            "attachment, not per page.",
        ],
        "attachments": [],
    }

    if not _CONTENT_ENABLED:
        res["status"] = "disabled"
        res["reason"] = "disabled_by_environment"
        res["limitations"].append(
            "Attachment content inspection is disabled "
            "(PHISHGUARD_EMAIL_ATTACHMENT_CONTENT=0).")
        return res

    attachments_meta = parsed.get("attachments") or []
    if not attachments_meta:
        res["metrics"] = {"attachments_reported": 0, "inspected": 0,
                          "skipped": 0, "unsupported": 0, "failed": 0}
        return res

    start = time.monotonic()
    deadline = start + CONTENT_BUDGET_SECONDS
    body_host_urls = set(body_urls or [])

    inspected = skipped = unsupported = failed = 0
    total_bytes = 0
    all_urls: list[str] = []
    entries: list[dict] = []
    index = 0

    try:
        iterator = _iter_attachment_payloads(data)
    except Exception:
        iterator = iter(())

    for meta, payload in iterator:
        # Align with parsed attachment list (same walk order).
        if index >= len(attachments_meta):
            break
        pmeta = attachments_meta[index] or {}
        index += 1
        size = meta.get("size_bytes") or 0

        entry: dict[str, Any]
        if payload is None or size == 0:
            entry = {"attachment_index": index - 1,
                     "filename": _clean(meta.get("filename") or "(unnamed)", 200),
                     "content_type": (meta.get("content_type") or "")[:120],
                     "size_bytes": size, "sha256": (meta.get("sha256") or "")[:64],
                     "inspection_status": "skipped",
                     "detected_format": "unknown", "urls": [], "qr_payloads": [],
                     "signals": [], "limitations": ["Empty or undecodable part."],
                     "provenance": {"email_id": investigation_id,
                                    "attachment_index": index - 1,
                                    "filename": _clean(meta.get("filename") or "(unnamed)", 200),
                                    "sha256": (meta.get("sha256") or "")[:64],
                                    "extraction_method": "none",
                                    "analyzed_at": datetime.now(timezone.utc).isoformat()}}
            skipped += 1
        elif inspected >= MAX_ATTACHMENTS_CONTENT:
            entry = {"attachment_index": index - 1,
                     "filename": _clean(meta.get("filename") or "(unnamed)", 200),
                     "content_type": (meta.get("content_type") or "")[:120],
                     "size_bytes": size, "sha256": (meta.get("sha256") or "")[:64],
                     "inspection_status": "skipped_limit",
                     "detected_format": "unknown", "urls": [], "qr_payloads": [],
                     "signals": [],
                     "limitations": [f"Beyond the {MAX_ATTACHMENTS_CONTENT}-attachment "
                                     "content-inspection limit."],
                     "provenance": {"email_id": investigation_id,
                                    "attachment_index": index - 1,
                                    "filename": _clean(meta.get("filename") or "(unnamed)", 200),
                                    "sha256": (meta.get("sha256") or "")[:64],
                                    "extraction_method": "none",
                                    "analyzed_at": datetime.now(timezone.utc).isoformat()}}
            skipped += 1
        elif size > MAX_ATTACHMENT_CONTENT_BYTES or \
                total_bytes + size > MAX_ATTACHMENT_CONTENT_TOTAL:
            entry = {"attachment_index": index - 1,
                     "filename": _clean(meta.get("filename") or "(unnamed)", 200),
                     "content_type": (meta.get("content_type") or "")[:120],
                     "size_bytes": size, "sha256": (meta.get("sha256") or "")[:64],
                     "inspection_status": "skipped_oversize",
                     "detected_format": "unknown", "urls": [], "qr_payloads": [],
                     "signals": [],
                     "limitations": ["Attachment exceeds per-file or aggregate "
                                     "content-inspection byte limits."],
                     "provenance": {"email_id": investigation_id,
                                    "attachment_index": index - 1,
                                    "filename": _clean(meta.get("filename") or "(unnamed)", 200),
                                    "sha256": (meta.get("sha256") or "")[:64],
                                    "extraction_method": "none",
                                    "analyzed_at": datetime.now(timezone.utc).isoformat()}}
            skipped += 1
        elif time.monotonic() > deadline:
            entry = {"attachment_index": index - 1,
                     "filename": _clean(meta.get("filename") or "(unnamed)", 200),
                     "content_type": (meta.get("content_type") or "")[:120],
                     "size_bytes": size, "sha256": (meta.get("sha256") or "")[:64],
                     "inspection_status": "skipped_budget",
                     "detected_format": "unknown", "urls": [], "qr_payloads": [],
                     "signals": [],
                     "limitations": ["Inspection time budget exhausted."],
                     "provenance": {"email_id": investigation_id,
                                    "attachment_index": index - 1,
                                    "filename": _clean(meta.get("filename") or "(unnamed)", 200),
                                    "sha256": (meta.get("sha256") or "")[:64],
                                    "extraction_method": "none",
                                    "analyzed_at": datetime.now(timezone.utc).isoformat()}}
            skipped += 1
        else:
            total_bytes += size
            inspected += 1
            entry = _inspect_one(payload, meta, index - 1, investigation_id,
                                 sender_domain, do_ocr, deadline)
            st = entry.get("inspection_status")
            if st in ("failed",):
                failed += 1
            elif st in ("unsupported", "rejected"):
                unsupported += 1

        # Merge entry signals into the aggregate list (bounded).
        for s in entry.get("signals") or []:
            if len(res["signals"]) < MAX_CONTENT_SIGNALS:
                res["signals"].append(s)
        for u in entry.get("urls") or []:
            if u not in all_urls:
                all_urls.append(u)
        entries.append(entry)

    # Entries for attachments never reached by the walk (parser caps).
    for j in range(index, len(attachments_meta)):
        skipped += 1
        entries.append({
            "attachment_index": j,
            "filename": _clean((attachments_meta[j] or {}).get("filename") or "(unnamed)", 200),
            "content_type": ((attachments_meta[j] or {}).get("content_type") or "")[:120],
            "size_bytes": (attachments_meta[j] or {}).get("size_bytes") or 0,
            "sha256": ((attachments_meta[j] or {}).get("sha256") or "")[:64],
            "inspection_status": "skipped_limit",
            "detected_format": "unknown", "urls": [], "qr_payloads": [],
            "signals": [],
            "limitations": ["Beyond MIME walk limits; not inspected."],
            "provenance": {"email_id": investigation_id, "attachment_index": j,
                           "filename": _clean((attachments_meta[j] or {}).get("filename") or "(unnamed)", 200),
                           "sha256": ((attachments_meta[j] or {}).get("sha256") or "")[:64],
                           "extraction_method": "none",
                           "analyzed_at": datetime.now(timezone.utc).isoformat()},
        })

    res["attachments"] = entries
    res["metrics"] = {
        "attachments_reported": len(attachments_meta),
        "inspected": inspected,
        "skipped": skipped,
        "unsupported": unsupported,
        "failed": failed,
        "unique_attachment_urls": len(all_urls),
        "urls_also_in_body": sum(1 for u in all_urls if u in body_host_urls),
        "qr_payloads": sum(len(e.get("qr_payloads") or []) for e in entries),
        "elapsed_ms": round((time.monotonic() - start) * 1000, 1),
    }
    if inspected == 0 and attachments_meta:
        res["status"] = "unavailable"
        res["reason"] = "no_attachment_inspected"
    elif failed or skipped:
        res["status"] = "partial"
    if skipped or unsupported:
        res["limitations"].append(
            "Some attachments were skipped or unsupported; findings cover "
            "inspected attachments only.")
    return res
