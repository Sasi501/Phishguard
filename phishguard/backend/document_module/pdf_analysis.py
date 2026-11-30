"""M30 — PDF static forensics and text/OCR extraction.

Uses PyMuPDF (fitz) for structure-aware parsing: encryption state, page
count, text layer, links, embedded files, active-content markers. Scanned
PDFs (no usable text layer) fall back to bounded page rasterisation + OCR.
Active content is detected and reported — never executed.
"""

import re
import time
from typing import Any, Optional

from . import limits

# Raw-byte markers scanned inside the PDF object stream (bounded, cheap).
_ACTIVE_MARKERS = [
    (rb"/JavaScript", "pdf_javascript", "high",
     "PDF contains a JavaScript name tree or action."),
    (rb"/JS", "pdf_javascript", "high",
     "PDF contains a JavaScript action."),
    (rb"/OpenAction", "pdf_open_action", "medium",
     "PDF defines an OpenAction that runs on open."),
    (rb"/AA", "pdf_additional_actions", "low",
     "PDF contains additional-actions dictionaries."),
    (rb"/Launch", "pdf_launch_action", "high",
     "PDF contains a Launch action (external program execution)."),
    (rb"/SubmitForm", "pdf_submit_form", "medium",
     "PDF contains a SubmitForm action (data exfiltration vector)."),
    (rb"/RichMedia", "pdf_rich_media", "medium",
     "PDF embeds rich media (Flash-era active content)."),
    (rb"/EmbeddedFiles", "pdf_embedded_files", "medium",
     "PDF carries an EmbeddedFiles name tree."),
    (rb"/XFA", "pdf_xfa_form", "medium",
     "PDF contains an XFA form (XML Forms Architecture)."),
    (rb"/AcroForm", "pdf_acroform", "info",
     "PDF contains interactive form fields."),
]

_URL_RE = re.compile(r"https?://[^\s<>()\[\]\"']+", re.I)


def _scan_markers(data: bytes, signals: list) -> None:
    # Bound scan to first 4 MB — markers live in catalog/name dictionaries
    # which appear early; full scan is unnecessary for large files.
    head = data[:4 * 1024 * 1024]
    seen = set()
    for needle, sid, sev, detail in _ACTIVE_MARKERS:
        if needle in head and sid not in seen:
            seen.add(sid)
            signals.append({"id": sid, "severity": sev, "detail": detail,
                            "evidence": {"marker": needle.decode()}})


def _page_text(page) -> str:
    try:
        return page.get_text("text") or ""
    except Exception:
        return ""


def analyze_pdf(data: bytes, do_ocr: bool = True) -> dict[str, Any]:
    """Analyse a PDF. Returns detector-style result dict."""
    result: dict[str, Any] = {
        "detector_id": "pdf_analysis", "detector_version": "1.0.0",
        "status": "completed", "signals": [], "limitations": [],
        "pages": 0, "text_chars": 0, "links": [], "metadata": {},
        "embedded_files": [], "ocr": None, "extracted_text": "",
    }
    signals = result["signals"]
    start = time.monotonic()

    try:
        import fitz  # PyMuPDF
    except Exception:
        result["status"] = "unavailable"
        result["reason"] = "pymupdf_unavailable"
        result["limitations"].append("PyMuPDF is not installed.")
        return result

    _scan_markers(data, signals)

    try:
        doc = fitz.open(stream=data, filetype="pdf")
    except Exception as exc:
        result["status"] = "failed"
        result["reason"] = f"pdf_open_failed:{type(exc).__name__}"
        result["limitations"].append("PDF could not be opened (malformed or encrypted).")
        return result

    try:
        if doc.needs_pass:
            result["status"] = "unavailable"
            result["reason"] = "password_protected"
            result["limitations"].append(
                "PDF is password-protected; content was not decrypted or analysed.")
            signals.append({"id": "pdf_password_protected", "severity": "info",
                            "detail": "PDF requires a password; analysis skipped.",
                            "evidence": {}})
            return result

        n_pages = doc.page_count
        result["pages"] = n_pages
        if n_pages > limits.MAX_PDF_PAGES:
            signals.append({"id": "pdf_page_cap", "severity": "info",
                            "detail": f"PDF has {n_pages} pages; only first "
                                      f"{limits.MAX_PDF_PAGES} analysed.",
                            "evidence": {"pages": n_pages}})
            result["limitations"].append(
                f"Page count {n_pages} exceeds cap {limits.MAX_PDF_PAGES}; partial analysis.")
            pages_to_read = list(range(min(n_pages, limits.MAX_PDF_PAGES)))
        else:
            pages_to_read = list(range(n_pages))

        # Metadata forensics (recorded, sanitised later by caller).
        try:
            meta = doc.metadata or {}
            result["metadata"] = {k: str(v)[:300] for k, v in meta.items() if v}
        except Exception:
            pass

        texts: list[str] = []
        links: list[str] = []
        image_count = 0
        text_pages = 0
        for pno in pages_to_read:
            if time.monotonic() - start > limits.MAX_PROCESS_SECONDS:
                result["limitations"].append("Processing time budget exceeded; partial results.")
                break
            page = doc.load_page(pno)
            t = _page_text(page)
            if t.strip():
                text_pages += 1
            texts.append(t)
            try:
                for lk in page.get_links():
                    uri = lk.get("uri")
                    if uri and len(links) < limits.MAX_PDF_LINKS:
                        links.append(str(uri)[:2000])
            except Exception:
                pass
            try:
                image_count += len(page.get_images(full=True))
            except Exception:
                pass

        full_text = "\n".join(texts)
        result["text_chars"] = len(full_text)
        result["extracted_text"] = full_text[:limits.MAX_PDF_TEXT_CHARS]
        result["links"] = links
        result["image_count"] = image_count
        if image_count:
            result["metrics_images"] = image_count

        scanned = text_pages == 0 or (
            n_pages > 0 and result["text_chars"] < 40 * max(1, len(pages_to_read))
        )
        if scanned:
            signals.append({"id": "pdf_scanned_no_text_layer", "severity": "info",
                            "detail": "PDF appears scanned (little/no text layer); "
                                      "OCR fallback attempted.",
                            "evidence": {"pages": len(pages_to_read)}})
            result["scanned"] = True
            if do_ocr:
                result["ocr"] = _ocr_pdf_pages(doc, pages_to_read[:limits.MAX_OCR_PDF_PAGES], start)
                ocr_text = (result["ocr"] or {}).get("text") or ""
                if ocr_text:
                    result["extracted_text"] = (result["extracted_text"] + "\n" + ocr_text)[
                        :limits.MAX_PDF_TEXT_CHARS]
            else:
                result["limitations"].append("OCR disabled; scanned content not analysed.")
        else:
            result["scanned"] = False

        # Embedded files inventory (names only, contents never extracted).
        try:
            for name in doc.embfile_names() or []:
                result["embedded_files"].append(str(name)[:300])
                signals.append({"id": "pdf_embedded_file", "severity": "medium",
                                "detail": f"PDF embeds file '{str(name)[:120]}'.",
                                "evidence": {"name": str(name)[:200]}})
        except Exception:
            pass

        # Form fields inventory.
        try:
            widgets = []
            for pno in pages_to_read[:10]:
                widgets.extend(doc.load_page(pno).widgets() or [])
            if widgets:
                fields = [w.field_name for w in widgets if getattr(w, "field_name", None)]
                result["form_fields"] = fields[:100]
                cred = [f for f in fields if re.search(r"pass|pwd|credential|ssn|card", f, re.I)]
                if cred:
                    signals.append({"id": "pdf_credential_form_fields", "severity": "high",
                                    "detail": "PDF form contains credential-like fields "
                                              f"({', '.join(cred[:5])}).",
                                    "evidence": {"fields": cred[:10]}})
        except Exception:
            pass

        # URL extraction from text layer (annotation for entity pipeline).
        found = set(_URL_RE.findall(result["extracted_text"]))
        result["body_urls_raw"] = sorted(found)[:limits.MAX_URLS_REPORTED]

        if result["text_chars"] == 0 and not scanned:
            result["limitations"].append("No extractable text found in PDF.")
    finally:
        try:
            doc.close()
        except Exception:
            pass

    return result


def _ocr_pdf_pages(doc, page_nos: list[int], start: float) -> Optional[dict]:
    """Render PDF pages to pixmap and OCR them (bounded)."""
    try:
        from .image_pipeline import run_ocr
        import fitz
        texts, scores = [], []
        zoom = limits.MAX_PDF_OCR_DPI / 72.0
        mat = fitz.Matrix(zoom, zoom)
        for pno in page_nos:
            if time.monotonic() - start > limits.MAX_PROCESS_SECONDS:
                break
            page = doc.load_page(pno)
            pix = page.get_pixmap(matrix=mat, alpha=False)
            png = pix.tobytes("png")
            # Decode via Pillow then OCR.
            from PIL import Image
            import io
            img = Image.open(io.BytesIO(png))
            res = run_ocr(img, time_budget=max(1.0, limits.MAX_PROCESS_SECONDS - (time.monotonic() - start)))
            if res.get("text"):
                texts.append(res["text"])
            if res.get("mean_score") is not None:
                scores.append(res["mean_score"])
        if not texts:
            return {"detector_id": "pdf_ocr", "detector_version": "1.0.0",
                    "status": "completed_empty", "text": "",
                    "mean_score": None, "pages_ocr": len(page_nos),
                    "limitations": ["OCR produced no text from scanned pages."]}
        mean = sum(scores) / len(scores) if scores else None
        return {"detector_id": "pdf_ocr", "detector_version": "1.0.0",
                "status": "completed", "text": "\n".join(texts)[:limits.MAX_PDF_TEXT_CHARS],
                "mean_score": round(mean, 4) if mean is not None else None,
                "pages_ocr": len(page_nos),
                "limitations": ["OCR on rendered pages; recognition errors possible."]}
    except Exception as exc:
        return {"detector_id": "pdf_ocr", "detector_version": "1.0.0",
                "status": "failed", "reason": f"ocr_failed:{type(exc).__name__}",
                "text": "", "limitations": ["PDF OCR fallback failed."]}
