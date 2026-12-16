"""M30 — Document intelligence orchestration.

``analyze_document`` accepts raw file bytes + filename, verifies the file
signature (never trusting extensions), dispatches to the format-specific
analyzer, correlates extracted entities through the shared URL classifier,
and returns a single evidence-only report.

Nothing is executed: no macros, JavaScript, embedded objects, external
resources or network fetches. Original bytes are analysed in memory and
never persisted by this module.
"""

import time
import uuid
from typing import Any, Optional

from intelligence_module.evidence import sanitize_evidence_text

from . import limits, signatures
from .entities import correlate_entities, extract_entities
from .fusion import fuse_document_risk


_SCRIPT_TEXT_EXTS = {"js", "jse", "vbs", "vbe", "wsf", "ps1", "bat", "cmd",
                     "hta", "py", "pl", "rb"}
_MACRO_PART_PREFIXES = (
    ("word/vbaProject.bin", "docm_vba_project", "high",
     "Macro-enabled document carries a VBA project (never opened)."),
    ("word/activeX/", "docm_activex", "high",
     "Macro-enabled document carries ActiveX controls."),
    ("word/embeddings/", "docm_embedded_object", "medium",
     "Macro-enabled document carries embedded OLE objects."),
    ("xl/vbaProject.bin", "xlsm_vba_project", "high",
     "Macro-enabled workbook carries a VBA project (never opened)."),
    ("xl/activeX/", "xlsm_activex", "high",
     "Macro-enabled workbook carries ActiveX controls."),
)


def _inventory_macros(data: bytes, kind: str) -> dict:
    """Name-level macro/active-content inventory for rejected docm/xlsm.

    Uses the ZIP guard — member names only; VBA binaries are never read.
    """
    from .archive_guard import safe_zip_open
    res = {
        "detector_id": "macro_inventory", "detector_version": "1.0.0",
        "status": "completed", "signals": [], "limitations": [],
        "metrics": {},
    }
    zf = safe_zip_open(data)
    if zf is None:
        res["status"] = "failed"
        res["reason"] = "zip_guard_rejected"
        res["limitations"].append("Container failed ZIP safety checks.")
        return res
    try:
        names = zf.namelist()
        found = []
        for prefix, sid, sev, detail in _MACRO_PART_PREFIXES:
            hits = [n for n in names if n.startswith(prefix)]
            if hits:
                found.append({"prefix": prefix, "count": len(hits)})
                res["signals"].append({
                    "id": sid, "severity": sev, "detail": detail,
                    "evidence": {"part": hits[0][:200], "count": len(hits)}})
        res["metrics"] = {"members": len(names), "active_parts": found}
    finally:
        try:
            zf.close()
        except Exception:
            pass
    return res


def _sanitize_signals(signals: list) -> list:
    out = []
    for s in signals or []:
        out.append({
            "id": str(s.get("id", "unknown"))[:80],
            "severity": str(s.get("severity", "info"))[:20],
            "detail": sanitize_evidence_text(s.get("detail") or "")[:400],
            "evidence": s.get("evidence") or {},
        })
    return out[:80]


def _narrative(report: dict) -> str:
    parts = []
    fmt = report.get("detected_format") or "unknown"
    parts.append(f"Document '{(report.get('filename') or '')[:80]}' was analysed "
                 f"as {fmt} (signature-verified).")
    fusion = report.get("fusion") or {}
    parts.append(f"Assessment: {fusion.get('risk_level', 'unknown')} "
                 f"(heuristic index {fusion.get('risk_index', 0):.2f}).")
    metrics = report.get("extraction", {}).get("metrics", {})
    if metrics.get("ocr_mean_score") is not None:
        parts.append(f"OCR mean confidence {metrics['ocr_mean_score']:.2f}.")
    urls = (report.get("entities") or {}).get("url_count", 0)
    if urls:
        parts.append(f"{urls} URL(s) extracted and statically classified; "
                     "none were fetched.")
    lim = report.get("limitations") or []
    if lim:
        parts.append(f"Limitations: {'; '.join(lim[:3])}")
    return " ".join(parts)


async def analyze_document(data: bytes, filename: str = "",
                           do_ocr: bool = True) -> dict[str, Any]:
    """Analyse an uploaded document/image. Async for evidence recording parity."""
    start = time.monotonic()
    investigation_id = f"doc-{uuid.uuid4().hex[:12]}"

    report: dict[str, Any] = {
        "investigation_id": investigation_id,
        "filename": sanitize_evidence_text(filename or "")[:200],
        "size_bytes": len(data),
        "detected_format": "unknown",
        "signature_confidence": "none",
        "extension_mismatch": False,
        "status": "completed",
        "detectors": {},
        "extraction": {"metrics": {}, "warnings": []},
        "entities": {},
        "urls_classified": [],
        "fusion": {},
        "limitations": [],
        "elapsed_ms": 0,
    }

    if not data:
        report["status"] = "failed"
        report["reason"] = "empty_file"
        report["elapsed_ms"] = int((time.monotonic() - start) * 1000)
        return report
    if len(data) > limits.MAX_DOC_BYTES:
        report["status"] = "failed"
        report["reason"] = "file_too_large"
        report["limitations"].append(
            f"File exceeds {limits.MAX_DOC_BYTES} byte limit.")
        report["elapsed_ms"] = int((time.monotonic() - start) * 1000)
        return report

    sig = signatures.sniff(data)
    kind = sig.get("kind", "unknown")
    report["detected_format"] = kind
    report["signature_confidence"] = sig.get("confidence", "none")
    report["extension_mismatch"] = not signatures.extension_agrees(filename, kind)
    # M49 — content hash + optional (env-gated) hash reputation lookup.
    from . import file_intel as _file_intel
    report["sha256"] = _file_intel.sha256_of(data)
    report["hash_ti"] = _file_intel.check_hash_ti(report["sha256"])
    if report["extension_mismatch"]:
        report["limitations"].append(
            "Filename extension does not match detected content signature.")

    detectors: dict[str, Optional[dict]] = {}
    all_text_parts: list[str] = []
    all_raw_urls: list[str] = []
    qr_result = None

    try:
        if kind in ("png", "jpeg", "gif", "bmp", "webp"):
            from .image_pipeline import analyze_image
            det = analyze_image(data)
            detectors["image"] = det
            all_text_parts.append(det.get("extracted_text") or "")
            qr_result = det.get("qr")
            report["extraction"]["metrics"]["ocr_mean_score"] = (
                (det.get("ocr") or {}).get("mean_score"))
            report["extraction"]["metrics"]["image_info"] = det.get("image_info")
        elif kind == "pdf":
            from .pdf_analysis import analyze_pdf
            det = analyze_pdf(data, do_ocr=do_ocr)
            detectors["pdf"] = det
            all_text_parts.append(det.get("extracted_text") or "")
            all_raw_urls.extend(det.get("body_urls_raw") or [])
            all_raw_urls.extend(det.get("links") or [])
            report["extraction"]["metrics"]["pages"] = det.get("pages")
            report["extraction"]["metrics"]["pdf_ocr_mean_score"] = (
                (det.get("ocr") or {}).get("mean_score"))
        elif kind == "docx":
            from .docx_analysis import analyze_docx
            det = analyze_docx(data)
            detectors["office"] = det
            all_text_parts.append(det.get("extracted_text") or "")
            all_raw_urls.extend(det.get("body_urls_raw") or [])
        elif kind == "xlsx":
            from .xlsx_analysis import analyze_xlsx
            det = analyze_xlsx(data)
            detectors["office"] = det
            all_text_parts.append(det.get("extracted_text") or "")
            all_raw_urls.extend(det.get("body_urls_raw") or [])
        elif kind in ("docm", "xlsm"):
            report["status"] = "rejected"
            report["reason"] = "macro_enabled_format"
            report["limitations"].append(
                "Macro-enabled Office formats are not analysed (active content risk).")
            # M49 — macro presence is still inventoried (names only, via the
            # ZIP guard); VBA is never opened or executed.
            detectors["macro_inventory"] = _inventory_macros(data, kind)
        elif kind == "legacy_office":
            report["status"] = "unsupported"
            report["reason"] = "legacy_office_format"
            report["limitations"].append(
                "Legacy binary Office formats (DOC/XLS) are not supported; "
                "convert to OOXML first.")
        elif kind == "html":
            from .html_attachment import analyze_html
            det = analyze_html(data)
            detectors["html"] = det
            all_text_parts.append(det.get("extracted_text") or "")
            all_raw_urls.extend(det.get("body_urls_raw") or [])
        elif kind in ("zip", "rar", "sevenz", "gzip", "bzip2", "xz"):
            from . import file_intel
            det = file_intel.analyze_file(data, filename or "", kind)
            detectors["archive"] = det
            all_raw_urls.extend(det.get("urls_found") or [])
        elif kind in ("pe", "elf", "macho", "macho_fat", "macho64",
                      "macho_le", "macho64_le", "java_class", "dex"):
            from . import file_intel
            det = file_intel.analyze_file(data, filename or "", kind)
            detectors["binary"] = det
            all_raw_urls.extend(det.get("urls_found") or [])
        elif kind == "script":
            from . import file_intel
            det = file_intel.analyze_file(data, filename or "", kind)
            detectors["script"] = det
            all_raw_urls.extend(det.get("urls_found") or [])
            all_text_parts.append(det.get("extracted_text") or "")
        elif kind == "text":
            text = data[:limits.MAX_PDF_TEXT_CHARS].decode("utf-8", "replace")
            detectors["text"] = {
                "detector_id": "text_extract", "detector_version": "1.0.0",
                "status": "completed", "signals": [], "limitations": [],
                "extracted_text": text,
            }
            all_text_parts.append(text)
            # M49 — script-extension text files get heuristic script analysis
            # (never executed); the extension mismatch is already flagged.
            ext = (filename or "").rsplit(".", 1)[-1].lower() \
                if "." in (filename or "") else ""
            if ext in _SCRIPT_TEXT_EXTS:
                from . import file_intel
                sdet = file_intel.analyze_script(data, filename or "")
                detectors["script"] = sdet
                all_raw_urls.extend(sdet.get("urls_found") or [])
        else:
            report["status"] = "unsupported"
            report["reason"] = "unrecognised_format"
            report["limitations"].append(
                "File signature not recognised; supported: PNG/JPEG/GIF/BMP/WEBP, "
                "PDF, DOCX, XLSX, HTML, plain text.")
    except Exception as exc:
        report["status"] = "failed"
        report["reason"] = f"analysis_error:{type(exc).__name__}"
        report["limitations"].append("Analysis failed safely; partial results may exist.")

    # Aggregate detector outputs into report.
    combined_text = "\n".join(p for p in all_text_parts if p)
    entities = extract_entities(combined_text, all_raw_urls)
    entity_corr = correlate_entities(entities, qr_result=qr_result)

    report["entities"] = {
        "url_count": len(entities.get("urls") or []),
        "unique_hosts": len(entities.get("hosts") or []),
        "email_count": len(entities.get("emails") or []),
        "hosts": (entities.get("hosts") or [])[:25],
        "emails": (entities.get("emails") or [])[:25],
    }
    report["urls_classified"] = entity_corr.get("urls_classified") or []

    # Normalise detector entries for the report.
    for name, det in detectors.items():
        if det is None:
            continue
        report["detectors"][name] = {
            "detector_id": det.get("detector_id"),
            "detector_version": det.get("detector_version"),
            "status": det.get("status"),
            "reason": det.get("reason"),
            "signals": _sanitize_signals(det.get("signals")),
            "metrics": det.get("metrics") or {},
            "limitations": (det.get("limitations") or [])[:10],
            **({"text_excerpt": sanitize_evidence_text(det.get("extracted_text") or "")[:2000]}
               if det.get("extracted_text") else {}),
            # Keep rich fields for formats that define them.
            **({"links": (det.get("links") or [])[:limits.MAX_PDF_LINKS]}
               if name == "pdf" else {}),
            **({"embedded_files": (det.get("embedded_files") or [])[:50]}
               if name == "pdf" else {}),
            **({"pages": det.get("pages")} if name == "pdf" else {}),
            **({"scanned": det.get("scanned")} if name == "pdf" else {}),
            **({"form_fields": (det.get("form_fields") or [])[:50]}
               if name == "pdf" else {}),
            **({"external_rels": (det.get("external_rels") or [])[:limits.MAX_URLS_REPORTED]}
               if name == "office" and det.get("detector_id") == "docx_analysis" else {}),
            **({"sheets": det.get("sheets")} if name == "office" and det.get("detector_id") == "xlsx_analysis" else {}),
            **({"cells_scanned": det.get("cells_scanned")} if name == "office" and det.get("detector_id") == "xlsx_analysis" else {}),
            **({"formula_count": det.get("formula_count")} if name == "office" and det.get("detector_id") == "xlsx_analysis" else {}),
            **({"password_fields": det.get("password_fields")} if name == "html" else {}),
            **({"scripts": det.get("scripts"), "iframes": det.get("iframes")} if name == "html" else {}),
        }
        # Image detector rich fields.
        if name == "image" and det.get("ocr"):
            report["detectors"]["image"]["ocr"] = {
                k: det["ocr"].get(k) for k in
                ("status", "mean_score", "rotation_used", "lines")
                if k in det["ocr"]
            }
            if det["ocr"].get("lines"):
                report["detectors"]["image"]["ocr"]["lines"] = det["ocr"]["lines"][:100]
        if name == "image" and det.get("qr"):
            report["detectors"]["image"]["qr"] = {
                "status": det["qr"].get("status"),
                "payloads": det["qr"].get("payloads") or [],
                "metrics": det["qr"].get("metrics") or {},
            }
        if name == "pdf" and det.get("ocr"):
            report["detectors"]["pdf"]["ocr"] = {
                k: det["ocr"].get(k) for k in
                ("status", "mean_score", "pages_ocr") if k in det["ocr"]
            }

    # Aggregate limitations (dedup, bounded).
    lims = list(report["limitations"])
    for det in report["detectors"].values():
        lims.extend(det.get("limitations") or [])
    seen = set()
    report["limitations"] = [x for x in lims if not (x in seen or seen.add(x))][:20]

    fusion = fuse_document_risk(
        {name: {"signals": d.get("signals") or [],
                "status": d.get("status")}
         for name, d in report["detectors"].items()},
        entity_result={"signals": entity_corr.get("signals") or [],
                       "metrics": entity_corr.get("metrics") or {}},
    )
    report["fusion"] = fusion
    report["narrative"] = _narrative(report)
    report["elapsed_ms"] = int((time.monotonic() - start) * 1000)
    return report


async def record_document_evidence(report: dict) -> list:
    """Persist a compact evidence summary — never file contents."""
    try:
        from intelligence_module.evidence import record_evidence
    except Exception:
        return []
    records = []
    scan_id = report.get("investigation_id", "unknown")
    fusion = report.get("fusion") or {}
    try:
        rec = await record_evidence(
            scan_id=scan_id, source="document_api", engine="document_module",
            evidence_type="document_assessment",
            finding={
                "risk_level": fusion.get("risk_level"),
                "risk_index": fusion.get("risk_index"),
                "confidence": fusion.get("confidence"),
                "detected_format": report.get("detected_format"),
                "filename": (report.get("filename") or "")[:120],
                "sha256": (report.get("sha256") or "")[:64],
                "hash_ti": (report.get("hash_ti") or {}).get("status"),
                "status": report.get("status"),
                "url_count": (report.get("entities") or {}).get("url_count"),
                "factor_count": len(fusion.get("factors") or []),
            },
            confidence=fusion.get("confidence"),
            provenance={"origin": "document_intake", "module_version": "1.0.0"},
        )
        records.append(rec)
        for f in (fusion.get("factors") or [])[:10]:
            rec = await record_evidence(
                scan_id=scan_id, source="document_api", engine="document_module",
                evidence_type="document_factor",
                finding={"signal": f.get("signal"), "severity": f.get("severity"),
                         "detail": f.get("detail"), "category": f.get("category")},
                confidence=fusion.get("confidence"),
                provenance={"origin": "document_intake", "detector": f.get("detector")},
            )
            records.append(rec)
    except Exception:
        pass
    return records
