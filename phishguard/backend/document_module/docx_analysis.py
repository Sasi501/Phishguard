"""M30 — DOCX static analysis.

Extracts text, hyperlinks and relationship targets; inventories embedded
objects and active content. Macro-enabled formats (DOCM) are rejected at
signature level. External relationships are recorded as evidence — targets
are never fetched.
"""

import io
import re
import zipfile
from typing import Any
from urllib.parse import urlparse

from . import limits
from .archive_guard import safe_zip_open

_URL_RE = re.compile(r"https?://[^\s<>()\[\]\"']+", re.I)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

_ACTIVE_PARTS = [
    ("word/vbaProject.bin", "docx_vba_project", "high",
     "Document contains a VBA project (macro code)."),
    ("word/activeX/", "docx_activex", "high",
     "Document contains ActiveX controls."),
    ("word/embeddings/", "docx_embedded_object", "medium",
     "Document contains embedded OLE objects."),
    ("word/glossary/", "docx_glossary", "info", "Document contains a glossary part."),
]


def analyze_docx(data: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {
        "detector_id": "docx_analysis", "detector_version": "1.0.0",
        "status": "completed", "signals": [], "limitations": [],
        "text_chars": 0, "links": [], "external_rels": [],
        "embedded_parts": [], "extracted_text": "", "body_urls_raw": [],
    }
    signals = result["signals"]

    zf = safe_zip_open(data)
    if zf is None:
        result["status"] = "failed"
        result["reason"] = "zip_guard_rejected"
        result["limitations"].append("DOCX container failed ZIP safety checks.")
        return result

    try:
        names = zf.namelist()
        # Active-content inventory (names only — contents never executed).
        for prefix, sid, sev, detail in _ACTIVE_PARTS:
            hits = [n for n in names if n.startswith(prefix)][:20]
            for h in hits[:3]:
                signals.append({"id": sid, "severity": sev,
                                "detail": f"{detail} Part: {h[:120]}",
                                "evidence": {"part": h[:200]}})
            if hits:
                result["embedded_parts"].append({"prefix": prefix, "count": len(hits)})

        # Relationship targets — external hyperlinks and OLE links.
        rel_names = [n for n in names
                     if n.startswith("word/_rels/") and n.endswith(".rels")]
        ext_targets: list[str] = []
        for rn in rel_names[:50]:
            try:
                import xml.etree.ElementTree as ET
                root = ET.fromstring(zf.read(rn)[:2 * 1024 * 1024])
                for rel in root.iter():
                    if rel.tag.endswith("Relationship"):
                        target = rel.get("Target") or ""
                        mode = (rel.get("TargetMode") or "").lower()
                        rtype = rel.get("Type") or ""
                        if mode == "external" or target.lower().startswith(
                                ("http://", "https://", "file://", "mailto:")):
                            ext_targets.append(target[:2000])
                            if rtype and "hyperlink" not in rtype:
                                signals.append({
                                    "id": "docx_external_relationship", "severity": "medium",
                                    "detail": f"External relationship ({rtype.rsplit('/',1)[-1]}): "
                                              f"{target[:150]}",
                                    "evidence": {"type": rtype[-60:], "target": target[:300]},
                                })
            except Exception:
                continue
        result["external_rels"] = sorted(set(ext_targets))[:limits.MAX_URLS_REPORTED]

        # Text extraction via python-docx (body + tables), bounded.
        try:
            import docx
            doc = docx.Document(io.BytesIO(data))
            chunks: list[str] = []
            count = 0
            for p in doc.paragraphs:
                if count >= limits.MAX_DOCX_PARAS:
                    result["limitations"].append("Paragraph cap reached; partial text.")
                    break
                t = (p.text or "").strip()
                if t:
                    chunks.append(t)
                    count += 1
            for ti, table in enumerate(doc.tables[:limits.MAX_DOCX_TABLES]):
                for row in table.rows:
                    cells = [(c.text or "").strip() for c in row.cells]
                    line = " | ".join(c for c in cells if c)
                    if line:
                        chunks.append(line)
            text = "\n".join(chunks)
            result["text_chars"] = len(text)
            result["extracted_text"] = text[:limits.MAX_PDF_TEXT_CHARS]
        except Exception as exc:
            result["status"] = "partial"
            result["limitations"].append(f"python-docx text extraction failed: {type(exc).__name__}")

        # URLs/emails in extracted text + external rels.
        found = set(_URL_RE.findall(result["extracted_text"]))
        found.update(u for u in result["external_rels"]
                     if u.lower().startswith(("http://", "https://")))
        result["body_urls_raw"] = sorted(found)[:limits.MAX_URLS_REPORTED]
        result["emails_found"] = sorted(set(_EMAIL_RE.findall(result["extracted_text"])))[:limits.MAX_EMAILS_REPORTED]

        # Hyperlink-heavy or credential-form documents get a soft signal.
        if re.search(r"verify your account|confirm your password|enter your (password|credentials|otp)",
                     result["extracted_text"], re.I):
            signals.append({"id": "docx_credential_language", "severity": "medium",
                            "detail": "Document text contains credential-request language.",
                            "evidence": {}})
    finally:
        try:
            zf.close()
        except Exception:
            pass
    return result
