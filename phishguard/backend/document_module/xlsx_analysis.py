"""M30 — XLSX static analysis.

Reads worksheets in read-only streaming mode. Detects formulas (especially
HYPERLINK/WEBSERVICE/external references), external links, and extracts
cell text containing URLs/emails. No formulas are evaluated; no external
references are resolved.
"""

import io
import re
import zipfile
from typing import Any

from . import limits
from .archive_guard import safe_zip_open

_URL_RE = re.compile(r"https?://[^\s<>()\[\]\"']+", re.I)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_DANGEROUS_FORMULAS = re.compile(
    r"^=\s*(HYPERLINK|WEBSERVICE|RTD|CALL|REGISTER\.ID|DDE)\s*\(", re.I)
_SUSPICIOUS_FORMULA = re.compile(
    r"^=\s*.*(http://|https://|\.exe|\.bat|\.ps1|cmd\.exe|powershell)", re.I)


def analyze_xlsx(data: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {
        "detector_id": "xlsx_analysis", "detector_version": "1.0.0",
        "status": "completed", "signals": [], "limitations": [],
        "sheets": [], "cells_scanned": 0, "formulas": [],
        "external_links": [], "extracted_text": "", "body_urls_raw": [],
    }
    signals = result["signals"]

    zf = safe_zip_open(data)
    if zf is None:
        result["status"] = "failed"
        result["reason"] = "zip_guard_rejected"
        result["limitations"].append("XLSX container failed ZIP safety checks.")
        return result

    try:
        names = zf.namelist()
        # External link parts — recorded, never resolved.
        ext = [n for n in names if n.startswith("xl/externalLinks/") and n.endswith(".rels")]
        result["external_links"] = ext[:20]
        for n in ext[:5]:
            signals.append({"id": "xlsx_external_link", "severity": "medium",
                            "detail": f"Workbook references external link part '{n}'.",
                            "evidence": {"part": n[:200]}})
        # VBA / activeX inside xlsx package.
        for prefix, sid, sev in (("xl/vbaProject.bin", "xlsx_vba_project", "high"),
                                 ("xl/activeX/", "xlsx_activex", "high")):
            hits = [n for n in names if n.startswith(prefix)]
            if hits:
                signals.append({"id": sid, "severity": sev,
                                "detail": f"Workbook contains active content ({prefix}).",
                                "evidence": {"part": hits[0][:200]}})

        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True,
                                    data_only=False, keep_links=False)
        try:
            texts: list[str] = []
            urls: set[str] = set()
            emails: set[str] = set()
            formula_count = 0
            cells = 0
            for ws in wb.worksheets[:limits.MAX_XLSX_SHEETS]:
                result["sheets"].append(ws.title[:100])
                for row in ws.iter_rows(values_only=True):
                    for v in row:
                        if v is None:
                            continue
                        cells += 1
                        if cells > limits.MAX_XLSX_CELLS:
                            result["limitations"].append("Cell scan cap reached; partial results.")
                            break
                        s = str(v)
                        if s.startswith("="):
                            formula_count += 1
                            if _DANGEROUS_FORMULAS.match(s):
                                signals.append({"id": "xlsx_dangerous_formula", "severity": "high",
                                                "detail": f"Dangerous formula: {s[:120]}",
                                                "evidence": {"formula": s[:200]}})
                            elif _SUSPICIOUS_FORMULA.search(s):
                                signals.append({"id": "xlsx_network_formula", "severity": "medium",
                                                "detail": f"Formula references network/executable: {s[:120]}",
                                                "evidence": {"formula": s[:200]}})
                            if len(result["formulas"]) < 50:
                                result["formulas"].append(s[:200])
                            urls.update(_URL_RE.findall(s))
                            continue
                        if len(s) > 2_000_000:
                            s = s[:2_000_000]
                        if _URL_RE.search(s) or _EMAIL_RE.search(s) or len(s) < 300:
                            texts.append(s[:500])
                            urls.update(_URL_RE.findall(s))
                            emails.update(_EMAIL_RE.findall(s))
                    if cells > limits.MAX_XLSX_CELLS:
                        break
                if cells > limits.MAX_XLSX_CELLS:
                    break
            result["cells_scanned"] = cells
            result["formula_count"] = formula_count
            if formula_count:
                signals.append({"id": "xlsx_formulas_present", "severity": "info",
                                "detail": f"Workbook contains {formula_count} formula cell(s); "
                                          "none were evaluated.",
                                "evidence": {"count": formula_count}})
            result["extracted_text"] = "\n".join(texts)[:limits.MAX_PDF_TEXT_CHARS]
            result["body_urls_raw"] = sorted(urls)[:limits.MAX_URLS_REPORTED]
            result["emails_found"] = sorted(emails)[:limits.MAX_EMAILS_REPORTED]
        finally:
            try:
                wb.close()
            except Exception:
                pass
    except Exception as exc:
        result["status"] = "failed"
        result["reason"] = f"xlsx_parse_failed:{type(exc).__name__}"
        result["limitations"].append("Workbook could not be parsed safely.")
    finally:
        try:
            zf.close()
        except Exception:
            pass
    return result
