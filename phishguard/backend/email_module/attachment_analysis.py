"""
M29 — Email attachment metadata analysis.

Attachments are NEVER opened, executed, unpacked or rendered. This module
analyzes only metadata already collected by ``mime_parser`` (filename,
content-type, size, SHA-256) for risk indicators: dangerous extensions,
double extensions, macro-enabled formats, MIME/extension mismatches,
archive containers, oversized payloads and missing filenames.

Archive-bomb defence: no decompression is ever attempted — archives are
flagged by metadata only.
"""

import os
import re
from typing import Any, Optional

_HIGH_RISK_EXT = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf",
    ".hta", ".msi", ".msp", ".com", ".pif", ".reg", ".jar", ".apk", ".dll",
}
_MACRO_EXT = {".docm", ".xlsm", ".pptm", ".docb", ".xlam", ".ppam"}
_ARCHIVE_EXT = {".zip", ".rar", ".7z", ".gz", ".tgz", ".bz2", ".xz", ".iso"}
_MACRO_MIMES = {
    "application/vnd.ms-word.document.macroenabled.12",
    "application/vnd.ms-excel.sheet.macroenabled.12",
    "application/vnd.ms-powerpoint.presentation.macroenabled.12",
}
_EXECUTABLE_MIMES = {
    "application/x-msdownload", "application/x-msdos-program",
    "application/x-executable", "application/x-dosexec",
    "application/java-archive", "application/x-sh",
}
_DOC_MIMES = {
    "application/msword", "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.ms-excel", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.ms-powerpoint", "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/pdf",
}
_LARGE_ATTACHMENT = 5 * 1024 * 1024


def _ext(filename: str) -> str:
    return os.path.splitext(filename or "")[1].lower()


def _double_ext(filename: str) -> Optional[str]:
    name = os.path.basename(filename or "")
    parts = name.split(".")
    if len(parts) >= 3:
        return "." + ".".join(parts[-2:]).lower()
    return None


def analyze_attachments(attachments: list[dict]) -> dict[str, Any]:
    """Metadata-only attachment risk analysis."""
    res = {
        "detector_id": "email_attachments",
        "detector_version": "1.0.0",
        "status": "completed",
        "reason": None,
        "signals": [],
        "metrics": {},
        "limitations": [
            "Analysis is metadata-only — attachment contents are never opened, "
            "decompressed or executed (archive bombs cannot trigger here).",
            "Content-type is sender-declared and easily spoofed; extension "
            "mismatch is a signal, not proof.",
        ],
        "attachments": [],
    }

    def sig(sid, sev, detail, evidence=None):
        if len(res["signals"]) < 25:
            res["signals"].append({"id": sid, "severity": sev,
                                   "detail": detail[:500], "evidence": evidence or {}})

    enriched = []
    counts = {"high_risk": 0, "macro": 0, "archive": 0, "mime_mismatch": 0, "large": 0}

    for att in (attachments or [])[:50]:
        fn = att.get("filename") or ""
        ctype = (att.get("content_type") or "").lower()
        size = int(att.get("size_bytes") or 0)
        ext = _ext(fn)
        risks: list[str] = []
        sev = "info"

        if not fn:
            risks.append("missing_filename")
            sev = "low"
        if ext in _HIGH_RISK_EXT:
            risks.append("dangerous_extension")
            sev = "high"
            counts["high_risk"] += 1
        if ext in _MACRO_EXT or ctype in _MACRO_MIMES:
            risks.append("macro_enabled_format")
            sev = max(sev, "medium") if sev != "high" else sev
            counts["macro"] += 1
        if ext in _ARCHIVE_EXT or ctype in ("application/zip", "application/x-rar-compressed",
                                            "application/x-7z-compressed", "application/gzip"):
            risks.append("archive_container")
            sev = max(sev, "medium") if sev != "high" else sev
            counts["archive"] += 1
        if ctype in _EXECUTABLE_MIMES:
            risks.append("executable_mime")
            sev = "high"
            counts["high_risk"] += 1
        dbl = _double_ext(fn)
        if dbl:
            inner, outer = dbl[1:].split(".")
            if inner in _HIGH_RISK_EXT or outer in _DOC_MIMES or inner in _DOC_MIMES:
                risks.append("double_extension")
                sev = max(sev, "high") if sev != "high" else sev
                counts["high_risk"] += 1
        # MIME/extension mismatch: doc claimed as executable or vice versa.
        if ext in (".pdf", ".doc", ".docx", ".xls", ".xlsx") and ctype in _EXECUTABLE_MIMES:
            risks.append("mime_extension_mismatch")
            sev = "high"
            counts["mime_mismatch"] += 1
        elif ext in _HIGH_RISK_EXT and ctype in _DOC_MIMES:
            risks.append("mime_extension_mismatch")
            sev = max(sev, "medium")
            counts["mime_mismatch"] += 1
        if size > _LARGE_ATTACHMENT:
            risks.append("oversized_attachment")
            sev = max(sev, "low") if sev == "info" else sev
            counts["large"] += 1

        entry = {
            "filename": fn[:200] or None,
            "content_type": ctype,
            "size_bytes": size,
            "sha256": (att.get("sha256") or "")[:16] + "…" if att.get("sha256") else None,
            "risk_signals": risks,
            "risk_severity": sev if risks else "info",
        }
        enriched.append(entry)
        if sev in ("high", "critical"):
            sig(f"attachment_high_risk:{fn[:60] or 'unnamed'}", "high",
                f"Attachment '{fn[:120] or '(unnamed)'}' has high-risk metadata: {', '.join(risks)}.",
                {"filename": fn[:200], "content_type": ctype, "size_bytes": size})
        elif sev == "medium":
            sig(f"attachment_medium_risk:{fn[:60] or 'unnamed'}", "medium",
                f"Attachment '{fn[:120] or '(unnamed)'}' shows suspicious metadata: {', '.join(risks)}.",
                {"filename": fn[:200], "content_type": ctype})

    res["attachments"] = enriched
    res["metrics"] = {
        "attachment_count": len(enriched),
        "high_risk": counts["high_risk"],
        "macro_enabled": counts["macro"],
        "archives": counts["archive"],
        "mime_mismatches": counts["mime_mismatch"],
        "oversized": counts["large"],
    }
    if not enriched:
        sig("no_attachments", "info", "Message has no attachments.")
    return res
