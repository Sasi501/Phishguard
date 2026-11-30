"""File-signature (magic byte) verification.

Filename extensions are attacker-controlled and never trusted. Detection is
based on leading bytes plus, for ZIP containers, the internal structure that
distinguishes DOCX from XLSX.
"""

import io
import zipfile
from typing import Optional

SIGNATURES = {
    "png": (b"\x89PNG\r\n\x1a\n", "image/png"),
    "jpeg": (b"\xff\xd8\xff", "image/jpeg"),
    "gif": (b"GIF87a", "image/gif"),
    "gif8": (b"GIF89a", "image/gif"),
    "bmp": (b"BM", "image/bmp"),
    "webp": (b"RIFF", "image/webp"),  # + WEBP at offset 8
    "pdf": (b"%PDF-", "application/pdf"),
    "zip": (b"PK\x03\x04", "application/zip"),
    "ole": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole"),
    # M49 — executable / archive / script signatures (detected, never run).
    "pe": (b"MZ", "application/vnd.microsoft.portable-executable"),
    "elf": (b"\x7fELF", "application/x-elf"),
    "macho": (b"\xfe\xed\xfa\xce", "application/x-mach-binary"),
    "macho64": (b"\xfe\xed\xfa\xcf", "application/x-mach-binary"),
    "macho_le": (b"\xce\xfa\xed\xfe", "application/x-mach-binary"),
    "macho64_le": (b"\xcf\xfa\xed\xfe", "application/x-mach-binary"),
    "rar": (b"Rar!\x1a\x07", "application/vnd.rar"),
    "sevenz": (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
    "gzip": (b"\x1f\x8b", "application/gzip"),
    "bzip2": (b"BZh", "application/x-bzip2"),
    "xz": (b"\xfd7zXZ\x00", "application/x-xz"),
    "java_class": (b"\xca\xfe\xba\xbe", "application/java-vm"),
    "dex": (b"dex\n", "application/vnd.android.dex"),
}

# Legacy binary Office formats — recognised but flagged (macros common).
LEGACY_OFFICE = {"doc", "xls", "ppt", "docm", "xlsm", "pptm"}


def sniff(data: bytes) -> dict:
    """Return ``{"kind": ..., "mime": ..., "confidence": ...}``.

    ``kind`` is one of: png, jpeg, gif, bmp, webp, pdf, docx, xlsx,
    legacy_office, html, text, unknown.
    """
    if not data:
        return {"kind": "unknown", "mime": "", "confidence": "none"}

    head = data[:16]
    for name, (magic, mime) in SIGNATURES.items():
        if not head.startswith(magic):
            continue
        if name == "webp":
            if data[8:12] == b"WEBP":
                return {"kind": "webp", "mime": mime, "confidence": "high"}
            return {"kind": "unknown", "mime": "", "confidence": "low"}
        if name == "zip":
            office = _classify_zip(data)
            if office:
                return office
            return {"kind": "zip", "mime": "application/zip",
                    "confidence": "high"}
        if name == "ole":
            return {"kind": "legacy_office", "mime": mime,
                    "confidence": "high"}
        if name == "pe":
            # MZ alone is weak — require the PE\0\0 signature at e_lfanew.
            pe = _verify_pe(data)
            if pe:
                return {"kind": "pe", "mime": mime, "confidence": "high"}
            continue  # fall through to text/unknown classification
        if name == "java_class":
            # CAFEBABE is shared by Java class files and Mach-O fat
            # binaries — disambiguate on the class-file version field.
            if len(data) >= 8 and data[4:6] == b"\x00\x00" and 40 <= data[7] <= 80:
                return {"kind": "java_class", "mime": mime,
                        "confidence": "medium"}
            return {"kind": "macho_fat", "mime": "application/x-mach-binary",
                    "confidence": "medium"}
        if name == "dex":
            ver = data[4:7]
            if ver in (b"035", b"036", b"037", b"038", b"039"):
                return {"kind": "dex", "mime": mime, "confidence": "high"}
            continue
        return {"kind": name, "mime": mime, "confidence": "high"}

    # Shebang scripts — content-confirmed executable text.
    if data[:2] == b"#!":
        return {"kind": "script", "mime": "text/x-shellscript",
                "confidence": "medium"}

    # No binary signature — inspect as text.
    sample = data[:8192].lstrip()
    low = sample[:512].lower()
    if low.startswith((b"<!doctype html", b"<html")) or (
        b"<html" in low and b"<body" in low
    ):
        return {"kind": "html", "mime": "text/html", "confidence": "high"}
    # Plain text that is mostly printable.
    printable = sum(1 for b in sample[:4096] if b in (9, 10, 13) or 32 <= b < 127)
    if sample and printable / min(len(sample), 4096) > 0.9:
        return {"kind": "text", "mime": "text/plain", "confidence": "medium"}
    return {"kind": "unknown", "mime": "", "confidence": "none"}


def _verify_pe(data: bytes) -> bool:
    """Confirm MZ is a real PE: e_lfanew points at a PE\\0\\0 signature."""
    try:
        if len(data) < 0x40:
            return False
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
        if e_lfanew <= 0 or e_lfanew + 4 > len(data):
            return False
        return data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"
    except Exception:
        return False


def _classify_zip(data: bytes) -> Optional[dict]:
    """Distinguish DOCX/XLSX/other OOXML or arbitrary ZIP by content."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        names = set(zf.namelist())
        if "[Content_Types].xml" in names:
            ct = zf.read("[Content_Types].xml")[:65536].lower()
            if b"wordprocessingml" in ct or "word/document.xml" in names:
                kind = "docm" if b"macroenabled" in ct else "docx"
                return {"kind": kind, "mime":
                        "application/vnd.ms-word.document.macroEnabled.main+xml"
                        if kind == "docm" else
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        "confidence": "high"}
            if b"spreadsheetml" in ct or "xl/workbook.xml" in names:
                kind = "xlsm" if b"macroenabled" in ct else "xlsx"
                return {"kind": kind, "mime":
                        "application/vnd.ms-excel.sheet.macroEnabled.main+xml"
                        if kind == "xlsm" else
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        "confidence": "high"}
        return None
    except Exception:
        return None


def extension_agrees(filename: str, kind: str) -> bool:
    """Heuristic cross-check — mismatch is evidence, not rejection."""
    ext = (filename or "").rsplit(".", 1)[-1].lower() if "." in (filename or "") else ""
    mapping = {
        "png": {"png"}, "jpeg": {"jpg", "jpeg"}, "gif": {"gif"},
        "bmp": {"bmp"}, "webp": {"webp"}, "pdf": {"pdf"},
        "docx": {"docx"}, "xlsx": {"xlsx"},
        "docm": {"docm"}, "xlsm": {"xlsm"},
        "pe": {"exe", "dll", "sys", "scr", "cpl", "ocx"},
        "elf": {"elf", "so", "bin"},
        "macho": {"macho", "dylib"}, "macho_fat": {"macho", "fat"},
        "macho64": {"macho", "dylib"}, "macho_le": {"macho", "dylib"},
        "macho64_le": {"macho", "dylib"},
        "rar": {"rar"}, "sevenz": {"7z"}, "gzip": {"gz", "tgz"},
        "bzip2": {"bz2", "tbz2"}, "xz": {"xz", "txz"},
        "java_class": {"class", "jar"}, "dex": {"dex", "apk"},
        "script": {"sh", "bash", "zsh", "ksh"},
        "html": {"html", "htm"}, "text": {"txt", "csv", "log"},
        "zip": {"zip"}, "legacy_office": {"doc", "xls", "ppt", "docm", "xlsm", "pptm"},
    }
    allowed = mapping.get(kind)
    return True if allowed is None else ext in allowed
