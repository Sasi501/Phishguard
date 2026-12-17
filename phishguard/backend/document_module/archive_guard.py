"""ZIP-container safety checks (DOCX/XLSX are ZIP archives).

Defends against archive bombs, path traversal and decompression abuse by
inspecting the central directory before any parser opens the archive.
"""

import io
import posixpath
import zipfile
from typing import Any, Optional

from .limits import (
    MAX_ZIP_COMPRESSION_RATIO,
    MAX_ZIP_MEMBER_BYTES,
    MAX_ZIP_MEMBERS,
    MAX_ZIP_TOTAL_UNCOMPRESSED,
)

TRAVERSAL_PARTS = {"..", "."}


def inspect_zip(data: bytes) -> dict[str, Any]:
    """Validate a ZIP container. Returns ``{"ok": bool, "errors": [...], "info": {...}}``."""
    errors: list[str] = []
    info: dict[str, Any] = {}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return {"ok": False, "errors": ["not_a_valid_zip"], "info": {}}
    except Exception as exc:
        return {"ok": False, "errors": [f"zip_open_failed:{type(exc).__name__}"], "info": {}}

    try:
        infos = zf.infolist()
    except Exception as exc:
        return {"ok": False, "errors": [f"zip_listing_failed:{type(exc).__name__}"], "info": {}}

    if len(infos) > MAX_ZIP_MEMBERS:
        errors.append(f"too_many_members:{len(infos)}")
        infos = infos[:MAX_ZIP_MEMBERS]

    total_uncompressed = 0
    max_ratio = 0.0
    suspicious_names: list[str] = []
    for zi in infos:
        name = zi.filename or ""
        # Path traversal / absolute paths inside archive.
        norm = posixpath.normpath(name)
        if norm.startswith("/") or ".." in norm.split("/") or "\\" in name:
            errors.append(f"path_traversal:{name[:120]}")
            suspicious_names.append(name)
            continue
        usize = zi.file_size or 0
        csize = zi.compress_size or 0
        if usize > MAX_ZIP_MEMBER_BYTES:
            errors.append(f"member_too_large:{name[:80]}:{usize}")
        total_uncompressed += usize
        if csize > 0:
            max_ratio = max(max_ratio, usize / csize)
        # Encrypted members are reported, not decrypted.
        if zi.flag_bits & 0x1:
            info.setdefault("encrypted_members", []).append(name[:120])
        # OCI29 — Unix-mode symlinks/hardlinks/device nodes smuggled inside
        # the archive. python zipfile never materialises them as links, but
        # downstream parsers or future extractors could; flag them so the
        # archive is rejected rather than silently trusted.
        mode = (zi.external_attr >> 16) & 0o170000
        if mode == 0o120000:  # S_IFLNK
            errors.append(f"symlink_member:{name[:120]}")
        elif mode in (0o060000, 0o020000, 0o010000, 0o140000):
            # block/char/fifo — never legitimate in an office document
            errors.append(f"special_file_member:{name[:120]}")

    if total_uncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED:
        errors.append(f"total_uncompressed_too_large:{total_uncompressed}")
    if max_ratio > MAX_ZIP_COMPRESSION_RATIO:
        errors.append(f"suspicious_compression_ratio:{max_ratio:.0f}")

    info.update({
        "member_count": len(infos),
        "total_uncompressed": total_uncompressed,
        "max_compression_ratio": round(max_ratio, 1),
        "encrypted_members": (info.get("encrypted_members") or [])[:20],
        "suspicious_names": suspicious_names[:20],
    })
    return {"ok": not errors, "errors": errors[:50], "info": info}


def safe_zip_open(data: bytes) -> Optional[zipfile.ZipFile]:
    """Open a ZIP only if it passes inspection. Returns None on failure."""
    res = inspect_zip(data)
    if not res["ok"]:
        return None
    try:
        return zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return None
