"""M49 — Malware file & document static analysis.

Signature-verified binary/script/archive inspection. Everything here is
STATIC: files are never executed, macros/scripts never run, archives are
never extracted beyond central-directory metadata (ZIP goes through
``archive_guard``), and no file content leaves the process except an
optional SHA-256 hash lookup when explicitly configured.

Covers:
- PE (Windows executable/DLL) header, section and import forensics.
- ELF / Mach-O / Java class / DEX header inventory.
- Script heuristics for shebang and script-extension text files.
- Non-ZIP archive signature reporting (RAR/7Z/GZ/BZ2/XZ) — metadata only.
- Suspicious-string and indicator extraction (URLs feed the existing
  entity/TI classifier; hashes feed optional TI lookup).
- Optional YARA scanning when ``yara-python`` + ``PHISHGUARD_YARA_RULES``
  are configured — otherwise reported unavailable, never faked.
"""

import hashlib
import math
import re
import struct
import time
from typing import Any, Optional

from . import limits

# ── bounded scan parameters ────────────────────────────────────────────────
MAX_SECTIONS = 96
MAX_IMPORTS = 512
MAX_STRINGS = 200
STRING_MIN_LEN = 6
SCAN_SAMPLE_BYTES = 4 * 1024 * 1024   # head+tail sample for string scan
ENTROPY_SAMPLE_BYTES = 1024 * 1024
HIGH_ENTROPY = 7.2
PACKER_SECTION_NAMES = {
    "upx0", "upx1", "upx2", ".upx0", ".upx1", ".vmp0", ".vmp1", ".vmp2",
    ".themida", ".winlice", ".enigma1", ".enigma2", ".aspack", ".adata",
    ".boom", ".petite", ".mpress1", ".mpress2", ".packed", "pec2",
}
SUSPICIOUS_KEYWORDS = [
    (rb"powershell", "fileintel_powershell_ref", "medium",
     "Binary references PowerShell."),
    (rb"cmd.exe", "fileintel_cmd_ref", "low", "Binary references cmd.exe."),
    (rb"rundll32", "fileintel_rundll32_ref", "medium",
     "Binary references rundll32 (common LOLBin)."),
    (rb"regsvr32", "fileintel_regsvr32_ref", "medium",
     "Binary references regsvr32 (common LOLBin)."),
    (rb"certutil", "fileintel_certutil_ref", "medium",
     "Binary references certutil (download/encode LOLBin)."),
    (rb"bitsadmin", "fileintel_bitsadmin_ref", "medium",
     "Binary references bitsadmin (transfer LOLBin)."),
    (rb"schtasks", "fileintel_schtasks_ref", "medium",
     "Binary references scheduled-task creation."),
    (rb"\\.onion", "fileintel_onion_ref", "low",
     "Binary contains an .onion address."),
    (rb"vssadmin", "fileintel_shadow_delete_ref", "high",
     "Binary references vssadmin (shadow-copy deletion)."),
    (rb"bcdedit", "fileintel_bcdedit_ref", "medium",
     "Binary references bcdedit (boot-config tampering)."),
]
_URL_BYTES_RE = re.compile(rb"https?://[^\s\x00<>\"']{4,300}", re.I)
_IPV4_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_B64_RE = re.compile(rb"[A-Za-z0-9+/]{200,}={0,2}")

_SCRIPT_EXTS = {"js", "jse", "vbs", "vbe", "wsf", "ps1", "bat", "cmd",
                "sh", "bash", "hta", "py", "pl", "rb"}
_SCRIPT_OBFUSCATION = [
    (re.compile(r"\beval\s*\(", re.I), "script_eval", "high",
     "Script uses eval()."),
    (re.compile(r"fromCharCode|String\.fromCharCode", re.I),
     "script_charcode", "medium", "Script builds strings from char codes."),
    (re.compile(r"unescape\s*\(|decodeURIComponent", re.I),
     "script_unescape", "medium", "Script uses escape-decoding."),
    (re.compile(r"atob\s*\(|base64", re.I), "script_base64", "medium",
     "Script references base64 decoding."),
    (re.compile(r"\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}"),
     "script_hex_escapes", "medium", "Script contains dense hex escapes."),
    (re.compile(r"WScript\.Shell|ActiveXObject|WScript\.Network",
                re.I), "script_wsh", "high",
     "Script uses Windows Script Host / ActiveX."),
    (re.compile(r"powershell|cmd\.exe|certutil|bitsadmin", re.I),
     "script_lolbin", "medium", "Script references LOLBin utilities."),
    (re.compile(r"document\.write|innerHTML\s*=|createElement\s*\(\s*['\"]script",
                re.I), "script_dom_inject", "medium",
     "Script performs DOM injection."),
    (re.compile(r"navigator\.sendBeacon|fetch\s*\(|XMLHttpRequest",
                re.I), "script_net_exfil", "low",
     "Script performs network requests (possible exfiltration)."),
]

_ARCHIVE_KINDS = {"rar", "sevenz", "gzip", "bzip2", "xz", "zip"}
_EXECUTABLE_KINDS = {"pe", "elf", "macho", "macho_fat", "macho64",
                     "macho_le", "macho64_le", "java_class", "dex"}
_HANDLED_KINDS = _EXECUTABLE_KINDS | _ARCHIVE_KINDS | {"script"}


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def _sample(data: bytes) -> bytes:
    """Head+tail bounded sample for string scanning."""
    half = SCAN_SAMPLE_BYTES // 2
    if len(data) <= SCAN_SAMPLE_BYTES:
        return data
    return data[:half] + data[-half:]


def _extract_strings(data: bytes) -> list[str]:
    """ASCII/UTF-16LE-ish printable runs from the bounded sample."""
    sample = _sample(data)
    out: list[str] = []
    cur = bytearray()
    for b in sample:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= STRING_MIN_LEN:
                out.append(cur.decode("ascii", "replace"))
            cur = bytearray()
            if len(out) >= MAX_STRINGS:
                break
    if cur and len(cur) >= STRING_MIN_LEN and len(out) < MAX_STRINGS:
        out.append(cur.decode("ascii", "replace"))
    return out[:MAX_STRINGS]


def _scan_indicators(data: bytes, signals: list, urls: list) -> None:
    """Keyword, URL, IP and base64-blob scan over the bounded sample."""
    sample = _sample(data)
    seen_kw = set()
    for needle, sid, sev, detail in SUSPICIOUS_KEYWORDS:
        if needle in sample and sid not in seen_kw:
            seen_kw.add(sid)
            signals.append({"id": sid, "severity": sev, "detail": detail,
                            "evidence": {"marker": needle.decode("ascii", "replace")}})
    found_urls = set()
    for m in _URL_BYTES_RE.finditer(sample):
        try:
            u = m.group(0).decode("ascii", "replace").rstrip(".,;)")
            if u not in found_urls and len(urls) < limits.MAX_URLS_REPORTED:
                found_urls.add(u)
                urls.append(u)
        except Exception:
            pass
    ips = {m.group(0).decode() for m in _IPV4_RE.finditer(sample)}
    ips = {ip for ip in ips
           if all(0 <= int(p) <= 255 for p in ip.split("."))}
    if ips:
        signals.append({"id": "fileintel_embedded_ips", "severity": "info",
                        "detail": f"Binary contains {len(ips)} embedded IPv4 "
                                  "address(es).",
                        "evidence": {"ips": sorted(ips)[:20]}})
    b64 = _B64_RE.search(sample)
    if b64:
        signals.append({"id": "fileintel_base64_blob", "severity": "low",
                        "detail": "Binary contains a large base64-like blob "
                                  "(possible packed payload).",
                        "evidence": {"blob_chars": len(b64.group(0))}})


def _yara_scan(data: bytes, signals: list) -> str:
    """Optional YARA scan. Returns status string; never raises."""
    import os
    rules_dir = os.environ.get("PHISHGUARD_YARA_RULES", "").strip()
    try:
        import yara  # type: ignore
    except Exception:
        return "unavailable:no_yara_python"
    if not rules_dir:
        return "unavailable:no_rules_dir"
    try:
        filepaths = {}
        for fn in sorted(os.listdir(rules_dir)):
            if fn.endswith((".yar", ".yara")):
                filepaths[fn] = os.path.join(rules_dir, fn)
        if not filepaths:
            return "unavailable:no_rule_files"
        rules = yara.compile(filepaths=filepaths)
        matches = rules.match(data=data[:SCAN_SAMPLE_BYTES])
        for m in matches[:20]:
            signals.append({
                "id": f"yara:{m.rule[:60]}", "severity": "high",
                "detail": f"YARA rule '{m.rule}' matched "
                          f"({len(m.strings)} string hit(s)).",
                "evidence": {"rule": m.rule[:120],
                             "tags": [str(t)[:40] for t in (m.tags or [])][:10]},
            })
        return f"completed:{len(matches)}_matches"
    except Exception as exc:
        return f"failed:{type(exc).__name__}"


def _parse_pe(data: bytes, signals: list, metrics: dict) -> None:
    """Static PE forensics — headers, sections, imports. Never executes."""
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            signals.append({"id": "fileintel_pe_malformed", "severity": "medium",
                            "detail": "MZ header present but PE signature "
                                      "missing/invalid at e_lfanew.",
                            "evidence": {"e_lfanew": e_lfanew}})
            return
        coff = e_lfanew + 4
        machine, nsects, _, _, _, opt_size, characteristics = struct.unpack_from(
            "<HHIIIHH", data, coff)
        metrics["pe"] = {
            "machine": hex(machine), "sections": nsects,
            "timestamp": struct.unpack_from("<I", data, coff + 4)[0],
            "characteristics": hex(characteristics),
        }
        # Section table (bounded).
        sec_off = coff + 20 + opt_size
        sections = []
        entropies = []
        for i in range(min(nsects, MAX_SECTIONS)):
            off = sec_off + i * 40
            if off + 40 > len(data):
                break
            name = data[off:off + 8].rstrip(b"\x00").decode("ascii", "replace")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
            entropy = 0.0
            if rawsize and rawptr + min(rawsize, ENTROPY_SAMPLE_BYTES) <= len(data):
                entropy = _entropy(data[rawptr:rawptr + min(rawsize, ENTROPY_SAMPLE_BYTES)])
            entropies.append(entropy)
            sections.append({"name": name, "raw_size": rawsize,
                             "virtual_size": vsize, "entropy": round(entropy, 2)})
            lname = name.lower()
            if lname in PACKER_SECTION_NAMES or any(
                    p in lname for p in ("upx", ".vmp", "themida", ".enigma",
                                         ".aspack", ".packed")):
                signals.append({"id": "fileintel_packer_section", "severity": "high",
                                "detail": f"Section '{name}' matches known "
                                          "packer/crypter naming.",
                                "evidence": {"section": name}})
            if entropy >= HIGH_ENTROPY and rawsize > 4096:
                signals.append({"id": "fileintel_high_entropy_section",
                                "severity": "low",
                                "detail": f"Section '{name}' has high entropy "
                                          f"({entropy:.2f}) — possible packing "
                                          "or encryption.",
                                "evidence": {"section": name,
                                             "entropy": round(entropy, 2)}})
        metrics["pe"]["sections_detail"] = sections[:MAX_SECTIONS]
        metrics["pe"]["max_section_entropy"] = round(max(entropies), 2) if entropies else 0.0
        # Import directory count (data directory index 1) — bounded.
        magic = struct.unpack_from("<H", data, coff + 20)[0]
        dd_off = coff + 20 + (112 if magic == 0x20B else 96)
        if dd_off + 16 <= len(data):
            imp_rva, imp_size = struct.unpack_from("<II", data, dd_off + 8)
            metrics["pe"]["import_dir_rva"] = imp_rva
            metrics["pe"]["import_dir_size"] = imp_size
            if imp_size == 0:
                signals.append({"id": "fileintel_no_imports", "severity": "medium",
                                "detail": "PE has an empty import directory — "
                                          "common in packed or shellcode-like "
                                          "binaries.",
                                "evidence": {}})
        # Timestamp sanity (pre-2000 or far-future is suspicious).
        ts = metrics["pe"]["timestamp"]
        if ts and (ts < 946684800 or ts > 1893456000):
            signals.append({"id": "fileintel_pe_timestamp_anomaly",
                            "severity": "low",
                            "detail": f"PE timestamp {ts} is outside the "
                                      "plausible compile-date range.",
                            "evidence": {"timestamp": ts}})
    except Exception as exc:
        signals.append({"id": "fileintel_pe_parse_error", "severity": "info",
                        "detail": f"PE header parsing stopped safely: "
                                  f"{type(exc).__name__}.",
                        "evidence": {}})


def _parse_elf(data: bytes, metrics: dict) -> None:
    try:
        if len(data) < 20:
            return
        ei_class, ei_data = data[4], data[5]
        endian = "<" if ei_data == 1 else ">"
        if ei_class == 2:  # 64-bit
            e_type, e_machine = struct.unpack_from(endian + "HH", data, 16)
            entry = struct.unpack_from(endian + "Q", data, 24)[0]
        else:
            e_type, e_machine = struct.unpack_from(endian + "HH", data, 16)
            entry = struct.unpack_from(endian + "I", data, 24)[0]
        metrics["elf"] = {"class": ei_class, "endianness": ei_data,
                          "type": e_type, "machine": e_machine,
                          "entry_point": hex(entry)}
    except Exception:
        pass


def _parse_macho(data: bytes, metrics: dict) -> None:
    try:
        magic = data[:4]
        metrics["macho"] = {"magic": magic.hex()}
    except Exception:
        pass


def analyze_script(data: bytes, filename: str = "") -> dict[str, Any]:
    """Static heuristic analysis for script files (never executed)."""
    signals: list[dict] = []
    urls: list[str] = []
    text = data[:limits.MAX_PDF_TEXT_CHARS].decode("utf-8", "replace")
    for rx, sid, sev, detail in _SCRIPT_OBFUSCATION:
        m = rx.search(text)
        if m:
            signals.append({"id": sid, "severity": sev, "detail": detail,
                            "evidence": {"match": str(m.group(0))[:80]}})
    _scan_indicators(data, signals, urls)
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    metrics = {"script_extension": ext or None,
               "size_bytes": len(data),
               "sha256": sha256_of(data)}
    return {
        "detector_id": "fileintel_script", "detector_version": "1.0.0",
        "status": "completed", "signals": signals[:40], "limitations": [],
        "metrics": metrics, "urls_found": urls,
        "extracted_text": text[:5000],
    }


def analyze_archive(data: bytes, kind: str) -> dict[str, Any]:
    """Metadata-only report for non-DOCX ZIP containers. No extraction."""
    signals: list[dict] = []
    metrics = {"format": kind, "size_bytes": len(data),
               "sha256": sha256_of(data), "extraction": "none"}
    signals.append({"id": "fileintel_archive_not_extracted",
                    "severity": "info",
                    "detail": f"{kind.upper()} archive signature confirmed; "
                              "contents are never extracted or executed.",
                    "evidence": {"format": kind}})
    # ZIP-kind archives additionally get the archive_guard inspection.
    if kind == "zip":
        from .archive_guard import inspect_zip
        guard = inspect_zip(data)
        metrics["zip_guard"] = guard.get("info") or {}
        for e in (guard.get("errors") or [])[:20]:
            signals.append({"id": "fileintel_zip_guard", "severity": "medium",
                            "detail": f"Archive guard: {e}",
                            "evidence": {"error": e[:200]}})
        if not guard.get("ok"):
            metrics["zip_guard_ok"] = False
    return {
        "detector_id": "fileintel_archive", "detector_version": "1.0.0",
        "status": "completed", "signals": signals[:40], "limitations": [
            "Archive contents are not extracted; analysis is signature "
            "and (for ZIP) central-directory metadata only."],
        "metrics": metrics, "urls_found": [], "extracted_text": "",
    }


def analyze_binary(data: bytes, kind: str, filename: str = "") -> dict[str, Any]:
    """Static analysis for executable/binary formats. Never executes."""
    start = time.monotonic()
    signals: list[dict] = []
    urls: list[str] = []
    metrics: dict[str, Any] = {
        "format": kind, "size_bytes": len(data), "sha256": sha256_of(data),
        "overall_entropy": round(_entropy(data[:ENTROPY_SAMPLE_BYTES]), 3),
    }
    if metrics["overall_entropy"] >= HIGH_ENTROPY and len(data) > 4096:
        signals.append({"id": "fileintel_high_entropy_file", "severity": "low",
                        "detail": "File entropy is high "
                                  f"({metrics['overall_entropy']}) — possible "
                                  "packing or encryption.",
                        "evidence": {"entropy": metrics["overall_entropy"]}})
    if kind == "pe":
        _parse_pe(data, signals, metrics)
    elif kind == "elf":
        _parse_elf(data, metrics)
    elif kind in ("macho", "macho_fat", "macho64", "macho_le", "macho64_le"):
        _parse_macho(data, metrics)
    elif kind == "dex":
        metrics["dex_version"] = data[4:7].decode("ascii", "replace")
        signals.append({"id": "fileintel_android_dex", "severity": "info",
                        "detail": "Android DEX bytecode detected; not "
                                  "decompiled or executed.",
                        "evidence": {"version": metrics["dex_version"]}})
    elif kind == "java_class":
        signals.append({"id": "fileintel_java_class", "severity": "info",
                        "detail": "Java class file detected; bytecode is "
                                  "not decompiled or executed.",
                        "evidence": {}})
    _scan_indicators(data, signals, urls)
    strings = _extract_strings(data)
    metrics["strings_sampled"] = len(strings)
    yara_status = _yara_scan(data, signals)
    metrics["yara"] = yara_status
    metrics["elapsed_ms"] = int((time.monotonic() - start) * 1000)
    limitations = [
        "Static analysis only — the file was never executed; imported "
        "functions were not resolved and strings may be obfuscated.",
        "PE analysis covers headers/sections/import-directory metadata; "
        "no disassembly or sandboxing is performed.",
    ]
    if yara_status.startswith("unavailable"):
        limitations.append(f"YARA scanning unavailable ({yara_status}).")
    return {
        "detector_id": "fileintel_binary", "detector_version": "1.0.0",
        "status": "completed", "signals": signals[:60], "limitations": limitations,
        "metrics": metrics, "urls_found": urls[:limits.MAX_URLS_REPORTED],
        "extracted_text": "",
        "strings_sample": strings[:50],
    }


def check_hash_ti(sha256: str) -> dict[str, Any]:
    """Optional hash reputation lookup (MalwareBazaar). Opt-in only.

    Returns ``unavailable`` unless ``PHISHGUARD_MALWAREBAZAAR_KEY`` is
    configured — the default posture never contacts third parties. Only
    the SHA-256 digest is transmitted, never file content.
    """
    import os
    key = os.environ.get("PHISHGUARD_MALWAREBAZAAR_KEY", "").strip()
    if not key or not re.fullmatch(r"[0-9a-f]{64}", sha256 or ""):
        return {"status": "unavailable",
                "reason": "malwarebazaar_not_configured"}
    try:
        from netsec.pinning import pinned_requests_session  # type: ignore
        session = pinned_requests_session()
        r = session.post(
            "https://mb-api.abuse.ch/api/v1/",
            data={"query": "get_info", "hash": sha256},
            headers={"Auth-Key": key}, timeout=8)
        if r.status_code != 200:
            return {"status": "error", "reason": f"http_{r.status_code}"}
        payload = r.json()
        query_status = payload.get("query_status")
        if query_status == "hash_not_found":
            return {"status": "no_match", "sha256": sha256}
        if query_status != "ok":
            return {"status": "error", "reason": str(query_status)[:80]}
        return {
            "status": "match" if payload.get("data") else "no_match",
            "sha256": sha256,
            "malware_family": (payload.get("data") or [{}])[0].get(
                "signature", "")[:120] or None,
            "first_seen": (payload.get("data") or [{}])[0].get(
                "first_seen") or None,
        }
    except Exception as exc:
        return {"status": "error", "reason": f"{type(exc).__name__}"}


def analyze_file(data: bytes, filename: str, kind: str,
                 declared_mime: str = "") -> Optional[dict]:
    """Dispatch entry point used by document service and email intake.

    Returns a detector-style dict or ``None`` for kinds this module does
    not handle. Never raises.
    """
    try:
        if not data or kind not in _HANDLED_KINDS:
            return None
        if kind == "script":
            return analyze_script(data, filename)
        if kind in _ARCHIVE_KINDS:
            return analyze_archive(data, kind)
        return analyze_binary(data, kind, filename)
    except Exception as exc:
        return {"detector_id": "fileintel", "detector_version": "1.0.0",
                "status": "failed", "reason": f"fileintel_error:{type(exc).__name__}",
                "signals": [], "limitations": ["Static analysis failed safely."],
                "metrics": {}, "urls_found": [], "extracted_text": ""}
