"""M30 — QR code extraction and payload classification.

Decodes QR payloads from image inputs (cv2 primary, pyzbar optional), then
normalises and classifies the payload. Dangerous schemes are flagged
evidence — payloads are never executed, fetched, or auto-opened.
"""

import re
from typing import Any, Optional
from urllib.parse import urlparse

from . import limits

# Schemes that are safe to surface as links (still classified, never fetched).
SAFE_SCHEMES = {"http", "https", "mailto", "tel"}
DANGEROUS_SCHEMES = {"javascript", "data", "file", "vbscript", "about", "blob"}

_OCRISH_RE = re.compile(r"^[a-z0-9+\-.]+://", re.I)


def _decode_cv2(img) -> list[str]:
    try:
        import cv2
        import numpy as np
        arr = np.array(img.convert("RGB"))
        detector = cv2.QRCodeDetector()
        ok, decoded, _, _ = detector.detectAndDecodeMulti(arr)
        if ok:
            return [str(d) for d in decoded if d]
        retval, decoded_info, _, _ = detector.detectAndDecode(arr)
        return [str(decoded_info)] if retval and decoded_info else []
    except Exception:
        return []


def _decode_pyzbar(img) -> list[str]:
    try:
        from pyzbar.pyzbar import decode
        return [r.data.decode("utf-8", "replace") for r in decode(img) if r.data]
    except Exception:
        return []


def extract_qr(img) -> dict[str, Any]:
    """Decode all QR payloads in an image. Never raises."""
    payloads = [p for p in _decode_cv2(img) if p and str(p).strip()]
    decoder = "opencv"
    if not payloads:
        payloads = [p for p in _decode_pyzbar(img) if p and str(p).strip()]
        decoder = "pyzbar" if payloads else "none"

    classified = []
    signals = []
    for raw in payloads[:10]:
        if isinstance(raw, (tuple, list)):
            raw = raw[0] if raw else ""
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        payload = str(raw).strip()[:2000]
        entry = {"payload": payload, "scheme": "", "classification": "opaque"}
        low = payload.lower()
        danger = next((s for s in DANGEROUS_SCHEMES if low.startswith(s + ":")), None)
        if danger:
            entry["scheme"] = danger
            entry["classification"] = "dangerous_scheme"
            signals.append({
                "id": "qr_dangerous_scheme", "severity": "high",
                "detail": f"QR payload uses dangerous scheme '{danger}'.",
                "evidence": {"scheme": danger},
            })
        elif _OCRISH_RE.match(payload):
            scheme = payload.split(":", 1)[0].lower()
            entry["scheme"] = scheme
            if scheme in DANGEROUS_SCHEMES:
                entry["classification"] = "dangerous_scheme"
                signals.append({
                    "id": "qr_dangerous_scheme", "severity": "high",
                    "detail": f"QR payload uses dangerous scheme '{scheme}'.",
                    "evidence": {"scheme": scheme},
                })
            elif scheme in SAFE_SCHEMES:
                entry["classification"] = "url"
            else:
                entry["classification"] = "unknown_scheme"
                signals.append({
                    "id": "qr_unknown_scheme", "severity": "low",
                    "detail": f"QR payload uses unrecognised scheme '{scheme}'.",
                    "evidence": {"scheme": scheme},
                })
        else:
            # Non-URL payload (text, Wi-Fi config, vCard...). Inspect lightly.
            low = payload.lower()
            if any(k in low for k in ("password", "ssid", "wpa", "psk")):
                entry["classification"] = "credential_like"
                signals.append({
                    "id": "qr_credential_like_payload", "severity": "medium",
                    "detail": "QR payload appears to contain credential material.",
                    "evidence": {},
                })
        classified.append(entry)

    if payloads:
        signals.append({
            "id": "qr_detected", "severity": "info",
            "detail": f"{len(payloads)} QR payload(s) decoded via {decoder}.",
            "evidence": {"decoder": decoder, "count": len(payloads)},
        })
    return {
        "detector_id": "qr_extract",
        "detector_version": "1.0.0",
        "status": "completed" if payloads or decoder != "none" else "completed",
        "payloads": classified,
        "signals": signals,
        "metrics": {"payload_count": len(payloads), "decoder": decoder},
        "limitations": [
            "QR decoding is best-effort; dense or damaged codes may be missed.",
            "Payloads are classified, never fetched or executed.",
        ],
    }


def qr_urls(qr_result: dict) -> list[str]:
    """Return http(s) URLs found in QR payloads for downstream classification."""
    urls = []
    for p in qr_result.get("payloads") or []:
        if p.get("classification") == "url":
            u = p.get("payload") or ""
            try:
                pu = urlparse(u)
                if pu.scheme in ("http", "https") and pu.hostname:
                    urls.append(u[:2000])
            except Exception:
                pass
    return urls
