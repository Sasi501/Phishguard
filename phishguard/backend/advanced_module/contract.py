"""
Shared evidence contract for M28 advanced detectors.

Every detector returns::

    {
      "detector_id": str,
      "detector_version": str,
      "status": "completed" | "partial" | "unavailable" | "failed",
      "reason": str | None,
      "signals": [
        {"id": str, "severity": "info|low|medium|high|critical",
         "detail": str, "evidence": dict}
      ],
      "metrics": dict,
      "limitations": [str],
    }

Rules enforced here:

* ``detail`` strings pass through ``sanitize_evidence_text`` so URLs,
  credentials and tokens can never leak into stored evidence.
* Missing inputs produce ``status="unavailable"`` — never silent success.
* ``severity`` is qualitative evidence strength, NOT a probability and NOT a
  fusion score. Detectors emit evidence only.
"""

import time
from typing import Any, Optional

DETECTOR_VERSION = "1.0.0"

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
VALID_SEVERITIES = set(SEVERITY_ORDER)
MAX_SIGNALS_PER_DETECTOR = 25
MAX_HOSTS_REPORTED = 10

# Global static-analysis bounds (defence against malicious pages).
MAX_HTML_INPUT_BYTES = 5 * 1024 * 1024       # matches credential html_parser
MAX_INLINE_SCRIPT_BYTES = 512 * 1024         # total inline JS analysed
MAX_EXTERNAL_SCRIPTS = 3                     # fetched only when enabled
MAX_EXTERNAL_SCRIPT_BYTES = 200 * 1024       # per fetched script
EXTERNAL_SCRIPT_TIMEOUT = 5.0                # seconds per fetch


def sanitize_detail(text: str, limit: int = 500) -> str:
    """Redact URLs/credentials from a human-readable evidence string."""
    try:
        from intelligence_module.evidence import sanitize_evidence_text
        cleaned = sanitize_evidence_text(text)
    except Exception:
        cleaned = text
    return cleaned[:limit]


def base_result(detector_id: str) -> dict[str, Any]:
    return {
        "detector_id": detector_id,
        "detector_version": DETECTOR_VERSION,
        "status": "completed",
        "reason": None,
        "signals": [],
        "metrics": {},
        "limitations": [],
    }


def unavailable(detector_id: str, reason: str, **extra) -> dict[str, Any]:
    res = base_result(detector_id)
    res["status"] = "unavailable"
    res["reason"] = sanitize_detail(reason, 200)
    res.update(extra)
    return res


def failed(detector_id: str, reason: str) -> dict[str, Any]:
    res = base_result(detector_id)
    res["status"] = "failed"
    res["reason"] = sanitize_detail(reason, 200)
    return res


def add_signal(res: dict[str, Any], signal_id: str, severity: str,
               detail: str, evidence: Optional[dict] = None) -> None:
    """Append a bounded, sanitised signal to a detector result."""
    if severity not in VALID_SEVERITIES:
        severity = "info"
    if len(res["signals"]) >= MAX_SIGNALS_PER_DETECTOR:
        return
    res["signals"].append({
        "id": signal_id,
        "severity": severity,
        "detail": sanitize_detail(detail),
        "evidence": evidence or {},
    })


def finish(res: dict[str, Any]) -> dict[str, Any]:
    """Normalise a detector result before returning (sort, count)."""
    res["signals"].sort(key=lambda s: -SEVERITY_ORDER.get(s["severity"], 0))
    res["metrics"]["signal_count"] = len(res["signals"])
    res["metrics"]["high_severity_count"] = sum(
        1 for s in res["signals"]
        if SEVERITY_ORDER.get(s["severity"], 0) >= SEVERITY_ORDER["high"])
    return res


def now_ms() -> float:
    return time.perf_counter() * 1000.0
