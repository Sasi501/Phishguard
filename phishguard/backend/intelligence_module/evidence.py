"""
Evidence & Audit Manager + Analyst Feedback (M19, Modules 3 & 4).

Structured, append-only evidence records and analyst verdicts, persisted via
``phase2_store`` (MongoDB → memory fallback).

Privacy rules enforced here:
* No credentials, no HTML, no raw request bodies are accepted — evidence
  findings pass through ``sanitize_evidence_text`` which redacts URL query
  parameters/fragments and caps length.
* Records are immutable once written: this module exposes NO update or
  delete path for evidence. Feedback allows only a controlled review-status
  transition, never edits to the verdict or provenance.
* Feedback is stored as an auditable dataset only — nothing here retrains,
  reweights, or mutates production models.
"""

import logging
import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, find_one, insert_doc, update_one
from pymongo.errors import DuplicateKeyError
from domain_module.url_sanitizer import sanitize_url

logger = logging.getLogger("phishguard.intel_evidence")

EVIDENCE_COLLECTION = "intel_evidence"
FEEDBACK_COLLECTION = "analyst_feedback"

MAX_FINDING_LENGTH = 2000
VERDICTS = {"false_positive", "confirmed_phishing", "uncertain"}
REVIEW_ACTIONS = {"reviewed", "upheld", "dismissed"}


def sanitize_evidence_text(text: Any) -> str:
    """Redact sensitive URL material and bound length for storage."""
    s = str(text or "")[:MAX_FINDING_LENGTH]
    # If the finding embeds URLs, sanitize each http(s) occurrence.
    out = []
    i = 0
    low = s.lower()
    while True:
        j = low.find("http", i)
        if j == -1:
            out.append(s[i:])
            break
        out.append(s[i:j])
        # find end of URL token
        k = j
        while k < len(s) and not s[k].isspace():
            k += 1
        token = s[j:k]
        try:
            out.append(sanitize_url(token))
        except Exception:
            out.append("[redacted-url]")
        i = k
        low = s.lower()
    return "".join(out)


async def record_evidence(scan_id: str, source: str, engine: str,
                          evidence_type: str, finding: Any,
                          risk_contribution: Optional[float] = None,
                          confidence: Optional[str] = None,
                          provenance: Optional[dict] = None,
                          analyst: Optional[str] = None) -> dict:
    """Append one immutable evidence record. Returns the stored record."""
    prov = dict(provenance or {"origin": "api"})
    if analyst:
        prov["analyst"] = analyst
    record = {
        "_id": f"ev-{uuid.uuid4().hex[:16]}",
        "scan_id": scan_id,
        "timestamp": time.time(),
        "source": source,
        "engine": engine,
        "evidence_type": evidence_type,
        "finding": sanitize_evidence_text(finding),
        "risk_contribution": risk_contribution,
        "confidence": confidence,
        "provenance": prov,
        "immutable": True,
    }
    await insert_doc(EVIDENCE_COLLECTION, record)
    return record


async def record_scan_evidence(scan_id: str,
                               ensemble_result: dict,
                               extra: Optional[list[dict]] = None) -> dict:
    """Derive evidence records from a fusion result: one per engine signal
    plus the fused-score record. Findings come from engine reasons/scores —
    never from HTML or credentials."""
    written = 0
    individual = ensemble_result.get("individual_scores_percent") or {}
    engine_status = ensemble_result.get("engine_status") or {}
    for engine, pct in individual.items():
        status = engine_status.get(engine) or {}
        await record_evidence(
            scan_id=scan_id,
            source="fusion_engine",
            engine=engine,
            evidence_type="engine_score",
            finding=f"{engine} score {pct}% (status={status.get('status')})",
            risk_contribution=(pct / 100.0 if isinstance(pct, (int, float)) else None),
            confidence=ensemble_result.get("fusion_method"),
            provenance={"origin": "analyze_ensemble", "engine_status": status.get("status")},
        )
        written += 1
    await record_evidence(
        scan_id=scan_id,
        source="fusion_engine",
        engine="ensemble",
        evidence_type="fused_score",
        finding=(f"ensemble_score={ensemble_result.get('ensemble_score_percent')}% "
                 f"risk_level={ensemble_result.get('ensemble_risk_level')} "
                 f"method={ensemble_result.get('fusion_method')}"),
        risk_contribution=(ensemble_result.get("ensemble_score_percent") or 0) / 100.0,
        confidence=ensemble_result.get("fusion_method"),
        provenance={"origin": "analyze_ensemble"},
    )
    written += 1
    for item in extra or []:
        await record_evidence(scan_id=scan_id, **item)
        written += 1
    return {"scan_id": scan_id, "records_written": written}


async def get_evidence(scan_id: Optional[str] = None,
                       engine: Optional[str] = None,
                       limit: int = 200) -> dict:
    """Retrieve evidence records (read-only)."""
    limit = max(1, min(limit, 500))
    query: dict[str, Any] = {}
    if scan_id:
        query["scan_id"] = scan_id
    if engine:
        query["engine"] = engine
    records = await find_many(EVIDENCE_COLLECTION, query, limit=limit)
    return {"count": len(records), "records": records}


# ── Analyst feedback ─────────────────────────────────────────────────────────

async def submit_feedback(scan_id: str, verdict: str, analyst: str,
                          note: Optional[str] = None) -> dict:
    """Record an analyst verdict. One verdict per (scan_id, analyst);
    resubmission returns the existing record (duplicate prevention)."""
    verdict = (verdict or "").strip().lower()
    if verdict not in VERDICTS:
        return {"error": f"verdict must be one of {sorted(VERDICTS)}"}
    analyst = (analyst or "").strip()
    if not analyst:
        return {"error": "analyst identity required"}
    existing = await find_one(FEEDBACK_COLLECTION,
                              {"scan_id": scan_id, "analyst": analyst})
    if existing:
        return {"duplicate": True, "feedback": existing,
                "detail": "Feedback already recorded for this scan/analyst."}
    record = {
        "_id": f"fb-{uuid.uuid4().hex[:16]}",
        "scan_id": scan_id,
        "verdict": verdict,
        "analyst": analyst,
        "note": sanitize_evidence_text(note) if note else None,
        "submitted_at": time.time(),
        "provenance": {"origin": "analyst_portal", "channel": "api"},
        "review_status": "pending",
        "immutable_fields": ["scan_id", "verdict", "analyst", "note",
                             "submitted_at", "provenance"],
        "use": "auditable_dataset_only — never auto-retrains models",
    }
    try:
        await insert_doc(FEEDBACK_COLLECTION, record)
    except DuplicateKeyError:
        winner = await find_one(FEEDBACK_COLLECTION,
                                {"scan_id": scan_id, "analyst": analyst})
        if winner:
            return {"duplicate": True, "feedback": winner,
                    "detail": "Feedback already recorded for this scan/analyst."}
        raise
    return {"feedback": record}


async def review_feedback(feedback_id: str, action: str,
                          reviewer: str) -> dict:
    """Controlled review transition — the ONLY mutable field is
    review_status (+ reviewer metadata). Verdict/provenance immutable."""
    action = (action or "").strip().lower()
    if action not in REVIEW_ACTIONS:
        return {"error": f"action must be one of {sorted(REVIEW_ACTIONS)}"}
    reviewer = (reviewer or "").strip()
    if not reviewer:
        return {"error": "reviewer identity required"}
    existing = await find_one(FEEDBACK_COLLECTION, {"_id": feedback_id})
    if not existing:
        return {"error": "feedback not found"}
    await update_one(FEEDBACK_COLLECTION, {"_id": feedback_id}, {
        "$set": {"review_status": action,
                 "reviewed_by": reviewer,
                 "reviewed_at": time.time()},
    })
    updated = await find_one(FEEDBACK_COLLECTION, {"_id": feedback_id})
    return {"feedback": updated}


async def feedback_history(scan_id: Optional[str] = None,
                           limit: int = 200) -> dict:
    limit = max(1, min(limit, 500))
    query = {"scan_id": scan_id} if scan_id else {}
    records = await find_many(FEEDBACK_COLLECTION, query, limit=limit)
    return {"count": len(records), "feedback": records}
