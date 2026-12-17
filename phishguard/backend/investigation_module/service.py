"""Unified investigation service (M34).

Storage: ``investigations`` collection via ``phase2_store`` (Mongo or
in-memory fallback).  Tenant scoping mirrors ``soc_module`` — ``org_id``
comes from the resolved principal, never from client input, and
cross-org access is indistinguishable from nonexistence.

The service is storage/normalization only — modality dispatch lives in
``main.py`` where the existing endpoint functions are directly callable.
"""

import json
import re
import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, find_one, insert_doc, update_one
from pymongo.errors import DuplicateKeyError
from intelligence_module.evidence import sanitize_evidence_text

INVESTIGATIONS = "investigations"

MAX_LIST = 200
MAX_SUMMARY_CHARS = 4000
MAX_REPORT_BYTES = 48 * 1024
MAX_TARGET_CHARS = 500
CLIENTS = ("web", "extension", "android", "api", "unknown")


def _uid() -> str:
    return f"inv-{uuid.uuid4().hex[:12]}"


_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"authorization|bearer|private[_-]?key|ssn|credit[_-]?card)\b"
    r"(\s*[:=]\s*|\s+)([^\s,;]{4,})")


def _clean(text: Any, limit: int = MAX_TARGET_CHARS) -> str:
    if text is None:
        return ""
    s = sanitize_evidence_text(str(text))
    s = _SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", s)
    return s[:limit]


def normalize_kind(kind: Optional[str], has_file: bool,
                   filename: str = "") -> str:
    """Resolve the investigation kind.  Explicit kinds win; otherwise infer
    from the payload shape."""
    k = (kind or "").strip().lower()
    if k in ("url", "text", "email", "document", "image", "qr"):
        return k
    if has_file:
        fn = (filename or "").lower()
        if fn.endswith((".eml", ".msg")):
            return "email"
        return "document"   # document pipeline also handles images/QR
    return "url"


def _risk_from_result(kind: str, result: dict) -> dict:
    """Extract a normalized {score, level, index} risk triple from any
    modality report.  Missing fields stay null — never fabricated."""
    if not isinstance(result, dict):
        return {"score": None, "level": None, "index": None}
    if kind in ("url", "text"):
        score = result.get("ensemble_score_percent")
        level = result.get("ensemble_risk_level")
        return {"score": score, "level": level, "index": None}
    fusion = result.get("fusion") or {}
    idx = fusion.get("risk_index")
    level = fusion.get("risk_level")
    # Document/email reports expose risk_index (0..1); scale to percent.
    score = round(idx * 100, 1) if isinstance(idx, (int, float)) else None
    return {"score": score, "level": level, "index": idx}


def _summary_for(kind: str, result: dict) -> dict:
    """Compact, display-safe summary of the modality report."""
    if not isinstance(result, dict):
        return {}
    out: dict[str, Any] = {}
    if kind in ("url", "text"):
        for k in ("ensemble_risk_level", "ensemble_score_percent",
                  "analysis_status"):
            if result.get(k) is not None:
                out[k] = result[k]
        reasons = result.get("reasons") or []
        out["top_reasons"] = [_clean(r, 300) for r in reasons[:5]
                              if isinstance(r, str)]
        xai = result.get("xai") or {}
        sigs = xai.get("engine_signals") or []
        out["engine_signal_count"] = len(sigs)
    elif kind == "email":
        fusion = result.get("fusion") or {}
        out["risk_level"] = fusion.get("risk_level")
        out["risk_index"] = fusion.get("risk_index")
        out["subject"] = _clean(result.get("subject"), 300)
        out["sender"] = _clean(result.get("sender"), 200)
        out["narrative"] = _clean(result.get("narrative"), 1500)
        factors = fusion.get("factors") or []
        out["top_factors"] = [
            {"name": _clean(f.get("name"), 120),
             "weight": f.get("weight"),
             "detail": _clean(f.get("detail"), 300)}
            for f in factors[:8] if isinstance(f, dict)]
        auth = result.get("authentication") or {}
        out["authentication"] = {
            k: auth.get(k) for k in ("spf", "dkim", "dmarc")
            if isinstance(auth.get(k), (str, dict))}
        ac = result.get("attachment_content") or {}
        if ac:
            m = ac.get("metrics") or {}
            out["attachment_content"] = {
                "status": ac.get("status"),
                "inspected": m.get("inspected"),
                "skipped": m.get("skipped"),
                "unsupported": m.get("unsupported"),
                "attachment_urls": m.get("unique_attachment_urls"),
                "qr_payloads": m.get("qr_payloads"),
                "per_attachment": [
                    {"filename": _clean(a.get("filename"), 200),
                     "status": a.get("inspection_status"),
                     "detected_format": a.get("detected_format"),
                     "urls": len(a.get("urls") or []),
                     "qr": len(a.get("qr_payloads") or []),
                     "signals": len(a.get("signals") or [])}
                    for a in (ac.get("attachments") or [])[:10]
                    if isinstance(a, dict)]}
    else:  # document / image / qr
        fusion = result.get("fusion") or {}
        out["risk_level"] = fusion.get("risk_level")
        out["risk_index"] = fusion.get("risk_index")
        out["filename"] = _clean(result.get("filename"), 200)
        out["detected_format"] = result.get("detected_format")
        out["status"] = result.get("status")
        metrics = (result.get("extraction") or {}).get("metrics") or {}
        out["metrics"] = {k: v for k, v in metrics.items()
                          if isinstance(v, (int, float, str))}
        ents = result.get("entities") or {}
        out["entity_counts"] = {k: len(v) for k, v in ents.items()
                                if isinstance(v, list)}
        urls = result.get("urls_classified") or []
        out["urls_classified"] = [
            {"url": _clean(u.get("url"), 300),
             "classification": u.get("classification")}
            for u in urls[:10] if isinstance(u, dict)]
        # QR payloads are surfaced explicitly when present.
        qr = (result.get("detectors") or {}).get("image", {}) \
            .get("qr") or (result.get("extraction") or {}).get("qr")
        if qr:
            out["qr"] = {"payloads": len(qr.get("payloads") or qr.get("urls") or []),
                         "status": qr.get("status")}
    # M40 — compact visual brand-intelligence summary (any kind that carries it).
    vi = result.get("visual_intel") or result.get("visual_intelligence")
    if isinstance(vi, dict) and vi:
        vm = vi.get("metrics") or {}
        out["visual_intel"] = {
            "status": vi.get("status"),
            "assessment": vm.get("assessment"),
            "top_brand": vm.get("top_brand"),
            "candidates_reported": vm.get("candidates_reported"),
            "reference_dataset": vm.get("reference_dataset_version"),
        }
    return out


def _bounded_report(result: dict) -> Optional[dict]:
    """Store the modality report only when it fits the size budget —
    larger reports are referenced by id, not duplicated."""
    try:
        blob = json.dumps(result, default=str).encode()
    except Exception:
        return None
    if len(blob) > MAX_REPORT_BYTES:
        return None
    return result


def _modality_ref(kind: str, result: dict) -> Optional[str]:
    if kind == "email":
        return result.get("investigation_id")
    if kind in ("document", "image", "qr"):
        return result.get("investigation_id")
    return None   # ensemble/url scans have no modality-level id


async def record_investigation(
    ctx: dict,
    kind: str,
    result: Any,
    *,
    target: str = "",
    filename: str = "",
    client: str = "unknown",
    client_request_id: Optional[str] = None,
    status: str = "completed",
    store_report: bool = True,
    intake: Optional[dict] = None,
) -> dict:
    """Persist a normalized investigation record.  ``ctx`` must be a
    resolved principal (org_id from membership — never client input)."""
    kind = normalize_kind(kind, has_file=bool(filename), filename=filename)
    client = client if client in CLIENTS else "unknown"

    if client_request_id:
        existing = await find_one(
            INVESTIGATIONS,
            {"org_id": ctx["org_id"], "creator": ctx["username"],
             "client_request_id": client_request_id})
        if existing:
            return {"investigation": _public(existing), "duplicate": True}

    result_dict = result if isinstance(result, dict) else {}
    doc = {
        "_id": _uid(),
        "investigation_id": _uid(),
        "org_id": ctx["org_id"],
        "creator": ctx["username"],
        "kind": kind,
        "client": client,
        "client_request_id": client_request_id,
        "intake": intake,   # M45 versioned envelope (may be None for legacy callers)
        "target": _clean(target),
        "filename": _clean(filename, 200),
        "status": status,
        "risk": _risk_from_result(kind, result_dict),
        "summary": _summary_for(kind, result_dict),
        "modality_ref": _modality_ref(kind, result_dict),
        "report": _bounded_report(result_dict) if store_report else None,
        "soc_incident_id": None,
        "created_at": time.time(),
        "updated_at": time.time(),
    }
    try:
        await insert_doc(INVESTIGATIONS, doc)
    except DuplicateKeyError:
        # M38: unique (org_id, creator, client_request_id) index fired —
        # concurrent duplicate submission. Return the winning record.
        winner = await find_one(
            INVESTIGATIONS,
            {"org_id": ctx["org_id"], "creator": ctx["username"],
             "client_request_id": client_request_id})
        if winner:
            return {"investigation": _public(winner), "duplicate": True}
        raise
    # M53 — real-time event emission (best-effort, never breaks recording).
    try:
        from realtime_module.bus import emit_safe
        iid = doc["investigation_id"]
        risk = doc.get("risk") or {}
        await emit_safe(doc["org_id"], "investigation.created", iid,
                        {"kind": kind, "target": doc.get("target"),
                         "risk_level": risk.get("level"),
                         "risk_score": risk.get("score")},
                        source="investigation_module")
        if risk.get("level") in ("high", "critical") \
                or (isinstance(risk.get("score"), (int, float))
                    and risk["score"] >= 80):
            await emit_safe(doc["org_id"], "investigation.high_risk", iid,
                            {"kind": kind, "target": doc.get("target"),
                             "risk_level": risk.get("level"),
                             "risk_score": risk.get("score")},
                            source="investigation_module")
    except Exception:
        pass
    return {"investigation": _public(doc), "duplicate": False}


async def auto_record(kind: str, target: str, result: Any, *,
                      client: str = "unknown",
                      filename: str = "") -> Optional[str]:
    """Best-effort recording for modality endpoints opted in via the
    ``record_investigation`` flag.  Public scans land in the ``public``
    pseudo-org with ``anonymous`` creator; failures never propagate."""
    try:
        ctx = {"username": "anonymous", "org_id": "public",
               "org_role": "viewer", "soc_role": "analyst"}
        res = await record_investigation(
            ctx, kind, result, target=target, filename=filename,
            client=client)
        return res["investigation"]["investigation_id"]
    except Exception:
        return None


def _public(doc: dict) -> dict:
    out = {k: v for k, v in doc.items() if not k.startswith("_")}
    # Never leak the stored report through list responses — detail only.
    out.pop("report", None)
    return out


async def list_investigations(ctx: dict, kind: Optional[str] = None,
                              limit: int = 50) -> dict:
    query: dict[str, Any] = {"org_id": ctx["org_id"]}
    if kind:
        query["kind"] = normalize_kind(kind, has_file=False)
    docs = await find_many(INVESTIGATIONS, query,
                           limit=max(1, min(int(limit or 50), MAX_LIST)),
                           sort=[("created_at", -1)])
    docs.sort(key=lambda d: d.get("created_at") or 0, reverse=True)
    return {"count": len(docs),
            "investigations": [_public(d) for d in docs]}


async def get_investigation(ctx: dict, investigation_id: str) -> dict:
    doc = await find_one(INVESTIGATIONS, {"investigation_id": investigation_id})
    if not doc or doc.get("org_id") != ctx["org_id"]:
        raise LookupError(f"investigation {investigation_id} not found")
    out = _public(doc)
    out["report"] = doc.get("report")   # detail view includes bounded report
    return {"investigation": out}


async def link_incident(ctx: dict, investigation_id: str,
                        title: str = "", severity: str = "medium",
                        priority: str = "p3") -> dict:
    """Create a SOC incident for this investigation and record the link
    both ways.  Idempotent: an already-linked investigation returns the
    existing incident reference."""
    doc = await find_one(INVESTIGATIONS, {"investigation_id": investigation_id})
    if not doc or doc.get("org_id") != ctx["org_id"]:
        raise LookupError(f"investigation {investigation_id} not found")
    if doc.get("soc_incident_id"):
        return {"incident_id": doc["soc_incident_id"], "duplicate": True,
                "investigation_id": investigation_id}

    from soc_module import service as soc_service
    actor = {"username": ctx["username"], "org_id": ctx["org_id"],
             "org_role": ctx.get("org_role"),
             "role": ctx.get("soc_role") or "analyst"}
    target = doc.get("target") or doc.get("filename") or ""
    default_title = f"Investigated {doc.get('kind')} submission"
    if target:
        default_title += f": {target[:120]}"
    inc = await soc_service.create_incident(
        actor,
        title=(title or "").strip() or default_title,
        description=(f"Auto-created from investigation "
                     f"{investigation_id} (kind={doc.get('kind')}, "
                     f"client={doc.get('client')})."),
        severity=severity, priority=priority,
        url=doc.get("target") if doc.get("kind") in ("url", "text") else None,
        client_request_id=f"inv-{investigation_id}")
    incident_id = inc["incident"]["incident_id"]

    # Evidence ref on the incident pointing back at the investigation.
    # scan_id path performs no existence check — the investigation id is
    # the referent.
    try:
        await soc_service.add_evidence(
            actor, incident_id, scan_id=investigation_id,
            kind="investigation",
            note=f"Unified investigation {investigation_id}")
    except Exception:
        pass

    await update_one(INVESTIGATIONS, {"investigation_id": investigation_id},
                     {"$set": {"soc_incident_id": incident_id,
                               "updated_at": time.time()}})
    return {"incident_id": incident_id, "duplicate": False,
            "investigation_id": investigation_id}
