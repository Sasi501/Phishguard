"""SOC incident service — lifecycle, audit, notes, evidence, reports.

Storage (via ``phase2_store`` — Mongo when available, memory otherwise):

* ``soc_incidents``   — incident documents (mutable lifecycle fields only)
* ``soc_events``      — append-only audit/timeline events (never updated)
* ``soc_notes``       — analyst notes (editable by author only)
* ``soc_reports``     — generated forensic reports (immutable once stored)

Design rules
------------
* Evidence references are append-only; adjudication flags them, never
  deletes them (false-positive adjudication preserves the original record).
* Every mutating operation appends a ``soc_events`` record — the audit log
  is the source of truth for "who did what when".
* IDs are stable (``inc-…``, ``evt-…``, ``note-…``, ``rep-…``) and creation
  accepts a ``client_request_id`` for idempotent retries.
* All free text passes through ``sanitize_evidence_text``.
"""

import re
import time
import uuid
from typing import Any, Optional

from phase2_store import (find_many, find_one, insert_doc, update_one)
from pymongo.errors import DuplicateKeyError
from intelligence_module.evidence import sanitize_evidence_text
from . import states

INCIDENTS = "soc_incidents"
EVENTS = "soc_events"
NOTES = "soc_notes"
REPORTS = "soc_reports"
EVIDENCE_COLLECTION = "intel_evidence"

MAX_LIST = 200
MAX_EVENTS_PER_INCIDENT = 500
MAX_NOTES_PER_INCIDENT = 200
MAX_EVIDENCE_REFS = 100
MAX_TEXT = 4000


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"authorization|bearer|private[_-]?key|ssn|credit[_-]?card)\b"
    r"(\s*[:=]\s*|\s+)([^\s,;]{4,})")


def _clean(text: Any, limit: int = MAX_TEXT) -> str:
    s = sanitize_evidence_text(text if text is not None else "")
    s = _SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", s)
    return s[:limit]


def _public_incident(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if not k.startswith("_") or k == "_id"}


async def _audit(incident_id: str, actor: str, action: str, **detail) -> dict:
    """Append an immutable audit/timeline event."""
    evt = {
        "_id": _uid("evt"),
        "incident_id": incident_id,
        "ts": time.time(),
        "actor": actor,
        "action": action,
        **{k: v for k, v in detail.items() if v is not None},
    }
    await insert_doc(EVENTS, evt)
    # M53 — mirror lifecycle events onto the durable platform event bus.
    try:
        inc = await find_one(INCIDENTS, {"incident_id": incident_id})
        org_id = (inc or {}).get("org_id") or "default"
        from realtime_module.bus import emit_safe
        await emit_safe(org_id, f"soc.{action}", incident_id,
                        {"actor": actor, **{k: v for k, v in detail.items()
                                            if isinstance(v, (str, int,
                                                              float,
                                                              bool))}},
                        source="soc_module")
    except Exception:
        pass
    return evt


async def _actor_ctx(actor: dict) -> dict:
    """Resolve tenant context for an SOC actor.  org_id comes from the
    principal's membership record — never from client input (M33)."""
    if actor.get("org_id"):
        return actor
    try:
        from enterprise_module.context import resolve_principal
        ctx = await resolve_principal(actor.get("username") or "")
        return {**actor, "org_id": ctx["org_id"],
                "org_role": ctx.get("org_role"),
                "soc_role": actor.get("role") or ctx.get("soc_role")}
    except Exception:
        return {**actor, "org_id": actor.get("org_id") or "default",
                "org_role": actor.get("org_role") or "analyst"}


async def _emit(org_id: str, event_type: str, subject_id: str,
                payload: dict) -> None:
    """Best-effort webhook fan-out; never breaks the SOC operation."""
    try:
        from enterprise_module.webhooks import emit_event
        await emit_event(org_id, event_type, subject_id, payload)
    except Exception:
        pass


async def _get_or_404(incident_id: str) -> dict:
    doc = await find_one(INCIDENTS, {"incident_id": incident_id})
    if not doc:
        raise LookupError(f"incident {incident_id} not found")
    return doc


async def _get_scoped(actor_ctx: dict, incident_id: str) -> dict:
    """Fetch an incident enforcing tenant isolation — cross-org access is
    indistinguishable from nonexistence (no IDOR oracle)."""
    doc = await _get_or_404(incident_id)
    if (doc.get("org_id") or "default") != actor_ctx["org_id"]:
        raise LookupError(f"incident {incident_id} not found")
    return doc


# ── Creation ─────────────────────────────────────────────────────────────────

async def create_incident(actor: dict, title: str, description: str = "",
                          severity: str = "medium",
                          priority: str = "p3",
                          url: Optional[str] = None,
                          campaign_id: Optional[str] = None,
                          client_request_id: Optional[str] = None) -> dict:
    """Create an incident in ``open`` state.  Idempotent on
    ``client_request_id`` per creator."""
    actor = await _actor_ctx(actor)
    title = _clean(title, 300).strip()
    if not title:
        raise ValueError("title is required")
    sev = states.validate_severity(severity)
    pri = states.validate_priority(priority)

    if client_request_id:
        existing = await find_one(
            INCIDENTS,
            {"creator": actor["username"],
             "client_request_id": client_request_id,
             "org_id": actor["org_id"]})
        if existing:
            return {"incident": _public_incident(existing),
                    "duplicate": True}

    now = time.time()
    incident = {
        "_id": _uid("inc"),
        "incident_id": _uid("inc"),
        "title": title,
        "description": _clean(description),
        "severity": sev,
        "priority": pri,
        "state": "open",
        "org_id": actor["org_id"],
        "creator": actor["username"],
        "assignee": actor["username"],
        "url": _clean(url, 500) if url else None,
        "campaign_id": campaign_id,
        "client_request_id": client_request_id,
        "evidence_refs": [],
        "adjudication": None,
        "closure": None,
        "forensic_report_id": None,
        "created_at": now,
        "updated_at": now,
        "closed_at": None,
    }
    try:
        await insert_doc(INCIDENTS, incident)
    except DuplicateKeyError:
        # M38: unique (org_id, creator, client_request_id) index fired on a
        # concurrent idempotent retry — return the winning incident.
        winner = await find_one(
            INCIDENTS,
            {"creator": actor["username"],
             "client_request_id": client_request_id,
             "org_id": actor["org_id"]})
        if winner:
            return {"incident": _public_incident(winner), "duplicate": True}
        raise
    await _audit(incident["incident_id"], actor["username"], "created",
                 title=title, severity=sev, priority=pri)
    await _emit(actor["org_id"], "incident.created",
                incident["incident_id"],
                {"title": title, "severity": sev, "state": "open",
                 "creator": actor["username"]})
    return {"incident": _public_incident(incident), "duplicate": False}


# ── Reads ────────────────────────────────────────────────────────────────────

async def list_incidents(actor: dict, state: Optional[str] = None,
                         assignee: Optional[str] = None,
                         severity: Optional[str] = None) -> dict:
    """List incidents scoped to the actor's org.  Leads see all incidents in
    their org; analysts see the shared queue with involvement flags."""
    actor = await _actor_ctx(actor)
    query: dict[str, Any] = {"org_id": actor["org_id"]}
    if state:
        if state not in states.STATES:
            raise ValueError(f"unknown state {state}")
        query["state"] = state
    if assignee:
        query["assignee"] = assignee.lower()
    if severity:
        query["severity"] = severity.lower()
    docs = await find_many(INCIDENTS, query, limit=MAX_LIST,
                           sort=[("updated_at", -1)])
    docs.sort(key=lambda d: (d.get("updated_at") or 0), reverse=True)
    me = actor["username"].lower()
    items = []
    for d in docs:
        pub = _public_incident(d)
        pub["involved"] = me in {(d.get("creator") or "").lower(),
                                 (d.get("assignee") or "").lower()}
        pub["can_act"] = pub["involved"] or actor.get("role") == "lead"
        items.append(pub)
    return {"count": len(items), "incidents": items,
            "role": actor.get("role", "analyst")}


async def get_incident(actor: dict, incident_id: str) -> dict:
    actor = await _actor_ctx(actor)
    doc = await _get_scoped(actor, incident_id)
    events, _ = await _timeline(incident_id)
    notes = await _notes_for(incident_id)
    me = actor["username"].lower()
    involved = me in {(doc.get("creator") or "").lower(),
                      (doc.get("assignee") or "").lower()}
    return {
        "incident": _public_incident(doc),
        "role": actor.get("role", "analyst"),
        "involved": involved,
        "can_act": involved or actor.get("role") == "lead",
        "timeline": events,
        "notes": notes,
        "reports": await _reports_for(incident_id),
    }


async def _timeline(incident_id: str) -> tuple[list[dict], int]:
    evts = await find_many(EVENTS, {"incident_id": incident_id},
                           limit=MAX_EVENTS_PER_INCIDENT,
                           sort=[("ts", 1)])
    evts.sort(key=lambda e: e.get("ts") or 0)
    return evts, len(evts)


async def _notes_for(incident_id: str) -> list[dict]:
    notes = await find_many(NOTES, {"incident_id": incident_id},
                            limit=MAX_NOTES_PER_INCIDENT,
                            sort=[("created_at", 1)])
    notes.sort(key=lambda n: n.get("created_at") or 0)
    return [{k: v for k, v in n.items() if not k.startswith("_") or k == "_id"}
            for n in notes]


async def _reports_for(incident_id: str) -> list[dict]:
    reps = await find_many(REPORTS, {"incident_id": incident_id}, limit=50,
                           sort=[("generated_at", -1)])
    return [{"report_id": r.get("report_id"), "generated_at": r.get("generated_at"),
             "generated_by": r.get("generated_by"),
             "verdict": (r.get("verdict") or {}).get("adjudication")}
            for r in reps]


async def audit_trail(actor: dict, incident_id: str) -> dict:
    """Append-only audit history — read-only, no mutation path exists."""
    actor = await _actor_ctx(actor)
    await _get_scoped(actor, incident_id)
    evts, total = await _timeline(incident_id)
    return {"incident_id": incident_id, "count": total, "events": evts,
            "immutable": True}


# ── Lifecycle transitions ────────────────────────────────────────────────────

async def transition(actor: dict, incident_id: str, to_state: str,
                     reason: str = "") -> dict:
    actor = await _actor_ctx(actor)
    doc = await _get_scoped(actor, incident_id)
    frm = doc.get("state")
    to = (to_state or "").strip().lower()
    if to not in states.STATES:
        raise ValueError(f"unknown state {to_state}")
    if not states.can_transition(frm, to):
        raise ValueError(f"invalid transition {frm} -> {to}")

    if to == "false_positive" and actor.get("role") != "lead":
        raise PermissionError("false-positive adjudication requires the "
                              "lead role — use /adjudicate/")

    action = "reopen" if (frm == "closed" and to == "investigating") else "transition"
    allowed, why = states.can_act(actor, doc, action)
    if not allowed:
        raise PermissionError(f"analyst may only transition incidents they "
                              f"created or are assigned to ({why})")

    now = time.time()
    update: dict[str, Any] = {"state": to, "updated_at": now}
    if to == "closed":
        update["closed_at"] = now
        update["closure"] = {"closed_by": actor["username"],
                             "reason": _clean(reason, 1000),
                             "closed_at": now}
    elif to == "false_positive":
        update["closed_at"] = now
    await update_one(INCIDENTS, {"incident_id": incident_id},
                     {"$set": update})
    await _audit(incident_id, actor["username"], action,
                 **{"from": frm, "to": to, "reason": _clean(reason, 1000) or None})
    await _emit(actor["org_id"], "incident.transition", incident_id,
                {"from": frm, "to": to, "actor": actor["username"]})
    return {"incident_id": incident_id, "from": frm, "to": to,
            "state": to}


# ── Assignment ───────────────────────────────────────────────────────────────

async def assign(actor: dict, incident_id: str, assignee: str) -> dict:
    actor = await _actor_ctx(actor)
    doc = await _get_scoped(actor, incident_id)
    assignee = (assignee or "").strip().lower()
    if not assignee:
        raise ValueError("assignee is required")
    me = actor["username"].lower()
    involved = me in {(doc.get("creator") or "").lower(),
                      (doc.get("assignee") or "").lower()}
    if actor.get("role") != "lead" and not involved:
        raise PermissionError("only the creator, current assignee or a lead "
                              "may reassign an incident")
    await update_one(INCIDENTS, {"incident_id": incident_id},
                     {"$set": {"assignee": assignee, "updated_at": time.time()}})
    await _audit(incident_id, actor["username"], "assigned",
                 assignee=assignee, previous=doc.get("assignee"))
    await _emit(actor["org_id"], "incident.assigned", incident_id,
                {"assignee": assignee, "actor": actor["username"]})
    return {"incident_id": incident_id, "assignee": assignee}


# ── Notes (editable by author; separate from immutable evidence) ─────────────

async def add_note(actor: dict, incident_id: str, body: str,
                   kind: str = "note") -> dict:
    actor = await _actor_ctx(actor)
    await _get_scoped(actor, incident_id)
    body = _clean(body)
    if not body:
        raise ValueError("note body is required")
    if kind not in ("note", "observation", "ioc"):
        kind = "note"
    notes = await find_many(NOTES, {"incident_id": incident_id},
                            limit=MAX_NOTES_PER_INCIDENT)
    if len(notes) >= MAX_NOTES_PER_INCIDENT:
        raise ValueError("note limit reached for this incident")
    note = {
        "_id": _uid("note"),
        "note_id": None,
        "incident_id": incident_id,
        "author": actor["username"],
        "kind": kind,
        "body": body,
        "created_at": time.time(),
        "updated_at": time.time(),
        "edit_count": 0,
    }
    note["note_id"] = note["_id"]
    await insert_doc(NOTES, note)
    await _audit(incident_id, actor["username"], "note_added",
                 note_id=note["note_id"], kind=kind)
    return {"note": {k: v for k, v in note.items() if not k.startswith("_")
                     or k == "_id"}}


async def edit_note(actor: dict, note_id: str, body: str) -> dict:
    """Edit a note — author only.  Edit history is audit-logged."""
    actor = await _actor_ctx(actor)
    note = await find_one(NOTES, {"note_id": note_id})
    if not note:
        raise LookupError(f"note {note_id} not found")
    # Tenant check via the parent incident.
    inc = await find_one(INCIDENTS, {"incident_id": note["incident_id"]})
    if not inc or (inc.get("org_id") or "default") != actor["org_id"]:
        raise LookupError(f"note {note_id} not found")
    if note.get("author") != actor["username"] and actor.get("role") != "lead":
        raise PermissionError("only the note author (or a lead) may edit")
    body = _clean(body)
    if not body:
        raise ValueError("note body is required")
    await update_one(NOTES, {"note_id": note_id},
                     {"$set": {"body": body, "updated_at": time.time()},
                      "$inc": {"edit_count": 1}})
    await _audit(note["incident_id"], actor["username"], "note_edited",
                 note_id=note_id)
    return {"note_id": note_id, "updated": True}


# ── Evidence association (append-only; adjudication flags, never deletes) ────

async def add_evidence(actor: dict, incident_id: str, evidence_id: str = "",
                       scan_id: str = "", kind: str = "intel_evidence",
                       note: str = "") -> dict:
    """Associate evidence with an incident.  The reference is immutable;
    a later adjudication may flag it but the record is never removed."""
    actor = await _actor_ctx(actor)
    doc = await _get_scoped(actor, incident_id)
    refs = doc.get("evidence_refs") or []
    if len(refs) >= MAX_EVIDENCE_REFS:
        raise ValueError("evidence reference limit reached")

    ref_id = (evidence_id or "").strip()
    ref_scan = (scan_id or "").strip()
    if not ref_id and not ref_scan:
        raise ValueError("evidence_id or scan_id is required")
    if ref_id and not await find_one(EVIDENCE_COLLECTION, {"_id": ref_id}):
        raise LookupError(f"evidence {ref_id} not found")
    if ref_scan and not await find_one(EVIDENCE_COLLECTION, {"scan_id": ref_scan}):
        # scan-level association allowed even with zero evidence rows — the
        # scan itself is the referent.
        pass

    ref = {
        "ref_id": _uid("ref"),
        "evidence_id": ref_id or None,
        "scan_id": ref_scan or None,
        "kind": kind if kind in ("intel_evidence", "scan", "document",
                                 "email", "manual", "iocs",
                                 "investigation") else "manual",
        "note": _clean(note, 1000),
        "added_by": actor["username"],
        "added_at": time.time(),
        "adjudicated": None,   # set by adjudicate(); never deleted
    }
    await update_one(INCIDENTS, {"incident_id": incident_id},
                     {"$push": {"evidence_refs": ref},
                      "$set": {"updated_at": time.time()}})
    await _audit(incident_id, actor["username"], "evidence_added",
                 ref_id=ref["ref_id"], evidence_id=ref_id or None,
                 scan_id=ref_scan or None, kind=ref["kind"])
    return {"ref": ref}


# ── Adjudication (lead only) ─────────────────────────────────────────────────

async def adjudicate(actor: dict, incident_id: str, verdict: str,
                     rationale: str = "") -> dict:
    """Lead-only verdict.  ``false_positive`` transitions the incident to the
    terminal ``false_positive`` state and flags — never deletes — evidence."""
    soc_role = actor.get("role") or actor.get("soc_role")
    if soc_role != "lead":
        raise PermissionError("adjudication requires the lead role")
    actor = await _actor_ctx(actor)
    verdict = (verdict or "").strip().lower()
    if verdict not in states.ADJUDICATIONS:
        raise ValueError(f"verdict must be one of {states.ADJUDICATIONS}")
    doc = await _get_scoped(actor, incident_id)
    now = time.time()

    update: dict[str, Any] = {
        "adjudication": {"verdict": verdict, "rationale": _clean(rationale, 2000),
                         "adjudicated_by": actor["username"], "at": now},
        "updated_at": now,
    }
    new_state = None
    if verdict == "false_positive" and doc.get("state") != "false_positive":
        if states.can_transition(doc.get("state"), "false_positive"):
            new_state = "false_positive"
            update["state"] = "false_positive"
            update["closed_at"] = now
    await update_one(INCIDENTS, {"incident_id": incident_id},
                     {"$set": update})

    # Flag evidence refs as adjudicated — records themselves are untouched.
    if verdict == "false_positive":
        refs = [dict(r) for r in (doc.get("evidence_refs") or [])]
        changed = False
        for ref in refs:
            if ref.get("adjudicated") is None:
                ref["adjudicated"] = {"verdict": "false_positive",
                                      "by": actor["username"], "at": now}
                changed = True
        if changed:
            await update_one(INCIDENTS, {"incident_id": incident_id},
                             {"$set": {"evidence_refs": refs}})

    await _audit(incident_id, actor["username"], "adjudicated",
                 verdict=verdict, rationale=_clean(rationale, 500) or None,
                 **{"from": doc.get("state"), "to": new_state})
    await _emit(actor["org_id"], "incident.adjudicated", incident_id,
                {"verdict": verdict, "actor": actor["username"],
                 "state": new_state or doc.get("state")})
    return {"incident_id": incident_id, "verdict": verdict,
            "state": new_state or doc.get("state")}


# ── Forensic report ──────────────────────────────────────────────────────────

async def generate_report(actor: dict, incident_id: str) -> dict:
    """Compile an incident forensic report: metadata, timeline, evidence,
    notes summary, adjudication.  Sanitized — no secrets or raw payloads."""
    actor = await _actor_ctx(actor)
    doc = await _get_scoped(actor, incident_id)
    events, _ = await _timeline(incident_id)
    notes = await _notes_for(incident_id)

    report = {
        "report_id": _uid("rep"),
        "incident_id": incident_id,
        "org_id": actor["org_id"],
        "generated_at": time.time(),
        "generated_by": actor["username"],
        "classification": "incident_forensic_report",
        "incident": {
            "title": doc.get("title"),
            "severity": doc.get("severity"),
            "priority": doc.get("priority"),
            "state": doc.get("state"),
            "url": doc.get("url"),
            "campaign_id": doc.get("campaign_id"),
            "creator": doc.get("creator"),
            "assignee": doc.get("assignee"),
            "created_at": doc.get("created_at"),
            "closed_at": doc.get("closed_at"),
        },
        "adjudication": doc.get("adjudication"),
        "closure": doc.get("closure"),
        "evidence": doc.get("evidence_refs") or [],
        "timeline": [{"ts": e.get("ts"), "actor": e.get("actor"),
                      "action": e.get("action"),
                      **{k: v for k, v in e.items()
                         if k in ("from", "to", "verdict", "assignee")}}
                     for e in events],
        "notes_summary": [{"author": n.get("author"), "kind": n.get("kind"),
                           "created_at": n.get("created_at"),
                           "edit_count": n.get("edit_count", 0)}
                          for n in notes],
        "caveats": [
            "Report contains analyst notes summaries and evidence references "
            "only — note bodies and evidence payloads are not duplicated here.",
            "Timestamps are server-recorded; sequence is the audit order.",
        ],
    }
    await insert_doc(REPORTS, report)
    await update_one(INCIDENTS, {"incident_id": incident_id},
                     {"$set": {"forensic_report_id": report["report_id"],
                               "updated_at": time.time()}})
    await _audit(incident_id, actor["username"], "report_generated",
                 report_id=report["report_id"])
    return {"report": report}


async def get_report(actor: dict, report_id: str) -> dict:
    actor = await _actor_ctx(actor)
    rep = await find_one(REPORTS, {"report_id": report_id})
    if not rep or (rep.get("org_id") or "default") != actor["org_id"]:
        raise LookupError(f"report {report_id} not found")
    return {"report": rep}


# ── Overview ─────────────────────────────────────────────────────────────────

async def overview(actor: dict) -> dict:
    actor = await _actor_ctx(actor)
    docs = await find_many(INCIDENTS, {"org_id": actor["org_id"]},
                           limit=MAX_LIST)
    by_state: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for d in docs:
        by_state[d.get("state", "open")] = by_state.get(d.get("state", "open"), 0) + 1
        by_severity[d.get("severity", "medium")] = \
            by_severity.get(d.get("severity", "medium"), 0) + 1
    now = time.time()
    open_docs = [d for d in docs if d.get("state") not in states.TERMINAL_STATES]
    oldest_open = min((d.get("created_at") or now for d in open_docs),
                      default=None)
    return {
        "role": actor.get("role", "analyst"),
        "total": len(docs),
        "by_state": by_state,
        "by_severity": by_severity,
        "open_count": len(open_docs),
        "oldest_open_age_seconds": (round(now - oldest_open, 1)
                                    if oldest_open else None),
        "recent": [{"incident_id": d.get("incident_id"),
                    "title": d.get("title"), "state": d.get("state"),
                    "severity": d.get("severity"),
                    "assignee": d.get("assignee"),
                    "updated_at": d.get("updated_at")}
                   for d in sorted(docs,
                                   key=lambda x: x.get("updated_at") or 0,
                                   reverse=True)[:10]],
    }
