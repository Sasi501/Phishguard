"""M53 — Durable event bus, subscriptions, delivery tracking, metrics.

Architecture
------------
* ``platform_events`` — append-only durable event log (source of truth).
  Every event carries a deterministic ``dedup_key`` (org|type|subject|
  time-bucket) so replays/retries collapse instead of duplicating.
* ``rt_subscriptions`` — tenant-scoped subscriptions (org + actor +
  event-type filters).  Created/managed via API; ``org_id`` always comes
  from the resolved principal.
* ``rt_deliveries`` — one record per (event × subscription) tracking
  ``pending → delivered | dead``.  Dead-letter = ``status="dead"``
  after ``MAX_DELIVERY_ATTEMPTS`` dispatch cycles without a live
  subscriber — recoverable data stays in ``platform_events``.
* ``rt_metrics`` — global counters (emitted/deduped/delivered/dead/
  overflow) plus per-event ``emit_ms`` for latency reporting.

Delivery semantics — honest version
-----------------------------------
* Event *production* is durable and deduplicated (at-least-once store).
* *Consumption* is pull-based: SSE clients and the poll endpoint replay
  from the durable log using a ``(ts, event_id)`` cursor — reconnect
  recovers missed events.  We do NOT claim exactly-once.
* Live fan-out to a connected subscriber is best-effort; a subscriber
  that misses live pushes still recovers via cursor replay.  Delivery
  records + metrics make loss observable rather than silent.
"""

import asyncio
import hashlib
import json
import time
import uuid
from typing import Any, Optional

from pymongo.errors import DuplicateKeyError

from phase2_store import (find_many, find_one, insert_doc, update_one)

EVENTS = "platform_events"
SUBSCRIPTIONS = "rt_subscriptions"
DELIVERIES = "rt_deliveries"
METRICS = "rt_metrics"

MAX_EVENTS_PER_POLL = 200
MAX_STREAM_BATCH = 100
STREAM_POLL_INTERVAL = 1.0
STREAM_HEARTBEAT = 15.0
MAX_SUBSCRIPTIONS_PER_ORG = 100
MAX_DELIVERY_ATTEMPTS = 5
DELIVERY_TTL_S = 3600
DEDUP_WINDOW_S = 300
MAX_PAYLOAD_BYTES = 8000

BROADCAST_ORG = "*"  # global events visible to every org's subscribers

# Event types the platform emits (producers may add more).
EVENT_TYPES = {
    "detection.high_risk", "investigation.created",
    "investigation.high_risk", "campaign.observation",
    "campaign.created", "infra.observation", "infra.changed",
    "feed.synced", "soc.incident_created", "soc.state_changed",
    "soc.note_added", "soc.assigned", "hunt.search_executed",
}


# ── Metrics ─────────────────────────────────────────────────────────────────

async def _metric_inc(field: str, n: int = 1) -> None:
    try:
        doc = await find_one(METRICS, {"_id": "global"})
        if not doc:
            await insert_doc(METRICS, {
                "_id": "global", "emitted": 0, "deduplicated": 0,
                "deliveries_created": 0, "delivered": 0, "dead": 0,
                "overflow": 0, "started_at": time.time()})
        await update_one(METRICS, {"_id": "global"},
                         {"$inc": {field: n}})
    except Exception:
        pass


async def metrics() -> dict:
    doc = await find_one(METRICS, {"_id": "global"}) or {}
    # Latency: sample emit_ms from the most recent events (bounded).
    recent = await find_many(EVENTS, {}, limit=200, sort=[("ts", -1)])
    recent.sort(key=lambda e: e.get("ts") or 0, reverse=True)
    samples = sorted(e["emit_ms"] for e in recent
                     if isinstance(e.get("emit_ms"), (int, float)))[:200]
    lat = {}
    if samples:
        lat = {"samples": len(samples),
               "avg_ms": round(sum(samples) / len(samples), 3),
               "p50_ms": round(samples[len(samples) // 2], 3),
               "p95_ms": round(samples[int(len(samples) * 0.95) - 1], 3),
               "max_ms": round(samples[-1], 3)}
    pending = await find_many(DELIVERIES, {"status": "pending"}, limit=500)
    dead = await find_many(DELIVERIES, {"status": "dead"}, limit=500)
    return {"counters": doc, "latency": lat or {"samples": 0},
            "deliveries_pending": len(pending), "deliveries_dead": len(dead),
            "note": "at-least-once durable log + cursor replay; live "
                    "fan-out is best-effort; dead-letter = status 'dead'"}


# ── Emit ────────────────────────────────────────────────────────────────────

def _dedup_key(org_id: str, event_type: str, subject_id: str,
               window_s: int) -> str:
    bucket = int(time.time() // max(1, window_s))
    raw = f"{org_id}|{event_type}|{subject_id}|{bucket}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


async def emit(org_id: str, event_type: str, subject_id: str,
               payload: Optional[dict] = None, source: str = "",
               dedup_window_s: int = DEDUP_WINDOW_S) -> dict:
    """Append a durable, deduplicated event and fan out deliveries.

    Returns {"event": doc, "deduplicated": bool, "deliveries": n}.
    Never raises for storage hiccups beyond what insert_doc raises —
    callers wrap in try/except (producers are best-effort).
    """
    t0 = time.perf_counter()
    org_id = org_id or BROADCAST_ORG
    event_type = str(event_type or "")[:120]
    subject_id = str(subject_id or "")[:300]
    if not event_type:
        raise ValueError("event_type required")

    # Bound payload size.
    try:
        pdata = json.dumps(payload or {}, default=str)
    except Exception:
        pdata = "{}"
    if len(pdata) > MAX_PAYLOAD_BYTES:
        pdata = pdata[:MAX_PAYLOAD_BYTES]
        payload = {"_truncated": True}
    else:
        payload = json.loads(pdata) if pdata != "{}" else (payload or {})

    dedup_key = (_dedup_key(org_id, event_type, subject_id, dedup_window_s)
                 if dedup_window_s else None)
    if dedup_key:
        existing = await find_one(EVENTS, {"dedup_key": dedup_key})
        if existing:
            await _metric_inc("deduplicated")
            return {"event": existing, "deduplicated": True,
                    "deliveries": 0}

    event_id = f"evt-{uuid.uuid4().hex[:16]}"
    doc = {
        "_id": event_id, "event_id": event_id,
        "dedup_key": dedup_key, "org_id": org_id,
        "type": event_type, "subject_id": subject_id,
        "ts": time.time(), "payload": payload, "source": source[:120],
        "emit_ms": round((time.perf_counter() - t0) * 1000, 3),
    }
    try:
        await insert_doc(EVENTS, doc)
    except DuplicateKeyError:
        # Concurrent emit of same dedup key — treat as deduplicated.
        existing = await find_one(EVENTS, {"dedup_key": dedup_key}) \
            if dedup_key else None
        await _metric_inc("deduplicated")
        return {"event": existing or doc, "deduplicated": True,
                "deliveries": 0}

    await _metric_inc("emitted")

    # Fan out delivery records to matching subscriptions (bounded).
    n_deliveries = 0
    try:
        subs = await find_many(SUBSCRIPTIONS, {}, limit=500)
        subs = [s for s in subs if not s.get("disabled")
                and (s.get("org_id") == org_id
                     or s.get("org_id") == BROADCAST_ORG
                     or org_id == BROADCAST_ORG
                     or s.get("org_id") == "*")]
        subs = [s for s in subs
                if not s.get("types") or event_type in s["types"]
                or "*" in (s.get("types") or [])]
        for s in subs[:50]:  # fan-out bound per event
            did = "dlv-" + hashlib.sha256(
                f"{event_id}|{s['sub_id']}".encode()).hexdigest()[:16]
            existing_d = await find_one(DELIVERIES,
                                        {"delivery_id": did})
            if existing_d:
                continue
            await insert_doc(DELIVERIES, {
                "_id": did, "delivery_id": did, "event_id": event_id,
                "sub_id": s["sub_id"], "org_id": s.get("org_id"),
                "status": "pending", "attempts": 0,
                "created_at": time.time(),
            })
            n_deliveries += 1
        if n_deliveries:
            await _metric_inc("deliveries_created", n_deliveries)
    except Exception:
        pass  # delivery fan-out must never break emission

    return {"event": doc, "deduplicated": False,
            "deliveries": n_deliveries}


async def emit_safe(org_id: str, event_type: str, subject_id: str,
                    payload: Optional[dict] = None,
                    source: str = "", dedup_window_s: int = DEDUP_WINDOW_S
                    ) -> Optional[dict]:
    """Best-effort emit for producer call-sites — never raises."""
    try:
        return await emit(org_id, event_type, subject_id, payload,
                          source=source, dedup_window_s=dedup_window_s)
    except Exception:
        return None


# ── Replay / poll ───────────────────────────────────────────────────────────

async def poll_events(actor: dict, since_ts: Optional[float] = None,
                      since_id: Optional[str] = None,
                      types: Optional[list[str]] = None,
                      limit: int = MAX_EVENTS_PER_POLL) -> dict:
    """Org-scoped replay of the durable log after a cursor.

    Cursor = (ts, event_id): events with ts > since_ts, or ts == since_ts
    and event_id > since_id.  Broadcast (``*``) events are included for
    every org.  This is the missed-event recovery path.
    """
    org_id = actor.get("org_id") or "default"
    limit = max(1, min(int(limit or MAX_EVENTS_PER_POLL), 500))
    types = [t for t in (types or []) if isinstance(t, str)][:20] or None

    if since_ts is None:
        q: dict[str, Any] = {"$or": [{"org_id": org_id},
                                     {"org_id": BROADCAST_ORG}]}
    else:
        conds = []
        for oid in (org_id, BROADCAST_ORG):
            conds.append({"org_id": oid, "ts": {"$gt": since_ts}})
            conds.append({"org_id": oid, "ts": since_ts,
                          "event_id": {"$gt": since_id or ""}})
        q = {"$or": conds}
    docs = await find_many(EVENTS, q, limit=MAX_EVENTS_PER_POLL * 3,
                           sort=[("ts", 1), ("event_id", 1)])
    docs = [d for d in docs
            if (not types or d.get("type") in types
                or "*" in types)]
    docs.sort(key=lambda d: (d.get("ts") or 0, d.get("event_id") or ""))
    page = docs[:limit]
    next_cursor = None
    if page:
        last = page[-1]
        next_cursor = {"ts": last.get("ts"), "event_id": last.get("event_id")}
    return {"org_id": org_id, "count": len(page), "events": page,
            "next_cursor": next_cursor,
            "has_more": len(docs) > limit}


# ── Subscriptions ───────────────────────────────────────────────────────────

def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


async def subscribe(actor: dict, types: Optional[list[str]] = None,
                    name: str = "") -> dict:
    org_id = actor.get("org_id") or "default"
    types = [str(t)[:120] for t in (types or []) if str(t).strip()][:50]
    existing = await find_many(SUBSCRIPTIONS, {"org_id": org_id},
                               limit=MAX_SUBSCRIPTIONS_PER_ORG)
    active = [s for s in existing if not s.get("disabled")]
    if len(active) >= MAX_SUBSCRIPTIONS_PER_ORG:
        raise ValueError("subscription limit reached for this org")
    doc = {
        "_id": _uid("sub"), "sub_id": _uid("sub"), "org_id": org_id,
        "username": actor.get("username"), "name": str(name or "")[:120],
        "types": types or ["*"], "created_at": time.time(),
        "last_seen_at": None, "disabled": False,
    }
    await insert_doc(SUBSCRIPTIONS, doc)
    return {"subscription": doc}


async def list_subscriptions(actor: dict) -> dict:
    org_id = actor.get("org_id") or "default"
    docs = await find_many(SUBSCRIPTIONS, {"org_id": org_id},
                           limit=MAX_SUBSCRIPTIONS_PER_ORG)
    docs = [d for d in docs if not d.get("disabled")]
    return {"org_id": org_id, "count": len(docs),
            "subscriptions": docs}


async def unsubscribe(actor: dict, sub_id: str) -> dict:
    org_id = actor.get("org_id") or "default"
    doc = await find_one(SUBSCRIPTIONS, {"sub_id": sub_id})
    if not doc or doc.get("org_id") != org_id:
        raise LookupError("subscription not found")
    await update_one(SUBSCRIPTIONS, {"sub_id": sub_id},
                     {"$set": {"disabled": True,
                               "disabled_at": time.time()}})
    return {"sub_id": sub_id, "disabled": True}


# ── Deliveries (observability + dead-letter) ────────────────────────────────

async def dispatch_pending(sub_id: str, org_id: str) -> dict:
    """One dispatch cycle for a subscription.

    Marks pending deliveries ``delivered`` when the subscriber is live
    (called from the stream/poll path); increments ``attempts`` for
    stale pending records and dead-letters after MAX_DELIVERY_ATTEMPTS.
    Returns counts for observability.
    """
    now = time.time()
    pending = await find_many(DELIVERIES,
                              {"sub_id": sub_id, "status": "pending"},
                              limit=500)
    delivered = dead = 0
    live = await find_one(SUBSCRIPTIONS, {"sub_id": sub_id})
    is_live = bool(live and not live.get("disabled")
                   and (live.get("last_seen_at") or 0) > now - 120)
    for d in pending:
        if is_live:
            await update_one(DELIVERIES, {"delivery_id": d["delivery_id"]},
                             {"$set": {"status": "delivered",
                                       "delivered_at": now}})
            delivered += 1
            await _metric_inc("delivered")
        else:
            attempts = int(d.get("attempts") or 0) + 1
            if attempts >= MAX_DELIVERY_ATTEMPTS \
                    or (d.get("created_at") or now) < now - DELIVERY_TTL_S:
                await update_one(DELIVERIES,
                                 {"delivery_id": d["delivery_id"]},
                                 {"$set": {"status": "dead",
                                           "attempts": attempts,
                                           "dead_at": now}})
                dead += 1
                await _metric_inc("dead")
            else:
                await update_one(DELIVERIES,
                                 {"delivery_id": d["delivery_id"]},
                                 {"$set": {"attempts": attempts,
                                           "last_attempt_at": now}})
    return {"sub_id": sub_id, "delivered": delivered, "dead": dead,
            "pending_remaining": len(pending) - delivered - dead}


async def delivery_status(actor: dict, sub_id: Optional[str] = None,
                          limit: int = 100) -> dict:
    org_id = actor.get("org_id") or "default"
    if sub_id:
        sub = await find_one(SUBSCRIPTIONS, {"sub_id": sub_id})
        if not sub or sub.get("org_id") != org_id:
            raise LookupError("subscription not found")
        q = {"sub_id": sub_id}
    else:
        subs = await find_many(SUBSCRIPTIONS, {"org_id": org_id}, limit=200)
        ids = [s["sub_id"] for s in subs]
        q = {"sub_id": {"$in": ids}} if ids else {"sub_id": "__none__"}
    docs = await find_many(DELIVERIES, q, limit=min(limit, 500))
    by_status: dict[str, int] = {}
    for d in docs:
        by_status[d.get("status") or "?"] = \
            by_status.get(d.get("status") or "?", 0) + 1
    return {"org_id": org_id, "by_status": by_status,
            "deliveries": docs[:limit]}


# ── SSE stream ──────────────────────────────────────────────────────────────

async def stream_events(actor: dict, types: Optional[list[str]] = None,
                        since_ts: Optional[float] = None,
                        since_id: Optional[str] = None,
                        sub_id: Optional[str] = None):
    """Async generator yielding SSE frames.

    On connect: replays missed events since the cursor (bounded batch),
    then tails the durable log every ``STREAM_POLL_INTERVAL`` seconds
    with heartbeats.  ``Last-Event-ID`` reconnect → pass its value as
    ``since_id`` with matching ``since_ts``.
    """
    # Mark subscription live if provided.
    if sub_id:
        try:
            await update_one(SUBSCRIPTIONS, {"sub_id": sub_id},
                             {"$set": {"last_seen_at": time.time()}})
        except Exception:
            pass

    last_ts = since_ts
    last_id = since_id or ""
    last_beat = time.time()

    # Initial catch-up replay (bounded).
    cursor_ts, cursor_id = since_ts, since_id
    while True:
        page = await poll_events(actor, cursor_ts, cursor_id, types,
                                 limit=MAX_STREAM_BATCH)
        if not page["events"]:
            break
        for e in page["events"]:
            yield _sse_frame(e)
        cur = page["next_cursor"]
        cursor_ts, cursor_id = cur["ts"], cur["event_id"]
        last_ts, last_id = cursor_ts, cursor_id
        if not page["has_more"]:
            break
        if len(page["events"]) >= MAX_STREAM_BATCH:
            continue
        break

    # Live tail.
    while True:
        await asyncio.sleep(STREAM_POLL_INTERVAL)
        now = time.time()
        page = await poll_events(actor, last_ts, last_id, types,
                                 limit=MAX_STREAM_BATCH)
        for e in page["events"]:
            yield _sse_frame(e)
        if page["next_cursor"]:
            last_ts = page["next_cursor"]["ts"]
            last_id = page["next_cursor"]["event_id"]
        if now - last_beat >= STREAM_HEARTBEAT:
            yield ": heartbeat\n\n"
            last_beat = now


def _sse_frame(event: dict) -> str:
    data = json.dumps({
        "event_id": event.get("event_id"), "type": event.get("type"),
        "subject_id": event.get("subject_id"), "ts": event.get("ts"),
        "org_id": event.get("org_id"), "source": event.get("source"),
        "payload": event.get("payload"),
    }, default=str)
    return (f"id: {event.get('event_id')}\n"
            f"event: {event.get('type')}\n"
            f"data: {data}\n\n")
