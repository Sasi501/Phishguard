"""Outbound webhook subscriptions & signed delivery (M33).

Security properties
-------------------
* Subscription URLs are validated with the shared SSRF guard — both at
  subscribe time AND again at every delivery attempt (DNS answers can
  change between the two).
* Payloads are signed ``X-PhishGuard-Signature: sha256=<hmac>`` over
  ``timestamp.body`` plus ``X-PhishGuard-Timestamp`` and a unique
  ``X-PhishGuard-Delivery`` id — receivers can verify authenticity and
  deduplicate retries.
* Delivery is idempotent: ``delivery_id`` is deterministic per
  (org, event, subject) so repeated emissions do not duplicate sends.
* Retries use bounded exponential backoff (default 3 attempts).
* The HTTP transport is injectable for tests; the default uses httpx with a
  hard timeout and never follows redirects off the validated host.
"""

import hashlib
import hmac
import json
import logging
import time
import uuid
from typing import Any, Callable, Optional

from phase2_store import find_many, find_one, insert_doc, update_one
from pymongo.errors import DuplicateKeyError
from domain_module.redirect_unwrapper import validate_url_for_fetch
from domain_module.url_sanitizer import sanitize_url
from intelligence_module.evidence import sanitize_evidence_text

logger = logging.getLogger("phishguard.webhooks")

HOOKS = "webhook_subscriptions"
DELIVERIES = "webhook_deliveries"

MAX_HOOKS_PER_ORG = 25
MAX_RETRIES = 3
BACKOFF_BASE = 1.0          # seconds; attempt n waits BACKOFF_BASE * 4**(n-1)
DELIVERY_TIMEOUT = 5.0
MAX_BODY_BYTES = 64 * 1024

# Injectable transport: (url, headers, body_bytes) -> (status_code, ok)
Transport = Callable[[str, dict, bytes], tuple[int, bool]]


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def _sign(secret: str, timestamp: str, body: bytes) -> str:
    msg = timestamp.encode() + b"." + body
    return "sha256=" + hmac.new(secret.encode(), msg,
                               hashlib.sha256).hexdigest()


def _default_transport(url: str, headers: dict, body: bytes) -> tuple[int, bool]:
    # M37: pinned httpx transport — every delivery re-resolves DNS and connects
    # only to a validated IP; TLS SNI/Host keep the original hostname.
    # trust_env=False prevents env proxy vars from bypassing the pinned pool.
    from netsec.pinning import pinned_httpx_client
    try:
        with pinned_httpx_client(timeout=DELIVERY_TIMEOUT,
                                 follow_redirects=False,
                                 trust_env=False) as client:
            resp = client.post(url, content=body, headers=headers)
        return resp.status_code, 200 <= resp.status_code < 300
    except Exception as exc:
        logger.warning("webhook delivery to %s failed: %s",
                       sanitize_url(url), exc)
        return 0, False


async def subscribe(ctx: dict, url: str, events: list[str],
                    secret: Optional[str] = None) -> dict:
    """Create a webhook subscription.  URL is SSRF-validated immediately."""
    url = (url or "").strip()
    if not url:
        raise ValueError("url is required")
    validate_url_for_fetch(url)   # raises ValueError on unsafe target
    events = [e for e in (events or []) if isinstance(e, str)][:50]
    if not events:
        events = ["incident.*"]
    existing = await find_many(HOOKS, {"org_id": ctx["org_id"]}, limit=500)
    if len([h for h in existing if h.get("active", True)]) >= MAX_HOOKS_PER_ORG:
        raise ValueError("webhook subscription limit reached")
    hook = {
        "_id": _uid("hook"), "hook_id": _uid("hook"),
        "org_id": ctx["org_id"], "url": url, "events": events,
        "secret": secret or uuid.uuid4().hex,
        "created_by": ctx["username"], "created_at": time.time(),
        "active": True,
    }
    await insert_doc(HOOKS, hook)
    return {"hook": {k: v for k, v in hook.items() if k != "secret"},
            "secret": hook["secret"],
            "warning": "Store the signing secret now — it is not returned again."}


async def list_hooks(ctx: dict) -> dict:
    docs = await find_many(HOOKS, {"org_id": ctx["org_id"]}, limit=200)
    return {"count": len(docs),
            "hooks": [{k: v for k, v in d.items() if k != "secret"}
                      for d in docs]}


async def delete_hook(ctx: dict, hook_id: str) -> dict:
    doc = await find_one(HOOKS, {"hook_id": hook_id})
    if not doc or doc.get("org_id") != ctx["org_id"]:
        raise LookupError("hook not found")
    await update_one(HOOKS, {"hook_id": hook_id},
                     {"$set": {"active": False}})
    return {"hook_id": hook_id, "active": False}


def _event_matches(hook_events: list[str], event_type: str) -> bool:
    for pat in hook_events:
        if pat == event_type or (pat.endswith(".*")
                                 and event_type.startswith(pat[:-1])):
            return True
    return False


def _delivery_id(org_id: str, event_type: str, subject_id: str) -> str:
    """Deterministic id → idempotent emission (same event never re-sends)."""
    digest = hashlib.sha256(
        f"{org_id}:{event_type}:{subject_id}".encode()).hexdigest()[:16]
    return f"dlv-{digest}"


async def emit_event(org_id: str, event_type: str, subject_id: str,
                     payload: dict, transport: Optional[Transport] = None) -> dict:
    """Fan out an org event to matching active subscriptions.

    Idempotent: a deterministic delivery_id means re-emission of the same
    (org, event_type, subject) is deduplicated.  Delivery failures never
    raise — they are recorded on the delivery record.
    """
    if not org_id:
        return {"delivered": 0, "skipped": "no_org"}
    hooks = await find_many(HOOKS, {"org_id": org_id}, limit=200)
    hooks = [h for h in hooks if h.get("active", True)
             and _event_matches(h.get("events") or [], event_type)]
    if not hooks:
        return {"delivered": 0, "matched_hooks": 0}

    body = json.dumps({
        "event": event_type, "org_id": org_id, "subject_id": subject_id,
        "occurred_at": time.time(),
        "data": payload,
    }, default=str).encode()[:MAX_BODY_BYTES]

    results = []
    for hook in hooks:
        dlv_id = _delivery_id(org_id, event_type, subject_id)
        existing = await find_one(DELIVERIES,
                                  {"delivery_id": dlv_id,
                                   "hook_id": hook["hook_id"]})
        if existing and existing.get("status") == "delivered":
            results.append({"hook_id": hook["hook_id"], "status": "duplicate"})
            continue

        ts = str(int(time.time()))
        headers = {
            "Content-Type": "application/json",
            "X-PhishGuard-Event": event_type,
            "X-PhishGuard-Timestamp": ts,
            "X-PhishGuard-Delivery": dlv_id,
            "X-PhishGuard-Signature": _sign(hook["secret"], ts, body),
        }
        # Bounded payload retained for redelivery (idempotent retries need it).
        try:
            data_blob = json.dumps(payload, default=str)[:8000]
            stored_data = json.loads(data_blob)
        except Exception:
            stored_data = {"_truncated": True}
        doc = {
            "_id": _uid("dlv"), "delivery_id": dlv_id,
            "hook_id": hook["hook_id"], "org_id": org_id,
            "event": event_type, "subject_id": subject_id,
            "url": hook["url"], "attempts": 0, "status": "pending",
            "data": stored_data,
            "created_at": time.time(),
        }
        try:
            await insert_doc(DELIVERIES, doc)
        except DuplicateKeyError:
            # M38: unique (delivery_id, hook_id) index fired — a concurrent
            # emission already recorded this delivery; do not re-send.
            results.append({"hook_id": hook["hook_id"], "status": "duplicate"})
            continue

        status_code, ok = await _attempt(hook, headers, body,
                                         transport or _default_transport)
        doc["attempts"] = 1
        doc["last_status_code"] = status_code
        doc["status"] = "delivered" if ok else "failed"
        doc["delivered_at" if ok else "failed_at"] = time.time()
        await update_one(DELIVERIES, {"delivery_id": dlv_id,
                                      "hook_id": hook["hook_id"]},
                         {"$set": {k: v for k, v in doc.items()
                                   if k not in ("_id",)}})
        results.append({"hook_id": hook["hook_id"], "status": doc["status"],
                        "status_code": status_code})
    return {"delivered": sum(1 for r in results if r["status"] == "delivered"),
            "results": results}


async def _attempt(hook: dict, headers: dict, body: bytes,
                   transport: Transport) -> tuple[int, bool]:
    """One delivery attempt with SSRF re-validation.  Retries are handled by
    :func:`redeliver` — emit-time failure does not block the caller."""
    try:
        validate_url_for_fetch(hook["url"])   # re-validate: DNS may have changed
    except Exception:
        return 0, False
    try:
        return transport(hook["url"], headers, body)
    except Exception:
        return 0, False


async def redeliver(delivery_id: str, transport: Optional[Transport] = None,
                    max_attempts: int = MAX_RETRIES) -> dict:
    """Bounded-backoff retry of a failed/pending delivery."""
    import asyncio
    docs = await find_many(DELIVERIES, {"delivery_id": delivery_id}, limit=50)
    if not docs:
        raise LookupError("delivery not found")
    outcomes = []
    for doc in docs:
        if doc.get("status") == "delivered":
            outcomes.append({"hook_id": doc["hook_id"], "status": "delivered"})
            continue
        hook = await find_one(HOOKS, {"hook_id": doc["hook_id"]})
        if not hook or not hook.get("active", True):
            outcomes.append({"hook_id": doc["hook_id"], "status": "hook_inactive"})
            continue
        ts = str(int(time.time()))
        body = json.dumps({
            "event": doc["event"], "org_id": doc["org_id"],
            "subject_id": doc["subject_id"], "occurred_at": doc["created_at"],
            "data": doc.get("data") or {},
            "retry": True,
        }, default=str).encode()[:MAX_BODY_BYTES]
        headers = {
            "Content-Type": "application/json",
            "X-PhishGuard-Event": doc["event"],
            "X-PhishGuard-Timestamp": ts,
            "X-PhishGuard-Delivery": doc["delivery_id"],
            "X-PhishGuard-Signature": _sign(hook["secret"], ts, body),
        }
        attempts = int(doc.get("attempts") or 0)
        for i in range(attempts, min(max_attempts, attempts + max_attempts)):
            code, ok = await _attempt(hook, headers, body,
                                      transport or _default_transport)
            attempts += 1
            if ok:
                await update_one(DELIVERIES,
                                 {"delivery_id": delivery_id,
                                  "hook_id": doc["hook_id"]},
                                 {"$set": {"status": "delivered",
                                           "attempts": attempts,
                                           "last_status_code": code,
                                           "delivered_at": time.time()}})
                outcomes.append({"hook_id": doc["hook_id"],
                                 "status": "delivered",
                                 "attempts": attempts})
                break
            await update_one(DELIVERIES,
                             {"delivery_id": delivery_id,
                              "hook_id": doc["hook_id"]},
                             {"$set": {"attempts": attempts,
                                       "last_status_code": code}})
            if i < max_attempts - 1:
                await asyncio.sleep(BACKOFF_BASE * (4 ** i))
        else:
            await update_one(DELIVERIES,
                             {"delivery_id": delivery_id,
                              "hook_id": doc["hook_id"]},
                             {"$set": {"status": "failed",
                                       "attempts": attempts}})
            outcomes.append({"hook_id": doc["hook_id"], "status": "failed",
                             "attempts": attempts})
    return {"delivery_id": delivery_id, "outcomes": outcomes}


async def deliveries_for(org_id: str, limit: int = 100) -> dict:
    docs = await find_many(DELIVERIES, {"org_id": org_id}, limit=limit)
    docs.sort(key=lambda d: d.get("created_at") or 0, reverse=True)
    return {"count": len(docs),
            "deliveries": [{k: v for k, v in d.items() if k != "_id"}
                           for d in docs]}
