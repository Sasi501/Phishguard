"""API key management (M33).

Keys are shown to the caller exactly once at creation/rotation; only a
SHA-256 hash (with a per-key random salt) is stored.  Revocation is
immediate; rotation = revoke + issue.  Keys carry org scope and a scope
list enforced by integration endpoints.
"""

import hashlib
import hmac
import secrets
import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, find_one, insert_doc, update_one
from .audit import record as audit_record

KEYS = "api_keys"
KEY_PREFIX = "pgk_"
SCOPES = ("incidents:read", "events:export", "integrations:manage",
          "webhooks:manage")


def _uid() -> str:
    return f"key-{uuid.uuid4().hex[:12]}"


def _hash_key(raw: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{raw}".encode()).hexdigest()


def _new_key() -> tuple[str, str, str]:
    """Return (raw_key, salt, key_hash).  Raw is never persisted."""
    raw = KEY_PREFIX + secrets.token_urlsafe(32)
    salt = secrets.token_hex(16)
    return raw, salt, _hash_key(raw, salt)


def _public(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if k not in ("key_hash", "salt")}


async def create_key(ctx: dict, name: str, scopes: list[str],
                     expires_days: Optional[int] = None) -> dict:
    name = (name or "").strip()
    if not name:
        raise ValueError("key name is required")
    scopes = [s for s in (scopes or []) if s in SCOPES]
    if not scopes:
        raise ValueError(f"scopes must be a non-empty subset of {SCOPES}")
    raw, salt, kh = _new_key()
    now = time.time()
    doc = {
        "_id": _uid(), "key_id": _uid(), "org_id": ctx["org_id"],
        "name": name, "key_prefix": raw[:12], "key_hash": kh, "salt": salt,
        "scopes": scopes, "created_by": ctx["username"],
        "created_at": now,
        "expires_at": (now + expires_days * 86400) if expires_days else None,
        "revoked_at": None, "last_used_at": None,
    }
    await insert_doc(KEYS, doc)
    await audit_record(ctx["username"], "api_key.created", doc["key_id"],
                       {"name": name, "scopes": scopes,
                        "org_id": ctx["org_id"]}, org_id=ctx["org_id"])
    return {"key": _public(doc), "api_key": raw,
            "warning": "Store this key now — it is shown only once."}


async def list_keys(ctx: dict) -> dict:
    docs = await find_many(KEYS, {"org_id": ctx["org_id"]}, limit=200)
    return {"count": len(docs), "keys": [_public(d) for d in docs]}


async def revoke_key(ctx: dict, key_id: str) -> dict:
    doc = await find_one(KEYS, {"key_id": key_id})
    if not doc or doc.get("org_id") != ctx["org_id"]:
        raise LookupError("key not found")
    if doc.get("revoked_at"):
        return {"key_id": key_id, "revoked": True, "already": True}
    await update_one(KEYS, {"key_id": key_id},
                     {"$set": {"revoked_at": time.time()}})
    await audit_record(ctx["username"], "api_key.revoked", key_id,
                       {"name": doc.get("name")}, org_id=ctx["org_id"])
    return {"key_id": key_id, "revoked": True}


async def rotate_key(ctx: dict, key_id: str) -> dict:
    """Revoke the old key and issue a new one with identical scopes/name."""
    doc = await find_one(KEYS, {"key_id": key_id})
    if not doc or doc.get("org_id") != ctx["org_id"]:
        raise LookupError("key not found")
    await revoke_key(ctx, key_id)
    result = await create_key(ctx, doc.get("name") or "rotated",
                              doc.get("scopes") or [],
                              expires_days=None)
    await audit_record(ctx["username"], "api_key.rotated", key_id,
                       {"new_key_id": result["key"]["key_id"]},
                       org_id=ctx["org_id"])
    return {"revoked_key_id": key_id, "new_key": result["key"],
            "api_key": result["api_key"], "warning": result["warning"]}


async def resolve_key(raw: str) -> Optional[dict]:
    """Authenticate a raw API key → context dict or None.

    Constant-time hash comparison per candidate is impractical across the
    keyspace, so lookup is by unique prefix then verified by hash compare.
    """
    if not raw or not raw.startswith(KEY_PREFIX):
        return None
    prefix = raw[:12]
    candidates = await find_many(KEYS, {"key_prefix": prefix}, limit=10)
    for doc in candidates:
        if doc.get("revoked_at"):
            continue
        exp = doc.get("expires_at")
        if exp and exp < time.time():
            continue
        if hmac.compare_digest(_hash_key(raw, doc["salt"]), doc["key_hash"]):
            # best-effort last_used update (fire-and-forget)
            try:
                await update_one(KEYS, {"key_id": doc["key_id"]},
                                 {"$set": {"last_used_at": time.time()}})
            except Exception:
                pass
            return {
                "kind": "api_key",
                "key_id": doc["key_id"],
                "username": f"apikey:{doc['key_id']}",
                "org_id": doc["org_id"],
                "org_role": "service",
                "scopes": doc.get("scopes") or [],
            }
    return None


def has_scope(ctx: dict, scope: str) -> bool:
    return scope in (ctx.get("scopes") or [])
