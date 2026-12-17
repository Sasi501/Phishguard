"""
PhishGuard Aegis — Phase II shared persistence helper.

Provides a thin async key/value + collection layer used by the Phase II
modules (Campaign DNA, Behaviour Change, Predictive Intelligence, Forensics)
plus the SOC, enterprise, investigation and intelligence modules.

Persistence model (M38)
-----------------------
* ``PHASE2_PERSISTENCE_MODE=auto`` (default, dev/test): when MongoDB is
  reachable documents persist in the ``phishguard`` database.  When it is
  unavailable the module falls back to process-local memory **and every
  fallback is counted and reported** — memory writes are never presented as
  durable persistence.
* ``PHASE2_PERSISTENCE_MODE=strict`` (production): any persistence operation
  that cannot reach MongoDB raises :class:`db.PersistenceUnavailable` —
  fail closed, no silent memory writes.

Honesty guarantees
------------------
* Write helpers return ``{"backend": ..., "durable": bool}`` so callers can
  distinguish durable MongoDB writes from temporary in-memory ones.
* ``DuplicateKeyError`` is NEVER swallowed into the memory fallback — a
  uniqueness violation is a data-integrity signal, not a connectivity issue.
* Memory state is process-local and is never replayed into MongoDB on
  recovery (no silent merge of stale state).  ``memory_writes`` in the store
  health reports unflushed fallback volume until restart.
"""

import logging
import time
from typing import Any, Optional

logger = logging.getLogger("phishguard.phase2_store")

# ── In-memory fallback stores ────────────────────────────────────────────────
_MEM: dict[str, dict[str, dict]] = {}

# Health counters — how much traffic is running on the fallback backend.
_memory_writes = 0
_memory_reads = 0
_last_backend = "uninitialized"   # "mongodb" | "memory" | "unavailable"


def _mem_collection(name: str) -> dict[str, dict]:
    return _MEM.setdefault(name, {})


async def _mongo_collection(name: str):
    """Return a Motor collection, or None when MongoDB is unavailable."""
    global _last_backend
    try:
        from db import get_db, persistence_mode, PersistenceUnavailable
        db = get_db()
        if db is not None:
            _last_backend = "mongodb"
            return getattr(db, name)
    except Exception as exc:
        logger.debug("Mongo unavailable for collection %s: %s", name, exc)
    _last_backend = "memory"
    return None


def _strict_mode() -> bool:
    try:
        from db import persistence_mode
        return persistence_mode() == "strict"
    except Exception:
        return False


# Synchronous memory-backend implementations.
def _mem_insert(collection, doc, key="_id"):
    coll = _mem_collection(collection)
    kid = doc.get(key)
    if kid is None:
        kid = f"{int(time.time() * 1000)}"
        doc = dict(doc)
        doc[key] = kid
    coll[str(kid)] = doc
    return None


def _dig_all(doc, path):
    """Collect candidate values for a (possibly dotted) field path.

    Traverses dicts and lists; returns a flat list of leaf values so that
    array fields (e.g. ``signature.ips``) get contains-semantics.
    """
    parts = path.split(".")
    current = [doc]
    for part in parts:
        nxt = []
        for node in current:
            if isinstance(node, dict):
                if part in node:
                    nxt.append(node[part])
            elif isinstance(node, list):
                for item in node:
                    if isinstance(item, dict) and part in item:
                        nxt.append(item[part])
        current = nxt
        if not current:
            break
    # Flatten one level of lists for contains-semantics.
    out = []
    for v in current:
        if isinstance(v, list):
            out.extend(v)
        else:
            out.append(v)
    return out


def _val_match(cond, candidates):
    """Match a single field condition against candidate values."""
    import re as _re
    if isinstance(cond, dict):
        # Operator form: {"$gte": x}, {"$in": [...]}, {"$regex": "..."} …
        for op, operand in cond.items():
            if op == "$options":
                continue
            if op == "$exists":
                ok = bool(candidates) if operand else not candidates
                if not ok:
                    return False
                continue
            if not candidates:
                return False
            if op == "$eq":
                good = any(c == operand or c == str(operand) for c in candidates)
            elif op == "$ne":
                good = all(c != operand for c in candidates)
            elif op == "$in":
                ops = set(operand if isinstance(operand, list) else [operand])
                good = any(c in ops or str(c) in {str(o) for o in ops}
                           for c in candidates)
            elif op == "$nin":
                ops = set(operand if isinstance(operand, list) else [operand])
                good = all(c not in ops for c in candidates)
            elif op == "$regex":
                flags = _re.I if cond.get("$options", "").lower() == "i" else 0
                rx = _re.compile(str(operand), flags)
                good = any(isinstance(c, str) and rx.search(c)
                           for c in candidates)
            elif op in ("$gte", "$gt", "$lte", "$lt"):
                def _cmp(c):
                    try:
                        return float(c)
                    except (TypeError, ValueError):
                        try:
                            return float(str(c))
                        except (TypeError, ValueError):
                            return None
                good = False
                for c in candidates:
                    cv = _cmp(c)
                    ov = _cmp(operand)
                    if cv is None or ov is None:
                        continue
                    if op == "$gte" and cv >= ov: good = True
                    elif op == "$gt" and cv > ov: good = True
                    elif op == "$lte" and cv <= ov: good = True
                    elif op == "$lt" and cv < ov: good = True
            else:
                return False  # unknown operator — fail closed
            if not good:
                return False
        return True
    # Scalar condition — equality or array-contains.
    return any(c == cond or (isinstance(cond, str) and c == cond)
               for c in candidates)


def _mem_match(doc, query):
    """Memory-backend matcher with dotted paths, operators and $or.

    Parity subset of Mongo semantics — sufficient for hunt queries and
    keeps tests honest without a live database.
    """
    for key, cond in query.items():
        if key == "$or":
            if not any(_mem_match(doc, sub) for sub in (cond or [])):
                return False
            continue
        if key == "$and":
            if not all(_mem_match(doc, sub) for sub in (cond or [])):
                return False
            continue
        candidates = _dig_all(doc, key)
        if not _val_match(cond, candidates):
            return False
    return True


def _mem_find_one(collection, query):
    for doc in _mem_collection(collection).values():
        if _mem_match(doc, query):
            return doc
    return None


def _mem_sort_value(doc: dict, field: str):
    candidates = _dig_all(doc, field)
    value = candidates[0] if candidates else None
    if value is None:
        return (0, 0, "")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return (1, 0, value)
    return (2, 0, str(value))


def _mem_find_many(collection, query, limit=100, sort=None):
    out = [doc for doc in _mem_collection(collection).values()
           if _mem_match(doc, query)]
    for field, direction in reversed(sort or []):
        out.sort(key=lambda d, f=field: _mem_sort_value(d, f),
                 reverse=(direction or 1) < 0)
    return out[:limit]


def _mem_update_one(collection, query, update):
    coll = _mem_collection(collection)
    target = None
    for doc in coll.values():
        if all(doc.get(k) == v for k, v in query.items()):
            target = doc
            break
    if target is None:
        target = dict(query)
        coll[str(target.get("_id", int(time.time() * 1000)))] = target
    for op, fields in update.items():
        if op == "$set":
            target.update(fields)
        elif op == "$inc":
            for k, v in fields.items():
                target[k] = target.get(k, 0) + v
        elif op == "$push":
            for k, v in fields.items():
                target.setdefault(k, []).append(v)
        elif op == "$addToSet":
            for k, v in fields.items():
                vals = target.setdefault(k, [])
                if isinstance(v, dict) and "$each" in v:
                    for item in v["$each"]:
                        if item not in vals:
                            vals.append(item)
                elif v not in vals:
                    vals.append(v)
    return None


def _mem_delete_many(collection, query):
    coll = _mem_collection(collection)
    keys = [k for k, doc in coll.items()
            if all(doc.get(f) == v for f, v in query.items())]
    for k in keys:
        del coll[k]
    return len(keys)


def _is_duplicate_error(exc: Exception) -> bool:
    try:
        from pymongo.errors import DuplicateKeyError
        return isinstance(exc, DuplicateKeyError)
    except Exception:
        return type(exc).__name__ == "DuplicateKeyError"


def _write_result(backend: str, durable: bool) -> dict:
    return {"backend": backend, "durable": durable}


# ── Generic helpers ───────────────────────────────────────────────────────────

async def insert_doc(collection: str, doc: dict, key: str = "_id") -> dict:
    """Insert a document.

    Returns ``{"backend": "mongodb"|"memory", "durable": bool}``.
    Raises ``PersistenceUnavailable`` in strict mode when MongoDB cannot be
    reached; propagates ``DuplicateKeyError`` in all modes.
    """
    global _memory_writes, _last_backend
    coll = await _mongo_collection(collection)
    if coll is not None:
        try:
            await coll.insert_one(dict(doc))
            return _write_result("mongodb", True)
        except Exception as exc:
            if _is_duplicate_error(exc):
                raise  # uniqueness violation — never degrade to memory
            logger.warning("Mongo insert_one.%s failed: %s", collection, exc)
            if _strict_mode():
                from db import PersistenceUnavailable
                raise PersistenceUnavailable(
                    f"MongoDB write to {collection} failed") from exc
            _last_backend = "memory"
    if _strict_mode():
        from db import PersistenceUnavailable
        raise PersistenceUnavailable(
            f"MongoDB unavailable — refusing memory write to {collection}")
    _memory_writes += 1
    _mem_insert(collection, doc, key)
    return _write_result("memory", False)


async def find_one(collection: str, query: dict) -> Optional[dict]:
    global _memory_reads, _last_backend
    coll = await _mongo_collection(collection)
    if coll is not None:
        try:
            return await coll.find_one(query)
        except Exception as exc:
            logger.warning("Mongo find_one.%s failed: %s", collection, exc)
            if _strict_mode():
                from db import PersistenceUnavailable
                raise PersistenceUnavailable(
                    f"MongoDB read from {collection} failed") from exc
            _last_backend = "memory"
    _memory_reads += 1
    if _strict_mode():
        from db import PersistenceUnavailable
        raise PersistenceUnavailable(
            f"MongoDB unavailable — refusing memory read from {collection}")
    return _mem_find_one(collection, query)


async def find_many(collection: str, query: dict, limit: int = 100,
                    sort: Optional[list[tuple[str, int]]] = None) -> list[dict]:
    global _memory_reads, _last_backend
    coll = await _mongo_collection(collection)
    if coll is not None:
        try:
            cursor = coll.find(query)
            if sort:
                cursor = cursor.sort(sort)
            cursor = cursor.limit(limit)
            return await cursor.to_list(length=limit)
        except Exception as exc:
            logger.warning("Mongo find.%s failed: %s", collection, exc)
            if _strict_mode():
                from db import PersistenceUnavailable
                raise PersistenceUnavailable(
                    f"MongoDB read from {collection} failed") from exc
            _last_backend = "memory"
    _memory_reads += 1
    if _strict_mode():
        from db import PersistenceUnavailable
        raise PersistenceUnavailable(
            f"MongoDB unavailable — refusing memory read from {collection}")
    return _mem_find_many(collection, query, limit, sort=sort)


async def update_one(collection: str, query: dict, update: dict) -> dict:
    """Apply a Mongo-style update ($set/$inc/$push) or memory equivalent.

    Returns ``{"backend": ..., "durable": bool, "matched": bool|None}``.
    """
    global _memory_writes, _last_backend
    coll = await _mongo_collection(collection)
    if coll is not None:
        try:
            res = await coll.update_one(query, update, upsert=True)
            return _write_result("mongodb", True) | {
                "matched": res.matched_count}
        except Exception as exc:
            if _is_duplicate_error(exc):
                raise
            logger.warning("Mongo update_one.%s failed: %s", collection, exc)
            if _strict_mode():
                from db import PersistenceUnavailable
                raise PersistenceUnavailable(
                    f"MongoDB write to {collection} failed") from exc
            _last_backend = "memory"
    if _strict_mode():
        from db import PersistenceUnavailable
        raise PersistenceUnavailable(
            f"MongoDB unavailable — refusing memory write to {collection}")
    _memory_writes += 1
    _mem_update_one(collection, query, update)
    return _write_result("memory", False) | {"matched": None}


async def delete_many(collection: str, query: dict) -> int:
    global _memory_writes, _last_backend
    coll = await _mongo_collection(collection)
    if coll is not None:
        try:
            res = await coll.delete_many(query)
            return res.deleted_count
        except Exception as exc:
            logger.warning("Mongo delete_many.%s failed: %s", collection, exc)
            if _strict_mode():
                from db import PersistenceUnavailable
                raise PersistenceUnavailable(
                    f"MongoDB write to {collection} failed") from exc
            _last_backend = "memory"
    if _strict_mode():
        from db import PersistenceUnavailable
        raise PersistenceUnavailable(
            f"MongoDB unavailable — refusing memory delete on {collection}")
    _memory_writes += 1
    return _mem_delete_many(collection, query)


# ── Health / introspection ───────────────────────────────────────────────────

def current_backend() -> str:
    """Synchronous backend hint for response headers (no I/O)."""
    return _last_backend


def memory_stats() -> dict:
    """Fallback volume — unflushed memory writes since process start."""
    return {"memory_writes": _memory_writes, "memory_reads": _memory_reads}


async def store_health() -> dict:
    """Combined persistence health: db connectivity + fallback counters."""
    try:
        from db import persistence_state, persistence_mode
        state = await persistence_state()
    except Exception:
        state = {"state": "unavailable", "mode": "auto", "reachable": False}
    degraded = state.get("state") != "connected"
    return {
        **state,
        "store_backend": _last_backend,
        "memory_writes": _memory_writes,
        "memory_reads": _memory_reads,
        # True while any fallback traffic has occurred since startup —
        # memory state is process-local and is never merged back into Mongo.
        "memory_fallback_active": _memory_writes > 0 or degraded,
    }


def reset_memory() -> None:
    """Clear in-memory stores and counters (tests)."""
    global _memory_writes, _memory_reads, _last_backend
    _MEM.clear()
    _memory_writes = 0
    _memory_reads = 0
    _last_backend = "uninitialized"
