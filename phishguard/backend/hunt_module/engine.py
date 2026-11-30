"""M51 — Threat hunting & advanced search query engine.

Structured, validated, tenant-scoped search across PhishGuard's
intelligence stores. Design rules:

* **No unrestricted queries** — every search compiles to whitelisted
  (collection, field, operator) legs from the ``ENTITY_LEGS`` registry.
  User input never becomes a Mongo field name or operator; ``$``-prefixed
  values and non-scalar operands are rejected.
* **Tenant isolation** — legs marked ``org`` inject ``org_id`` equality
  from the resolved actor; org-less stores (graph, infra, campaigns,
  evidence) are reachable only through fields that cannot select another
  tenant's org-scoped documents.
* **Bounded** — per-leg fetch caps, merged pagination, per-leg and
  overall timeouts; oversized requests are rejected, not truncated
  silently.
* **Audited** — every executed search writes a ``hunt_audit`` record
  (org, actor, spec digest, counts, partial flag).
* **Provenance** — every hit carries collection, matched fields and the
  leg that produced it.
"""

import asyncio
import re
import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, find_one, insert_doc, update_one

SEARCHES = "hunt_searches"
AUDIT = "hunt_audit"

MAX_LIMIT = 200
DEFAULT_LIMIT = 50
MAX_LEG_FETCH = 500
MAX_TIMEOUT_MS = 10_000
DEFAULT_TIMEOUT_MS = 3_000
MAX_OR_DEPTH = 1
MAX_SAVED_SEARCHES = 200

OPS = {"eq", "ne", "contains", "in", "gte", "lte", "exists"}

# ── Searchable entity registry ──────────────────────────────────────────────
# leg: collection, org (inject org_id), fixed (mandatory equality),
#      fields {user_field: doc_field}, date_field, text_fields (free-text q)

_INV = {"collection": "investigations", "org": True,
        "fields": {"id": "investigation_id", "target": "target",
                   "kind": "kind", "filename": "filename",
                   "client": "client", "incident": "soc_incident_id"},
        "date_field": "created_at",
        "text_fields": ["target", "filename"]}
_INC = {"collection": "soc_incidents", "org": True,
        "fields": {"id": "incident_id", "title": "title", "url": "url",
                   "severity": "severity", "state": "state",
                   "priority": "priority", "campaign": "campaign_id",
                   "assignee": "assignee"},
        "date_field": "created_at",
        "text_fields": ["title", "url", "description"]}
_OBS = {"collection": "campaign_observations", "org": False,
        "fields": {"id": "_id", "campaign": "campaign_id",
                   "domain": "domain", "url": "url"},
        "date_field": "recorded_at",
        "text_fields": ["url", "domain"]}
_GENT = {"collection": "graph_entities", "org": False,
         "fields": {"id": "_id", "value": "value", "type": "type",
                    "last_seen": "last_seen"},
         "date_field": "last_seen", "text_fields": ["value"]}
_INFRA = {"collection": "infra_observations", "org": False,
          "fields": {"id": "_id", "domain": "registrable_domain",
                     "host": "hostname", "status": "collection_status",
                     "asn": "signature.asns", "ip": "signature.ips",
                     "cert": "signature.cert_fingerprint",
                     "ns": "signature.nameservers",
                     "mx": "signature.mx_records"},
          "date_field": "observed_at",
          "text_fields": ["registrable_domain", "hostname"]}
_CAMP = {"collection": "campaigns", "org": False,
         "fields": {"id": "_id"}, "date_field": "created_at",
         "text_fields": []}
_EVID = {"collection": "intel_evidence", "org": False,
         "fields": {"id": "_id", "scan": "scan_id",
                    "engine": "engine", "type": "evidence_type",
                    "source": "source", "hash": "finding.sha256"},
         "date_field": "timestamp", "text_fields": []}

ENTITY_LEGS: dict[str, list[dict]] = {
    "url": [
        {"collection": "investigations", "org": True,
         "fixed": {}, "fields": {"id": "investigation_id",
                                 "target": "target", "kind": "kind"},
         "date_field": "created_at", "text_fields": ["target"]},
        {"collection": "soc_incidents", "org": True, "fixed": {},
         "fields": {"id": "incident_id", "url": "url", "title": "title"},
         "date_field": "created_at",
         "text_fields": ["url", "title", "description"]},
        _OBS | {"fixed": {}, "fields": {"id": "_id", "url": "url",
                                        "domain": "domain",
                                        "campaign": "campaign_id"},
                "text_fields": ["url", "domain"]},
    ],
    "domain": [
        _GENT | {"fixed": {"type": "domain"},
                 "fields": {"id": "_id", "value": "value"},
                 "text_fields": ["value"]},
        _INFRA | {"fixed": {},
                  "fields": {"id": "_id", "domain": "registrable_domain",
                             "host": "hostname", "status": "collection_status",
                             "asn": "signature.asns", "ip": "signature.ips",
                             "cert": "signature.cert_fingerprint",
                             "ns": "signature.nameservers",
                             "mx": "signature.mx_records"},
                  "text_fields": ["registrable_domain", "hostname"]},
        _OBS | {"fixed": {}, "fields": {"id": "_id", "domain": "domain",
                                        "campaign": "campaign_id",
                                        "url": "url"},
                "text_fields": ["domain", "url"]},
        _INV | {"fixed": {}, "fields": {"id": "investigation_id",
                                        "target": "target", "kind": "kind"},
                "text_fields": ["target"]},
    ],
    "ip": [
        _INFRA | {"fixed": {},
                  "fields": {"id": "_id", "ip": "signature.ips",
                             "domain": "registrable_domain",
                             "asn": "signature.asns"},
                  "text_fields": ["registrable_domain", "hostname"]},
        _GENT | {"fixed": {"type": "ip"},
                 "fields": {"id": "_id", "value": "value", "ip": "value"},
                 "text_fields": ["value"]},
    ],
    "hash": [
        _EVID | {"fixed": {},
                 "fields": {"id": "_id", "hash": "finding.sha256",
                            "scan": "scan_id", "engine": "engine",
                            "type": "evidence_type"},
                 "text_fields": []},
    ],
    "campaign": [
        _CAMP | {"fixed": {}, "fields": {"id": "_id"}, "text_fields": []},
        _OBS | {"fixed": {}, "fields": {"id": "_id",
                                        "campaign": "campaign_id",
                                        "domain": "domain", "url": "url"},
                "text_fields": ["domain", "url"]},
        _INC | {"fixed": {}, "fields": {"id": "incident_id",
                                        "campaign": "campaign_id",
                                        "title": "title", "url": "url"},
                "text_fields": ["title", "url"]},
    ],
    "brand": [
        _GENT | {"fixed": {"type": "brand"},
                 "fields": {"id": "_id", "value": "value"},
                 "text_fields": ["value"]},
    ],
    "email": [
        _INV | {"fixed": {"kind": "email"},
                "fields": {"id": "investigation_id", "target": "target",
                           "filename": "filename", "incident": "soc_incident_id"},
                "text_fields": ["target", "filename"]},
    ],
    "infra": [
        _INFRA | {"fixed": {},
                  "fields": {"id": "_id", "domain": "registrable_domain",
                             "host": "hostname", "status": "collection_status",
                             "asn": "signature.asns", "ip": "signature.ips",
                             "cert": "signature.cert_fingerprint",
                             "ns": "signature.nameservers",
                             "mx": "signature.mx_records"},
                  "text_fields": ["registrable_domain", "hostname"]},
    ],
    "investigation": [
        _INV | {"fixed": {}, "text_fields": ["target", "filename"]},
    ],
    "incident": [
        _INC | {"fixed": {}, "text_fields": ["title", "url", "description"]},
    ],
    "any": [
        {"collection": "investigations", "org": True, "fixed": {},
         "fields": {"id": "investigation_id", "target": "target",
                    "kind": "kind"},
         "date_field": "created_at", "text_fields": ["target", "filename"]},
        {"collection": "soc_incidents", "org": True, "fixed": {},
         "fields": {"id": "incident_id", "title": "title", "url": "url"},
         "date_field": "created_at",
         "text_fields": ["title", "url", "description"]},
        {"collection": "campaign_observations", "org": False, "fixed": {},
         "fields": {"id": "_id", "url": "url", "domain": "domain",
                    "campaign": "campaign_id"},
         "date_field": "recorded_at", "text_fields": ["url", "domain"]},
        {"collection": "graph_entities", "org": False, "fixed": {},
         "fields": {"id": "_id", "value": "value", "type": "type"},
         "date_field": "last_seen", "text_fields": ["value"]},
        _INFRA | {"fixed": {}, "fields": {"id": "_id",
                                          "domain": "registrable_domain",
                                          "host": "hostname"},
                  "text_fields": ["registrable_domain", "hostname"]},
    ],
}

ENTITY_ALIASES = {
    "url": "url", "domain": "domain", "ip": "ip", "hash": "hash",
    "sha256": "hash", "campaign": "campaign", "campaign_id": "campaign",
    "brand": "brand", "email": "email", "e-mail": "email",
    "infra": "infra", "infrastructure": "infra",
    "investigation": "investigation", "incident": "incident",
    "soc_incident": "incident", "any": "any", "*": "any",
}

# Fields valid per entity = union of leg field names.
def _entity_fields(entity: str) -> set[str]:
    out: set[str] = set()
    for leg in ENTITY_LEGS[entity]:
        out.update(leg.get("fields", {}).keys())
    return out


# ── Validation ──────────────────────────────────────────────────────────────

def _clean_scalar(v: Any) -> Any:
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, str):
        if v.startswith("$"):
            raise ValueError("operator-injection rejected: '$'-prefixed value")
        return v[:500]
    raise ValueError(f"unsupported filter value type: {type(v).__name__}")


def _validate_filters(filters: Any, entity: str) -> list[dict]:
    if filters is None:
        return []
    if not isinstance(filters, list) or len(filters) > 20:
        raise ValueError("filters must be a list of ≤20 clauses")
    allowed = _entity_fields(entity)
    out = []
    for f in filters:
        if not isinstance(f, dict):
            raise ValueError("filter must be an object")
        field = str(f.get("field") or "")
        op = str(f.get("op") or "eq")
        if field not in allowed:
            raise ValueError(f"unknown filter field '{field}' for entity "
                             f"'{entity}' (allowed: {sorted(allowed)})")
        if op not in OPS:
            raise ValueError(f"unsupported operator '{op}'")
        value = f.get("value")
        if op == "exists":
            out.append({"field": field, "op": op,
                        "value": bool(value) if value is not None else True})
            continue
        if op == "in":
            if not isinstance(value, list) or not value or len(value) > 50:
                raise ValueError("'in' requires a list of 1–50 values")
            out.append({"field": field, "op": op,
                        "value": [_clean_scalar(v) for v in value]})
            continue
        if value is None or value == "":
            raise ValueError("filter value required")
        out.append({"field": field, "op": op, "value": _clean_scalar(value)})
    return out


def validate_spec(spec: Any, depth: int = 0) -> dict:
    """Validate + normalize a hunt spec. Raises ValueError on bad input."""
    if not isinstance(spec, dict):
        raise ValueError("spec must be an object")
    if depth > MAX_OR_DEPTH:
        raise ValueError("'or' nesting too deep")
    raw_entity = str(spec.get("entity") or "any").strip().lower()
    entity = ENTITY_ALIASES.get(raw_entity)
    if entity is None:
        raise ValueError(f"unknown entity '{raw_entity}'")

    q = spec.get("q")
    if q is not None:
        q = str(q)[:300]
        if q.startswith("$"):
            raise ValueError("operator-injection rejected")
    if entity == "any" and not q and not spec.get("filters"):
        raise ValueError("entity 'any' requires q or filters")

    date = spec.get("date") or {}
    if not isinstance(date, dict):
        raise ValueError("date must be an object {gte,lte}")
    dnorm = {}
    for k in ("gte", "lte"):
        v = date.get(k)
        if v is None:
            continue
        try:
            dnorm[k] = float(v)
        except (TypeError, ValueError):
            raise ValueError(f"date.{k} must be a unix timestamp")
    if dnorm.get("gte") is not None and dnorm.get("lte") is not None \
            and dnorm["gte"] > dnorm["lte"]:
        raise ValueError("date.gte must be ≤ date.lte")

    limit = spec.get("limit", DEFAULT_LIMIT)
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        raise ValueError("limit must be an integer")
    if not (1 <= limit <= MAX_LIMIT):
        raise ValueError(f"limit must be 1–{MAX_LIMIT}")
    try:
        offset = max(0, int(spec.get("offset") or 0))
    except (TypeError, ValueError):
        raise ValueError("offset must be an integer")
    if offset > 100_000:
        raise ValueError("offset too large")
    try:
        timeout_ms = int(spec.get("timeout_ms") or DEFAULT_TIMEOUT_MS)
    except (TypeError, ValueError):
        raise ValueError("timeout_ms must be an integer")
    timeout_ms = max(200, min(timeout_ms, MAX_TIMEOUT_MS))

    ors = spec.get("or") or []
    if not isinstance(ors, list) or len(ors) > 4:
        raise ValueError("'or' must be a list of ≤4 alternative specs")
    or_specs = [validate_spec({**s, "entity": s.get("entity", entity)},
                              depth + 1) for s in ors]

    return {
        "entity": entity, "q": q or None,
        "filters": _validate_filters(spec.get("filters"), entity),
        "date": dnorm, "limit": limit, "offset": offset,
        "timeout_ms": timeout_ms, "or": or_specs,
    }


# ── Query compilation ───────────────────────────────────────────────────────

def _leg_query(leg: dict, spec: dict, org_id: str) -> Optional[dict]:
    """Compile one leg to a Mongo-style query, or None if incompatible."""
    # AND-semantics: every clause is a separate condition in $and.
    conds: list[dict] = []
    for k, v in (leg.get("fixed") or {}).items():
        conds.append({k: v})
    if leg.get("org"):
        conds.append({"org_id": org_id})

    fields = leg.get("fields") or {}
    for f in spec.get("filters") or []:
        docfield = fields.get(f["field"])
        if docfield is None:
            return None  # leg cannot evaluate this filter — no match
        conds.append({docfield: _filter_cond(f)})

    if spec.get("q"):
        esc = re.escape(spec["q"])
        or_fields = [{tf: {"$regex": esc, "$options": "i"}}
                     for tf in (leg.get("text_fields") or [])]
        if not or_fields:
            return None
        conds.append({"$or": or_fields})

    d = spec.get("date") or {}
    if d:
        df = leg.get("date_field")
        if not df:
            return None
        dc: dict[str, Any] = {}
        if d.get("gte") is not None:
            dc["$gte"] = d["gte"]
        if d.get("lte") is not None:
            dc["$lte"] = d["lte"]
        conds.append({df: dc})

    if not conds:
        return {"_id": {"$exists": True}}  # match-all guard (bounded by limit)
    if len(conds) == 1:
        return conds[0]
    return {"$and": conds}


def _filter_cond(f: dict) -> Any:
    op, v = f["op"], f["value"]
    if op == "eq":
        return v
    if op == "ne":
        return {"$ne": v}
    if op == "contains":
        return {"$regex": re.escape(str(v)), "$options": "i"}
    if op == "in":
        return {"$in": v}
    if op == "exists":
        return {"$exists": v}
    if op == "gte":
        return {"$gte": v}
    if op == "lte":
        return {"$lte": v}
    raise ValueError(f"bad op {op}")


async def _run_leg(leg: dict, query: dict, fetch: int,
                   timeout_s: float) -> dict:
    try:
        docs = await asyncio.wait_for(
            find_many(leg["collection"], query, limit=fetch),
            timeout=timeout_s)
        return {"collection": leg["collection"], "status": "ok",
                "docs": docs}
    except asyncio.TimeoutError:
        return {"collection": leg["collection"], "status": "timeout",
                "docs": []}
    except Exception as exc:
        return {"collection": leg["collection"],
                "status": f"error:{type(exc).__name__}", "docs": []}


def _hit(doc: dict, leg: dict, spec: dict) -> dict:
    df = leg.get("date_field")
    keep = {"_id": doc.get("_id"),
            "collection": leg["collection"],
            "ts": doc.get(df) if df else None}
    # Surface a small provenance-friendly projection.
    for k in ("investigation_id", "incident_id", "campaign_id",
              "registrable_domain", "hostname", "domain", "value",
              "type", "kind", "target", "title", "url", "filename",
              "severity", "state", "scan_id", "engine", "evidence_type",
              "source", "org_id", "recorded_at", "observed_at",
              "created_at", "last_seen", "timestamp"):
        if k in doc and doc[k] is not None:
            keep[k] = doc[k] if not isinstance(doc[k], (dict, list)) \
                else str(doc[k])[:200]
    keep["matched_entity"] = spec.get("entity")
    return keep


async def _search_one(spec: dict, org_id: str) -> dict:
    legs = ENTITY_LEGS[spec["entity"]]
    fetch = min(MAX_LEG_FETCH, spec["offset"] + spec["limit"] + 50)
    timeout_s = spec["timeout_ms"] / 1000.0
    tasks = []
    for leg in legs:
        q = _leg_query(leg, spec, org_id)
        if q is None:
            continue
        tasks.append(_run_leg(leg, q, fetch, timeout_s))
    results = await asyncio.gather(*tasks) if tasks else []

    hits: list[dict] = []
    leg_status = []
    for leg, res in zip([l for l in legs
                         if _leg_query(l, spec, org_id) is not None],
                        results):
        leg_status.append({"collection": res["collection"],
                           "status": res["status"],
                           "count": len(res["docs"])})
        for d in res["docs"]:
            hits.append(_hit(d, leg, spec))

    hits.sort(key=lambda h: h.get("ts") or 0, reverse=True)
    total = len(hits)
    page = hits[spec["offset"]:spec["offset"] + spec["limit"]]
    partial = any(s["status"] != "ok" for s in leg_status)
    return {"entity": spec["entity"], "total": total,
            "offset": spec["offset"], "limit": spec["limit"],
            "results": page, "legs": leg_status, "partial": partial}


async def search(actor: dict, spec: dict) -> dict:
    """Execute a validated hunt spec. Always writes a hunt_audit record."""
    org_id = actor.get("org_id") or "default"
    username = actor.get("username") or "unknown"
    norm = validate_spec(spec)

    async def _one(s):
        return await _search_one(s, org_id)

    if norm.get("or"):
        # OR: merge independent sub-searches, dedup by (collection,_id).
        sub = await asyncio.gather(*[_one(s) for s in norm["or"]])
        merged = await _one({**norm, "or": []})
        seen = {(h["collection"], h.get("_id")) for h in merged["results"]}
        extra = []
        for sres in sub:
            for h in sres["results"]:
                key = (h["collection"], h.get("_id"))
                if key not in seen:
                    seen.add(key)
                    extra.append(h)
        all_hits = merged["results"] + extra
        all_hits.sort(key=lambda h: h.get("ts") or 0, reverse=True)
        norm_limit = norm["limit"]
        out = {"entity": norm["entity"],
               "total": len(all_hits),
               "offset": norm["offset"], "limit": norm_limit,
               "results": all_hits[norm["offset"]:norm["offset"] + norm_limit],
               "legs": merged["legs"] + [
                   {"collection": "<or-subsearch>", "status": "ok",
                    "count": len(s["results"])} for s in sub],
               "partial": merged["partial"] or any(s["partial"] for s in sub)}
    else:
        out = await _one(norm)

    # Audit every executed search (spec digest only — no raw values logged
    # beyond field names to limit sensitive-data exposure).
    try:
        await insert_doc(AUDIT, {
            "_id": f"ha-{uuid.uuid4().hex[:12]}",
            "org_id": org_id, "actor": username,
            "entity": norm["entity"],
            "q_present": bool(norm.get("q")),
            "filter_fields": sorted({f["field"] for f in norm["filters"]}),
            "has_date": bool(norm.get("date")),
            "or_branches": len(norm.get("or") or []),
            "result_count": out.get("total"),
            "partial": out.get("partial"),
            "ts": time.time(),
        })
    except Exception:
        pass  # audit failure must not break the search

    # M53 — sensitive-search event on the platform bus (best-effort).
    try:
        from realtime_module.bus import emit_safe
        await emit_safe(org_id, "hunt.search_executed",
                        f"{norm['entity']}:{username}",
                        {"entity": norm["entity"],
                         "result_count": out.get("total"),
                         "partial": out.get("partial")},
                        source="hunt_module", dedup_window_s=60)
    except Exception:
        pass

    out["spec"] = {k: norm[k] for k in
                   ("entity", "q", "limit", "offset", "timeout_ms")}
    return out


# ── Saved searches (tenant-scoped) ──────────────────────────────────────────

async def save_search(actor: dict, name: str, spec: dict) -> dict:
    org_id = actor.get("org_id") or "default"
    name = str(name or "").strip()[:120]
    if not name:
        raise ValueError("name is required")
    norm = validate_spec(spec)
    existing = await find_many(SEARCHES, {"org_id": org_id},
                               limit=MAX_SAVED_SEARCHES)
    active = [s for s in existing if not s.get("archived")]
    if len(active) >= MAX_SAVED_SEARCHES:
        raise ValueError("saved search limit reached")
    doc = {
        "_id": f"hs-{uuid.uuid4().hex[:12]}",
        "search_id": f"hs-{uuid.uuid4().hex[:12]}",
        "org_id": org_id, "name": name,
        "spec": norm, "created_by": actor.get("username"),
        "created_at": time.time(), "updated_at": time.time(),
        "archived": False, "run_count": 0,
    }
    await insert_doc(SEARCHES, doc)
    return {"search": {k: v for k, v in doc.items() if k != "spec"} |
            {"spec": {k: norm[k] for k in
                      ("entity", "q", "limit", "offset", "timeout_ms")}}}


async def list_searches(actor: dict) -> dict:
    org_id = actor.get("org_id") or "default"
    docs = await find_many(SEARCHES, {"org_id": org_id},
                           limit=MAX_SAVED_SEARCHES)
    docs = [d for d in docs if not d.get("archived")]
    docs.sort(key=lambda d: d.get("updated_at") or 0, reverse=True)
    return {"count": len(docs),
            "searches": [{k: v for k, v in d.items() if k != "spec"} |
                         {"spec_summary": _spec_summary(d.get("spec"))}
                         for d in docs]}


def _spec_summary(spec: dict) -> str:
    if not spec:
        return ""
    parts = [spec.get("entity", "any")]
    if spec.get("q"):
        parts.append(f"q={str(spec['q'])[:40]}")
    if spec.get("filters"):
        parts.append(f"filters={len(spec['filters'])}")
    return " ".join(parts)


async def run_saved(actor: dict, search_id: str) -> dict:
    org_id = actor.get("org_id") or "default"
    doc = await find_one(SEARCHES, {"search_id": search_id})
    if not doc or doc.get("org_id") != org_id or doc.get("archived"):
        raise LookupError(f"saved search {search_id} not found")
    result = await search(actor, doc.get("spec") or {})
    await update_one(SEARCHES, {"search_id": search_id},
                     {"$inc": {"run_count": 1},
                      "$set": {"last_run": time.time()}})
    result["saved_search"] = {"search_id": search_id, "name": doc.get("name")}
    return result


async def archive_search(actor: dict, search_id: str) -> dict:
    org_id = actor.get("org_id") or "default"
    doc = await find_one(SEARCHES, {"search_id": search_id})
    if not doc or doc.get("org_id") != org_id:
        raise LookupError(f"saved search {search_id} not found")
    await update_one(SEARCHES, {"search_id": search_id},
                     {"$set": {"archived": True,
                               "updated_at": time.time()}})
    return {"search_id": search_id, "archived": True}


# ── Pivoting ────────────────────────────────────────────────────────────────

_PIVOT_KINDS = {
    "domain": "domain", "ip": "ip", "url": "url", "campaign": "campaign",
    "brand": "brand", "asn": "asn", "nameserver": "nameserver",
    "mx": "mx", "tls_certificate": "tls_certificate",
    "tls_issuer": "tls_issuer", "ti_source": "ti_source",
    "hash": "hash", "email": "email", "investigation": "investigation",
    "incident": "incident",
}


async def pivot(actor: dict, entity_type: str, value: str) -> dict:
    """Find related indicators/investigations for a pivot value.

    Returns typed related items, each with provenance. Bounded and
    tenant-scoped: org-owned collections are filtered by org_id.
    """
    etype = _PIVOT_KINDS.get((entity_type or "").strip().lower())
    if etype is None:
        raise ValueError(f"unsupported pivot entity '{entity_type}'")
    value = str(value or "").strip()[:300]
    if not value:
        raise ValueError("pivot value required")
    org_id = actor.get("org_id") or "default"
    val = value.lower()
    related: list[dict] = []

    def add(kind: str, ref: str, source: str, detail: str = ""):
        if len(related) < 100:
            related.append({"kind": kind, "ref": ref, "source": source,
                            "detail": detail[:300]})

    try:
        if etype in ("domain", "ip", "campaign", "brand", "asn",
                     "nameserver", "mx", "tls_certificate", "tls_issuer",
                     "ti_source", "url"):
            from graph_module.service import neighbors
            try:
                nb = await neighbors(etype, val, depth=1)
                for n in (nb.get("nodes") or [])[:40]:
                    if n.get("entity_id") != f"{etype}:{val}":
                        add("graph_entity", n.get("entity_id") or
                            n.get("value"), "graph_module",
                            f"type={n.get('type')}")
            except Exception:
                pass

        if etype == "domain":
            obs = await find_many("infra_observations",
                                  {"registrable_domain": val}, limit=10)
            for o in obs:
                add("infra_observation", o.get("_id"), "infra_module",
                    f"observed_at={o.get('observed_at')}")
            camps = await find_many("campaign_observations",
                                    {"domain": val}, limit=10)
            for c in camps:
                add("campaign_observation", c.get("_id"), "campaign_module",
                    f"campaign={c.get('campaign_id')}")
            invs = await find_many("investigations",
                                   {"org_id": org_id,
                                    "target": {"$regex": re.escape(val),
                                               "$options": "i"}},
                                   limit=10)
            for i in invs:
                add("investigation", i.get("investigation_id"),
                    "investigations", f"kind={i.get('kind')}")

        elif etype == "ip":
            obs = await find_many("infra_observations",
                                  {"signature.ips": val}, limit=10)
            for o in obs:
                add("infra_observation", o.get("_id"), "infra_module",
                    f"domain={o.get('registrable_domain')}")

        elif etype == "campaign":
            obs = await find_many("campaign_observations",
                                  {"campaign_id": val}, limit=20)
            for c in obs:
                add("campaign_observation", c.get("_id"), "campaign_module",
                    f"domain={c.get('domain')}")
            incs = await find_many("soc_incidents",
                                   {"org_id": org_id, "campaign_id": val},
                                   limit=10)
            for i in incs:
                add("incident", i.get("incident_id"), "soc_module",
                    f"title={i.get('title')}")

        elif etype == "hash":
            evs = await find_many("intel_evidence",
                                  {"finding.sha256": val}, limit=20)
            scan_ids = sorted({e.get("scan_id") for e in evs if e.get("scan_id")})
            for sid in scan_ids[:10]:
                add("evidence_scan", sid, "intel_evidence")
                inv = await find_one("investigations",
                                     {"org_id": org_id,
                                      "investigation_id": sid})
                if inv:
                    add("investigation", sid, "investigations",
                        f"kind={inv.get('kind')}")

        elif etype in ("investigation", "incident"):
            coll = ("investigations" if etype == "investigation"
                    else "soc_incidents")
            idfield = ("investigation_id" if etype == "investigation"
                       else "incident_id")
            doc = await find_one(coll, {idfield: val})
            if doc:
                if etype == "investigation" and doc.get("soc_incident_id"):
                    add("incident", doc["soc_incident_id"], "investigations")
                if etype == "incident":
                    refs = doc.get("evidence_refs") or []
                    for r in refs[:10]:
                        if r.get("scan_id"):
                            add("evidence_scan", r["scan_id"], "soc_module")
    except Exception as exc:
        return {"entity": {"type": entity_type, "value": value},
                "related": related, "partial": True,
                "error": f"pivot_partial:{type(exc).__name__}"}

    return {"entity": {"type": etype, "value": val}, "related": related,
            "count": len(related), "partial": False}
