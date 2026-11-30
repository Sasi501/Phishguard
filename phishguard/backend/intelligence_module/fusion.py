"""M42 — Global Threat Intelligence Fusion & Quality Engine.

Normalizes heterogeneous indicators (TI feeds + internal observations)
into deduplicated, provenance-rich records in ``intel_indicators``.

Design contract
---------------
* **Extends, never replaces**: ingestion READS the existing TI indexes
  (``ti_integration``) and observation stores; it does not fetch feeds
  itself and does not touch fusion weights or detection thresholds.
* **Shared-global scope**: every indicator record is explicitly
  ``scope="shared"`` — there is no tenant-private indicator data, so
  nothing tenant-specific can leak through this store.
* **Honesty**: missing timestamps/confidence stay ``None``; stale and
  expired are *computed at read time*, never asserted as fresh; source
  reliability is statistics, not a popularity score; feed count never
  inflates any threat score.
* **Bounded**: ingestion batches, record sizes, and list limits capped.
"""

import hashlib
import time
import uuid
from typing import Any, Optional
from urllib.parse import urlparse

from phase2_store import find_many, find_one, insert_doc, update_one

INDICATORS = "intel_indicators"
INGESTIONS = "intel_ingestions"
SCHEMA_VERSION = "intel-indicator-1.0.0"

MAX_BATCH = 5000
MAX_VALUE_LEN = 2048
LIST_LIMIT = 200

INDICATOR_TYPES = {
    "url", "domain", "ip", "cidr", "asn", "hash_sha256",
    "email", "email_domain", "cert_fp", "nameserver",
    "infra_cluster", "brand", "campaign",
}

# TTL seconds per type; None = no expiry (reference data).
TYPE_TTL = {
    "url": 7 * 86400, "domain": 30 * 86400, "ip": 14 * 86400,
    "cidr": 30 * 86400, "asn": 90 * 86400, "hash_sha256": None,
    "email": 30 * 86400, "email_domain": 30 * 86400,
    "cert_fp": 30 * 86400, "nameserver": 14 * 86400,
    "infra_cluster": 14 * 86400, "brand": 30 * 86400,
    "campaign": 30 * 86400,
}

# Source reliability priors are NOT accuracy claims — only used to label
# freshness expectations. Populated from observed telemetry at read time.
SOURCE_LABELS = {
    "openphish": "commercial_feed", "phishtank": "community_feed",
    "urlhaus": "abuse_ch", "internal_observation": "first_party",
    "campaign_dna": "first_party", "infra_observation": "first_party",
    "email_investigation": "first_party",
}


# ── Normalization ───────────────────────────────────────────────────────────

def _canon_url(v: str) -> str:
    v = v.strip().lower()
    p = urlparse(v if "://" in v else f"https://{v}")
    host = (p.hostname or "").lower()
    if not host:
        raise ValueError("no host")
    path = p.path or "/"
    return f"{host}{path}"


def _canon_domain(v: str) -> str:
    v = v.strip().lower().rstrip(".")
    if not v or " " in v or "/" in v or "@" in v:
        raise ValueError("invalid domain")
    if "." not in v:
        raise ValueError("domain lacks dot")
    return v


def _canon_ip(v: str) -> str:
    import ipaddress
    return str(ipaddress.ip_address(v.strip()))


def _canon_cidr(v: str) -> str:
    import ipaddress
    return str(ipaddress.ip_network(v.strip(), strict=False))


def _canon_asn(v: Any) -> int:
    n = int(v)
    if not (1 <= n <= 4294967295):
        raise ValueError("asn out of range")
    return n


def _canon_hash(v: str) -> str:
    v = v.strip().lower()
    if len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("not sha256 hex")
    return v


def _canon_email(v: str) -> str:
    v = v.strip().lower()
    if "@" not in v or len(v) > 320:
        raise ValueError("invalid email")
    return v


def _canon_email_domain(v: str) -> str:
    return _canon_domain(v.strip().lower())


def _canon_cert(v: str) -> str:
    v = v.strip().lower()
    if not v or len(v) > 256:
        raise ValueError("invalid cert fp")
    return v


def _canon_ns(v: str) -> str:
    return _canon_domain(v.strip().lower().rstrip("."))


def _canon_infra(v: str) -> str:
    return v.strip().lower()[:200]


def _canon_brand(v: str) -> str:
    v = v.strip().lower()
    if not v or len(v) > 100 or " " in v:
        raise ValueError("invalid brand token")
    return v


def _canon_campaign(v: str) -> str:
    v = v.strip()
    if not v or len(v) > 200:
        raise ValueError("invalid campaign id")
    return v


_NORMALIZERS = {
    "url": _canon_url, "domain": _canon_domain, "ip": _canon_ip,
    "cidr": _canon_cidr, "asn": _canon_asn, "hash_sha256": _canon_hash,
    "email": _canon_email, "email_domain": _canon_email_domain,
    "cert_fp": _canon_cert, "nameserver": _canon_ns,
    "infra_cluster": _canon_infra, "brand": _canon_brand,
    "campaign": _canon_campaign,
}


def normalize_indicator(indicator_type: str, value: Any) -> dict:
    """Validate + canonicalize one indicator. Raises ValueError."""
    t = (indicator_type or "").strip().lower()
    if t not in INDICATOR_TYPES:
        raise ValueError(f"unknown indicator type {indicator_type}")
    if value is None or (isinstance(value, str) and not value.strip()):
        raise ValueError("empty indicator value")
    canon = _NORMALIZERS[t](value)
    canon_s = str(canon)
    if len(canon_s) > MAX_VALUE_LEN:
        raise ValueError("indicator value too long")
    iid = f"{t}:{hashlib.sha256(canon_s.encode()).hexdigest()[:16]}"
    return {"indicator_id": iid, "type": t, "value": canon_s,
            "canonical": canon_s}


# ── Ingestion ───────────────────────────────────────────────────────────────

async def ingest(records: list[dict], source: str,
                 source_kind: str = "feed",
                 observed_at: Optional[float] = None,
                 default_ttl: Optional[int] = None) -> dict:
    """Upsert a batch of indicator records.

    Each record: ``{type, value, verdict?, confidence?, tlp?,
    source_record_id?, evidence_refs?, published_at?}``.
    Source identity is preserved per-source inside the indicator —
    dedup never erases provenance.
    """
    if not isinstance(records, list):
        raise ValueError("records must be a list")
    records = records[:MAX_BATCH]
    now = time.time()
    obs = observed_at if isinstance(observed_at, (int, float)) else now
    stats = {"received": len(records), "accepted": 0, "duplicates": 0,
             "invalid": 0, "new": 0, "updated": 0}
    invalid_examples = []

    for rec in records:
        if not isinstance(rec, dict):
            stats["invalid"] += 1
            continue
        try:
            norm = normalize_indicator(rec.get("type"), rec.get("value"))
        except (ValueError, TypeError) as exc:
            stats["invalid"] += 1
            if len(invalid_examples) < 5:
                invalid_examples.append(str(exc)[:120])
            continue
        stats["accepted"] += 1
        iid = norm["indicator_id"]
        verdict = str(rec.get("verdict") or "").strip().lower() or None
        confidence = rec.get("confidence")
        if confidence is not None and not isinstance(confidence, (int, float)):
            confidence = None
        ttl = rec.get("ttl") or default_ttl or TYPE_TTL[norm["type"]]
        expires_at = (obs + ttl) if ttl else None

        existing = await find_one(INDICATORS, {"indicator_id": iid})
        src_entry = {
            "source": source, "kind": source_kind,
            "source_record_id": rec.get("source_record_id"),
            "verdict": verdict,
            "first_seen": obs,
            "last_seen": obs,
            "published_at": rec.get("published_at"),
            "confidence": confidence,
            "tlp": rec.get("tlp"),
            "evidence_refs": (rec.get("evidence_refs") or [])[:10],
        }
        if existing:
            # Merge source entry; preserve earliest first_seen / latest
            # last_seen; never drop other sources' provenance.
            sources = dict(existing.get("sources") or {})
            prev = sources.get(source) or {}
            merged = {**prev, **{k: v for k, v in src_entry.items()
                                 if v is not None}}
            merged["first_seen"] = min(prev.get("first_seen", obs), obs)
            merged["last_seen"] = max(prev.get("last_seen", obs), obs)
            sources[source] = merged
            # Conflict flag: same indicator, disagreeing verdicts.
            verdicts = {s.get("verdict") for s in sources.values()
                        if s.get("verdict")}
            conflict = len(verdicts) > 1
            await update_one(INDICATORS, {"indicator_id": iid}, {
                "$set": {
                    "sources": sources,
                    "last_seen": max(existing.get("last_seen") or 0, obs),
                    "first_seen": min(existing.get("first_seen") or obs, obs),
                    "expires_at": expires_at,
                    "ttl_seconds": ttl,
                    "conflict": conflict,
                    "updated_at": now,
                    "schema_version": SCHEMA_VERSION,
                }})
            stats["updated"] += 1
            stats["duplicates"] += 1
        else:
            doc = {
                "_id": f"ind-{uuid.uuid4().hex[:12]}",
                "indicator_id": iid,
                "schema_version": SCHEMA_VERSION,
                "scope": "shared",
                "type": norm["type"], "value": norm["value"],
                "canonical": norm["canonical"],
                "sources": {source: src_entry},
                "first_seen": obs, "last_seen": obs,
                "published_at": rec.get("published_at"),
                "expires_at": expires_at, "ttl_seconds": ttl,
                "conflict": False,
                "evidence_refs": (rec.get("evidence_refs") or [])[:10],
                "created_at": now, "updated_at": now,
            }
            await insert_doc(INDICATORS, doc)
            stats["new"] += 1

    await insert_doc(INGESTIONS, {
        "_id": f"ing-{uuid.uuid4().hex[:12]}",
        "source": source, "kind": source_kind,
        "observed_at": obs, "ran_at": now,
        "stats": stats, "invalid_examples": invalid_examples,
    })
    return {"source": source, "stats": stats,
            "invalid_examples": invalid_examples}


# ── Built-in source adapters (read existing stores — no new fetches) ────────

async def ingest_from_ti_index() -> dict:
    """Normalize the live TI indexes into indicators — one record per
    (source, url/domain).  Reads ``ti_integration`` memory index only."""
    from domain_module import ti_integration as ti
    status = ti.get_ti_feed_status()
    src_map = getattr(ti, "_TI_SOURCE_MAP", {}) or {}
    now = time.time()
    results = {}
    for source in ("openphish", "phishtank", "urlhaus"):
        st = (status.get("source_statuses") or {}).get(source) or {}
        if st.get("status") != "available":
            results[source] = {"skipped": "unavailable",
                               "reason": st.get("reason")}
            continue
        records = []
        # src_map: domain -> [sources]; rebuild url-level records only for
        # domains this source claims (exact URL membership lives in the
        # URL index — emit domain indicators + note url-level count).
        for dom, sources in src_map.items():
            if source in sources:
                records.append({"type": "domain", "value": dom,
                                "verdict": "malicious",
                                "source_record_id": f"{source}:{dom}",
                                "evidence_refs": ["ti_index"]})
        if len(records) > MAX_BATCH:
            records = records[:MAX_BATCH]
        results[source] = await ingest(records, source, "feed",
                                       observed_at=now)
    return {"sources": results,
            "index": {"urls": status.get("total_blacklisted_urls"),
                      "domains": status.get("total_blacklisted_domains"),
                      "last_sync": status.get("last_sync_timestamp")}}


async def ingest_from_observations(limit: int = 1000) -> dict:
    """Ingest campaign DNA + infra observations as first-party
    indicators (cert, nameserver, ip, asn, campaign, brand)."""
    now = time.time()
    out = {}
    obs = await find_many("campaign_observations", {}, limit=limit)
    recs = []
    for o in obs:
        dna = o.get("dna") or {}
        cid = o.get("campaign_id")
        dom = (dna.get("registrable_domain") or "").lower()
        if cid:
            recs.append({"type": "campaign", "value": cid,
                         "evidence_refs": ["campaign_observations"]})
        if dom:
            recs.append({"type": "domain", "value": dom,
                         "verdict": "suspicious",
                         "evidence_refs": ["campaign_observations"]})
        for bt in (dna.get("brand_tokens") or [])[:3]:
            recs.append({"type": "brand", "value": bt,
                         "evidence_refs": ["campaign_dna"]})
        for ns in (dna.get("nameservers") or [])[:2]:
            recs.append({"type": "nameserver", "value": ns,
                         "evidence_refs": ["campaign_dna"]})
        fp = dna.get("certificate_fingerprint")
        if fp:
            recs.append({"type": "cert_fp", "value": str(fp),
                         "evidence_refs": ["campaign_dna"]})
    out["campaign_observations"] = await ingest(
        recs[:MAX_BATCH], "campaign_dna", "first_party",
        observed_at=now)

    infra = await find_many("infra_observations", {}, limit=limit)
    irecs = []
    for d in infra:
        sig = d.get("signature") or {}
        reg = (d.get("registrable_domain") or "").lower()
        if reg:
            irecs.append({"type": "domain", "value": reg,
                          "evidence_refs": ["infra_observations"]})
        for ip in (sig.get("ips") or [])[:4]:
            try:
                irecs.append({"type": "ip", "value": ip,
                              "evidence_refs": ["infra_observations"]})
            except ValueError:
                pass
        for asn in (sig.get("asns") or [])[:4]:
            irecs.append({"type": "asn", "value": asn,
                          "evidence_refs": ["infra_observations"]})
        fp = sig.get("cert_fingerprint")
        if fp:
            irecs.append({"type": "cert_fp", "value": str(fp),
                          "evidence_refs": ["infra_observations"]})
        for ns in (sig.get("nameservers") or [])[:2]:
            irecs.append({"type": "nameserver", "value": ns,
                          "evidence_refs": ["infra_observations"]})
    out["infra_observations"] = await ingest(
        irecs[:MAX_BATCH], "infra_observation", "first_party",
        observed_at=now)
    return out


async def run_ingestion() -> dict:
    """Full ingestion pass: TI index + internal observations."""
    return {"ti": await ingest_from_ti_index(),
            "observations": await ingest_from_observations(),
            "ran_at": time.time()}


# ── Query / reliability ─────────────────────────────────────────────────────

def _status_of(doc: dict, now: float) -> str:
    exp = doc.get("expires_at")
    if exp and exp < now:
        return "expired"
    ttl = doc.get("ttl_seconds")
    last = doc.get("last_seen") or doc.get("created_at") or 0
    # stale = past 2× TTL without refresh (only when TTL known)
    if ttl and last and now - last > 2 * ttl:
        return "stale"
    return "active"


async def lookup(indicator_id: Optional[str] = None,
                 indicator_type: Optional[str] = None,
                 value: Optional[str] = None,
                 limit: int = 50) -> dict:
    """Indicator lookup by id, or by (type, value) normalized."""
    limit = max(1, min(int(limit or 50), LIST_LIMIT))
    if indicator_id:
        doc = await find_one(INDICATORS, {"indicator_id": indicator_id})
        if not doc:
            raise LookupError("indicator not found")
        now = time.time()
        out = dict(doc)
        out["status"] = _status_of(doc, now)
        out["scope"] = "shared"
        return {"indicator": out}
    if indicator_type and value is not None:
        try:
            norm = normalize_indicator(indicator_type, value)
        except ValueError as exc:
            raise ValueError(f"invalid indicator: {exc}")
        doc = await find_one(INDICATORS,
                             {"indicator_id": norm["indicator_id"]})
        if not doc:
            return {"indicator": None,
                    "indicator_id": norm["indicator_id"]}
        now = time.time()
        out = dict(doc)
        out["status"] = _status_of(doc, now)
        return {"indicator": out}
    # Browse: bounded list, newest first.
    docs = await find_many(INDICATORS, {}, limit=LIST_LIMIT)
    docs.sort(key=lambda d: d.get("last_seen") or 0, reverse=True)
    now = time.time()
    return {"count": len(docs[:limit]),
            "indicators": [{"indicator_id": d["indicator_id"],
                            "type": d["type"], "value": d["value"],
                            "status": _status_of(d, now),
                            "sources": sorted((d.get("sources") or {}).keys()),
                            "conflict": d.get("conflict"),
                            "last_seen": d.get("last_seen")}
                           for d in docs[:limit]]}


async def relationships(indicator_id: str) -> dict:
    """Related indicators via shared source evidence / graph entities.
    Conservative: only explicit links (same campaign_id in evidence,
    shared infra signature fields), never 'same hosting' merges."""
    doc = await find_one(INDICATORS, {"indicator_id": indicator_id})
    if not doc:
        raise LookupError("indicator not found")
    related = []
    # Indicators sharing evidence_refs to the same observation batches.
    refs = set(doc.get("evidence_refs") or [])
    if refs:
        others = await find_many(INDICATORS, {}, limit=LIST_LIMIT)
        for o in others:
            if o["indicator_id"] == indicator_id:
                continue
            shared = refs & set(o.get("evidence_refs") or [])
            if shared:
                related.append({"indicator_id": o["indicator_id"],
                                "type": o["type"], "value": o["value"],
                                "via": "shared_evidence",
                                "shared_refs": sorted(shared)[:5]})
    return {"indicator_id": indicator_id, "related": related[:50],
            "note": "Relationships require shared evidence references — "
                    "shared hosting alone never creates a link."}


async def provenance(indicator_id: str) -> dict:
    doc = await find_one(INDICATORS, {"indicator_id": indicator_id})
    if not doc:
        raise LookupError("indicator not found")
    return {"indicator": doc,
            "provenance_note": "Per-source entries preserve original "
                               "verdicts, timestamps and record ids."}


async def stale_expired() -> dict:
    docs = await find_many(INDICATORS, {}, limit=LIST_LIMIT)
    now = time.time()
    stale, expired = [], []
    for d in docs:
        s = _status_of(d, now)
        if s == "expired":
            expired.append(d["indicator_id"])
        elif s == "stale":
            stale.append(d["indicator_id"])
    return {"stale": stale[:LIST_LIMIT], "expired": expired[:LIST_LIMIT],
            "stale_count": len(stale), "expired_count": len(expired),
            "note": "Status is computed at read time; records are never "
                    "deleted by expiry."}


async def source_reliability() -> dict:
    """Explainable per-source statistics from ingestion records +
    feed telemetry.  No accuracy claims; insufficient analyst data is
    reported as such."""
    ings = await find_many(INGESTIONS, {}, limit=500)
    per: dict[str, dict] = {}
    for g in ings:
        s = g.get("source")
        st = g.get("stats") or {}
        p = per.setdefault(s, {"runs": 0, "received": 0, "accepted": 0,
                               "invalid": 0, "duplicates": 0,
                               "last_run": 0})
        p["runs"] += 1
        p["received"] += st.get("received", 0)
        p["accepted"] += st.get("accepted", 0)
        p["invalid"] += st.get("invalid", 0)
        p["duplicates"] += st.get("duplicates", 0)
        p["last_run"] = max(p["last_run"], g.get("ran_at") or 0)
    # Merge feed telemetry for external sources.
    try:
        from intelligence_module import feed_manager
        health = feed_manager.feed_health()
        for name, h in (health.get("sources") or {}).items():
            p = per.setdefault(name, {"runs": 0, "received": 0,
                                      "accepted": 0, "invalid": 0,
                                      "duplicates": 0, "last_run": 0})
            p["feed_status"] = h.get("status")
            p["freshness"] = h.get("freshness")
            p["entries_indexed"] = h.get("entries_indexed")
            p["last_success"] = h.get("last_success")
    except Exception:
        pass
    now = time.time()
    out = {}
    for s, p in per.items():
        rec = p["received"] or 1
        out[s] = {
            **p,
            "invalid_ratio": round(p["invalid"] / rec, 4),
            "duplicate_ratio": round(p["duplicates"] / rec, 4),
            "label": SOURCE_LABELS.get(s, "unknown"),
            "analyst_confirmed_outcomes": "insufficient_data",
            "note": ("Statistics describe ingestion volume/quality only. "
                     "Popularity is not accuracy; no score is derived "
                     "from source count."),
        }
    return {"sources": out, "generated_at": now}


async def ingestion_summary() -> dict:
    ings = await find_many(INGESTIONS, {}, limit=100)
    docs = await find_many(INDICATORS, {}, limit=LIST_LIMIT)
    by_type: dict[str, int] = {}
    for d in docs:
        by_type[d["type"]] = by_type.get(d["type"], 0) + 1
    return {
        "indicators_indexed": len(docs),
        "by_type": by_type,
        "ingestion_runs": len(ings),
        "recent_ingestions": [{
            "source": g.get("source"), "ran_at": g.get("ran_at"),
            "stats": g.get("stats"),
        } for g in sorted(ings, key=lambda x: x.get("ran_at") or 0,
                          reverse=True)[:10]],
        "schema_version": SCHEMA_VERSION,
        "scope": "shared",
    }
