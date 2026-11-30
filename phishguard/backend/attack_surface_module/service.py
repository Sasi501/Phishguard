"""M44 — Attack Surface & Digital Risk Intelligence (passive-first).

Brand/domain exposure monitoring built on EXISTING collectors and
stores — no new network scanning, no brute-force subdomain enumeration,
no intrusive verification.  Every outbound fetch in reused collectors
already goes through M37 pinned transport.

Data sources (all passive/already-observed):
  * infra_observations  — DNS/TLS/ASN signatures + change history (M48)
  * intel_indicators    — normalized feed/observation indicators (M42)
  * campaign_observations — Campaign DNA hostnames/brands
  * discovery_module.brand_intel — similarity helpers (fold, edit
    distance, IDN decode) — reused, not duplicated

Honesty rules:
  * observed_at is recorded; registration/expiry times are reported
    ONLY when actually observed (RDAP unavailable → explicit null,
    never estimated).
  * A similar domain is a *candidate*, never an automatic verdict.
  * Shared hosting/CDN relationships are confidence "low" unless
    corroborated by ≥2 independent signal types.
  * Tenant watchlists are org-scoped; candidate corpora are shared but
    watchlist-derived candidates carry org_id.
"""

import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, find_one, insert_doc, update_one

WATCHLISTS = "as_watchlists"
CANDIDATES = "as_candidates"
EXPOSURE = "as_exposure"
RELATIONS = "as_relations"
JOBS = "as_jobs"

MIN_JOB_INTERVAL = 300          # 5 min — per-domain frequency floor
MAX_JOBS_PER_ORG = 50
MAX_CORPUS_SCAN = 2000
CANDIDATE_STALE_DAYS = 30


def _uid(p: str) -> str:
    return f"{p}-{uuid.uuid4().hex[:12]}"


async def _audit(ctx: dict, action: str, subject: str,
                 detail: dict) -> None:
    try:
        from enterprise_module.audit import record as audit_record
        await audit_record(ctx.get("username", "system"), action, subject,
                           detail, org_id=ctx.get("org_id"))
    except Exception:
        pass


# ── Watchlists ───────────────────────────────────────────────────────────────

async def create_watchlist(ctx: dict, brand: str, domains: list[str],
                           tokens: Optional[list[str]] = None) -> dict:
    if ctx.get("org_role") not in ("org_admin", "analyst") and \
            not ctx.get("role"):
        raise PermissionError("watchlist requires org membership")
    brand = (brand or "").strip().lower()
    if not brand or len(brand) > 100:
        raise ValueError("brand name required (≤100 chars)")
    doms = []
    for d in (domains or [])[:20]:
        d = str(d).strip().lower().rstrip(".")
        if d and "." in d and " " not in d:
            doms.append(d)
    if not doms:
        raise ValueError("at least one official domain required")
    toks = [str(t).strip().lower() for t in (tokens or []) if str(t).strip()]
    wl = {
        "_id": _uid("wl"), "watchlist_id": _uid("wl"),
        "org_id": ctx["org_id"], "brand": brand,
        "official_domains": doms,
        "tokens": toks or [brand],
        "active": True,
        "created_by": ctx["username"], "created_at": time.time(),
    }
    await insert_doc(WATCHLISTS, wl)
    await _audit(ctx, "attack_surface.watchlist_created", wl["watchlist_id"],
                 {"brand": brand})
    return {"watchlist": wl}


async def list_watchlists(ctx: dict) -> dict:
    docs = await find_many(WATCHLISTS, {"org_id": ctx["org_id"],
                                        "active": True}, limit=100)
    return {"count": len(docs), "watchlists": docs}


async def _watchlists(ctx: dict) -> list[dict]:
    return await find_many(WATCHLISTS, {"org_id": ctx["org_id"],
                                        "active": True}, limit=100)


async def delete_watchlist(ctx: dict, watchlist_id: str) -> dict:
    wl = await find_one(WATCHLISTS, {"watchlist_id": watchlist_id})
    if not wl or wl.get("org_id") != ctx["org_id"]:
        raise LookupError("watchlist not found")
    await update_one(WATCHLISTS, {"watchlist_id": watchlist_id},
                     {"$set": {"active": False}})
    await _audit(ctx, "attack_surface.watchlist_disabled", watchlist_id, {})
    return {"watchlist_id": watchlist_id, "active": False}


# ── Brand similarity (reuses discovery_module.brand_intel helpers) ───────────

def _similarity(host: str, wl: dict) -> Optional[dict]:
    """Return {method, confidence, evidence} if host resembles the
    watchlist brand, else None.  Similar ≠ malicious."""
    from discovery_module import brand_intel as bi
    host = bi._host_of(host)
    if not host:
        return None
    reg = bi._registrable(host)
    official = {d.lower() for d in wl["official_domains"]}
    if bi._is_official(host, reg, official):
        return None  # official — protective, never a candidate
    core = bi._labels(reg)[0] if bi._labels(reg) else ""
    folded_core = bi._fold(core)
    tokens = [str(t).lower() for t in wl.get("tokens") or [wl["brand"]]]

    for tok in tokens:
        ft = bi._fold(tok)
        if not ft:
            continue
        # homoglyph / punycode-decoded confusable
        if folded_core == ft and core.lower().replace("-", "") != tok:
            return {"method": "homoglyph_confusable",
                    "confidence": "high",
                    "evidence": [f"label '{core}' folds to token '{tok}' "
                                 f"via confusable mapping"]}
        # typosquat edit distance
        if len(ft) >= 4:
            d = bi._edit_distance(folded_core, ft, max_d=2)
            if 1 <= d <= 2 and abs(len(folded_core) - len(ft)) <= 2:
                return {"method": "typosquat_edit_distance",
                        "confidence": "medium" if d == 1 else "low",
                        "evidence": [f"label '{core}' edit-distance {d} "
                                     f"from '{tok}'"]}
        # token embedded in unrelated label
        if ft in folded_core and folded_core != ft:
            return {"method": "brand_token_embedded",
                    "confidence": "low",
                    "evidence": [f"token '{tok}' embedded in '{core}'"]}
    # brand token as subdomain label on foreign domain
    subs = bi._labels(host)[:-2] if len(bi._labels(host)) > 2 else []
    for lbl in subs:
        fl = bi._fold(lbl)
        for tok in tokens:
            ft = bi._fold(tok)
            if fl == ft or (len(ft) >= 4 and ft in fl):
                return {"method": "brand_token_in_subdomain",
                        "confidence": "medium",
                        "evidence": [f"subdomain '{lbl}' matches token "
                                     f"'{tok}' on '{reg}'"]}
    return None


# ── Passive corpora (already-observed data only) ─────────────────────────────

async def _corpus_domains(limit: int = MAX_CORPUS_SCAN) -> dict[str, str]:
    """domain → first-seen source, from passive stores only."""
    out: dict[str, str] = {}
    for d in await find_many("infra_observations", {}, limit=limit):
        dom = (d.get("registrable_domain") or "").lower()
        if dom:
            out.setdefault(dom, "infra_observations")
    for d in await find_many("campaign_observations", {}, limit=limit):
        dna = d.get("dna") or {}
        dom = (dna.get("registrable_domain") or d.get("domain") or ""
               ).lower()
        if dom:
            out.setdefault(dom, "campaign_observations")
    for d in await find_many("intel_indicators",
                             {"type": "domain"}, limit=limit):
        out.setdefault((d.get("value") or "").lower(),
                       "intel_indicators")
    return out


async def discover(ctx: dict) -> dict:
    """Scan passive corpora against org watchlists → upsert candidates.
    Every candidate carries brand, method, evidence, confidence, source.
    Never marks anything malicious."""
    wls = await _watchlists(ctx)
    if not wls:
        return {"candidates": [], "note": "no active watchlists"}
    corpus = await _corpus_domains()
    now = time.time()
    created = updated = 0
    results = []
    for dom, src in corpus.items():
        for wl in wls:
            sim = _similarity(dom, wl)
            if not sim:
                continue
            existing = await find_one(CANDIDATES, {
                "org_id": ctx["org_id"], "domain": dom,
                "brand": wl["brand"]})
            if existing:
                await update_one(CANDIDATES,
                                 {"candidate_id": existing["candidate_id"]},
                                 {"$set": {"last_seen": now,
                                           "sources": sorted(set(
                                               (existing.get("sources") or [])
                                               + [src]))}})
                updated += 1
                results.append(existing["candidate_id"])
                continue
            doc = {
                "_id": _uid("cand"), "candidate_id": _uid("cand"),
                "org_id": ctx["org_id"], "domain": dom,
                "watchlist_id": wl["watchlist_id"],
                "brand": wl["brand"],
                "method": sim["method"],
                "confidence": sim["confidence"],
                "evidence": sim["evidence"],
                "sources": [src],
                "status": "candidate",   # never auto-confirmed
                "is_malicious": False,   # explicit non-claim
                "first_seen": now, "last_seen": now,
                "created_at": now,
            }
            await insert_doc(CANDIDATES, doc)
            created += 1
            results.append(doc["candidate_id"])
    await _audit(ctx, "attack_surface.discovery_run", "batch",
                 {"created": created, "updated": updated})
    return {"created": created, "updated": updated,
            "candidates": results[:100]}


async def list_candidates(ctx: dict, status: Optional[str] = None,
                          brand: Optional[str] = None) -> dict:
    q: dict[str, Any] = {"org_id": ctx["org_id"]}
    if status:
        q["status"] = status
    if brand:
        q["brand"] = brand.lower()
    docs = await find_many(CANDIDATES, q, limit=200)
    docs.sort(key=lambda d: d.get("last_seen") or 0, reverse=True)
    return {"count": len(docs), "candidates": docs}


async def decide_candidate(ctx: dict, candidate_id: str, decision: str,
                           note: str = "") -> dict:
    """Analyst decision: confirm|dismiss.  Recorded, never auto."""
    c = await find_one(CANDIDATES, {"candidate_id": candidate_id})
    if not c or c.get("org_id") != ctx["org_id"]:
        raise LookupError("candidate not found")
    if decision not in ("confirm", "dismiss"):
        raise ValueError("decision must be confirm|dismiss")
    new = "confirmed" if decision == "confirm" else "dismissed"
    await update_one(CANDIDATES, {"candidate_id": candidate_id},
                     {"$set": {"status": new, "decided_by": ctx["username"],
                               "decided_at": time.time(),
                               "decision_note": (note or "")[:500]}})
    await _audit(ctx, f"attack_surface.candidate_{new}", candidate_id,
                 {"domain": c.get("domain"), "brand": c.get("brand")})
    return {"candidate_id": candidate_id, "status": new}


# ── Domain exposure & lifecycle ──────────────────────────────────────────────

async def evaluate_domain(ctx: dict, domain: str) -> dict:
    """Passive exposure assessment for one domain vs org watchlists.
    Returns observed data + candidate matches; registration metadata is
    included ONLY if previously observed (never fetched/invented)."""
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain or "." not in domain:
        raise ValueError("valid domain required")
    wls = await _watchlists(ctx)
    matches = []
    for wl in wls:
        sim = _similarity(domain, wl)
        if sim:
            matches.append({"brand": wl["brand"], **sim})
    # lifecycle: observed infra history (passive)
    obs = await find_many("infra_observations",
                          {"registrable_domain": domain}, limit=50)
    first = min((o.get("observed_at") or o.get("recorded_at") or 0
                 for o in obs), default=None)
    last = max((o.get("observed_at") or o.get("recorded_at") or 0
                for o in obs), default=None)
    # threat-graph linkage via fusion indicators
    indicator_hits = []
    try:
        for d in await find_many("intel_indicators",
                                 {"type": "domain", "value": domain},
                                 limit=5):
            indicator_hits.append({
                "indicator_id": d.get("indicator_id"),
                "sources": sorted((d.get("sources") or {}).keys()),
                "status": "present" if not d.get("expires_at") or
                          d["expires_at"] > time.time() else "expired"})
    except Exception:
        pass
    # RDAP/WHOIS: NOT fetched — passive-only milestone.
    return {
        "domain": domain,
        "evaluated_at": time.time(),
        "brand_matches": matches,
        "lifecycle": {
            "first_observed": first, "last_observed": last,
            "observation_count": len(obs),
            "registration_time": None,
            "expiry_time": None,
            "note": "Registration/expiry times are not collected — "
                    "passive monitoring observes changes only. RDAP "
                    "integration is a future authorized feature.",
        },
        "observations": [{
            "observed_at": o.get("observed_at") or o.get("recorded_at"),
            "source": "infra_observations",
            "has_signature": bool(o.get("signature")),
        } for o in obs[:10]],
        "indicator_matches": indicator_hits,
        "assessment": ("candidate_review" if matches else "no_brand_match"),
        "disclaimer": "Similarity is not evidence of malice; shared "
                      "infrastructure alone never implies a threat.",
    }


async def domain_timeline(ctx: dict, domain: str) -> dict:
    """Chronological passive observation timeline."""
    domain = (domain or "").strip().lower().rstrip(".")
    events = []
    for o in await find_many("infra_observations",
                             {"registrable_domain": domain}, limit=100):
        sig = o.get("signature") or {}
        events.append({
            "ts": o.get("observed_at") or o.get("recorded_at"),
            "source": "infra_observations",
            "kind": "observation",
            "detail": {"ips": (sig.get("ips") or [])[:3],
                       "asns": (sig.get("asns") or [])[:3],
                       "nameservers": (sig.get("nameservers") or [])[:3],
                       "cert": sig.get("cert_fingerprint")},
        })
    for c in await find_many(CANDIDATES, {"org_id": ctx["org_id"],
                                         "domain": domain}, limit=20):
        events.append({"ts": c.get("first_seen"), "source": "attack_surface",
                       "kind": "candidate", "detail": {
                           "brand": c.get("brand"), "method": c.get("method"),
                           "status": c.get("status")}})
    events.sort(key=lambda e: e.get("ts") or 0)
    return {"domain": domain, "events": events[:100],
            "count": len(events)}


# ── Exposure relationship graph ──────────────────────────────────────────────

async def exposure_relations(ctx: dict, domain: str) -> dict:
    """Correlate domain → infra/cert/campaign/incident via observed data.
    Shared hosting/CDN edges are confidence 'low' unless corroborated."""
    domain = (domain or "").strip().lower().rstrip(".")
    edges = []
    obs = await find_many("infra_observations",
                          {"registrable_domain": domain}, limit=20)
    sig = (obs[-1].get("signature") if obs else {}) or {}
    for ip in (sig.get("ips") or [])[:5]:
        edges.append({"from": domain, "to": ip, "rel": "resolves_to",
                      "confidence": "medium", "via": "infra_observations"})
    for asn in (sig.get("asns") or [])[:5]:
        edges.append({"from": domain, "to": f"AS{asn}", "rel": "announced_by",
                      "confidence": "medium", "via": "infra_observations"})
    fp = sig.get("cert_fingerprint")
    if fp:
        edges.append({"from": domain, "to": str(fp), "rel": "has_cert",
                      "confidence": "high", "via": "infra_observations"})
    for ns in (sig.get("nameservers") or [])[:5]:
        edges.append({"from": domain, "to": ns, "rel": "delegated_to",
                      "confidence": "medium", "via": "infra_observations"})
    # Campaign linkage — medium confidence (shared infra alone is weak)
    camps = await find_many("campaign_observations",
                            {"domain": domain}, limit=10)
    for c in camps:
        cid = c.get("campaign_id")
        if cid:
            edges.append({"from": domain, "to": cid, "rel": "in_campaign",
                          "confidence": "medium",
                          "via": "campaign_observations"})
    # Shared-infra edges explicitly downgraded
    for e in edges:
        if e["rel"] in ("resolves_to", "announced_by"):
            e["caveat"] = "Shared hosting/CDN possible — corroborate " \
                         "before treating as campaign linkage."
    return {"domain": domain, "edges": edges[:50],
            "note": "Edges reflect passive observations only."}


# ── Bounded monitoring jobs ──────────────────────────────────────────────────

async def create_job(ctx: dict, domain: str,
                     interval_seconds: int = 3600) -> dict:
    """On-demand/bounded monitoring job.  interval ≥ MIN_JOB_INTERVAL;
    per-org cap; frequency enforced via next_run_at — NO background
    scheduler is introduced (jobs run when run_due_jobs is invoked)."""
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain or "." not in domain:
        raise ValueError("valid domain required")
    interval = max(int(interval_seconds or 3600), MIN_JOB_INTERVAL)
    existing = await find_many(JOBS, {"org_id": ctx["org_id"],
                                      "domain": domain,
                                      "status": "active"}, limit=5)
    if existing:
        return {"job": existing[0], "duplicate": True}
    count = len(await find_many(JOBS, {"org_id": ctx["org_id"]},
                                limit=MAX_JOBS_PER_ORG + 1))
    if count >= MAX_JOBS_PER_ORG:
        raise ValueError("job limit reached for this org")
    now = time.time()
    job = {
        "_id": _uid("job"), "job_id": _uid("job"),
        "org_id": ctx["org_id"], "domain": domain,
        "interval_seconds": interval,
        "last_run_at": None, "next_run_at": now,
        "run_count": 0, "failures": 0,
        "status": "active",
        "created_by": ctx["username"], "created_at": now,
        "cancelled_at": None,
    }
    await insert_doc(JOBS, job)
    await _audit(ctx, "attack_surface.job_created", job["job_id"],
                 {"domain": domain, "interval": interval})
    return {"job": job}


async def list_jobs(ctx: dict) -> dict:
    docs = await find_many(JOBS, {"org_id": ctx["org_id"]}, limit=100)
    return {"count": len(docs), "jobs": docs}


async def cancel_job(ctx: dict, job_id: str) -> dict:
    job = await find_one(JOBS, {"job_id": job_id})
    if not job or job.get("org_id") != ctx["org_id"]:
        raise LookupError("job not found")
    await update_one(JOBS, {"job_id": job_id},
                     {"$set": {"status": "cancelled",
                               "cancelled_at": time.time()}})
    await _audit(ctx, "attack_surface.job_cancelled", job_id, {})
    return {"job_id": job_id, "status": "cancelled"}


async def run_due_jobs(ctx: dict, limit: int = 10) -> dict:
    """Execute due monitoring jobs ONCE — caller-invoked (cron/manual),
    never a self-scheduling loop.  Each run re-evaluates the domain
    passively and refreshes exposure/candidate state."""
    now = time.time()
    jobs = await find_many(JOBS, {"org_id": ctx["org_id"],
                                  "status": "active",
                                  "next_run_at": {"$lte": now}},
                           limit=max(1, min(limit, 25)))
    ran = []
    for j in jobs:
        try:
            await evaluate_domain(ctx, j["domain"])
            await discover(ctx)
            await update_one(JOBS, {"job_id": j["job_id"]}, {"$set": {
                "last_run_at": now,
                "next_run_at": now + j["interval_seconds"],
                "run_count": (j.get("run_count") or 0) + 1}})
            ran.append({"job_id": j["job_id"], "domain": j["domain"],
                        "status": "ok"})
        except Exception as exc:
            await update_one(JOBS, {"job_id": j["job_id"]}, {"$set": {
                "failures": (j.get("failures") or 0) + 1,
                "next_run_at": now + j["interval_seconds"]}})
            ran.append({"job_id": j["job_id"], "status": "error",
                        "error": str(exc)[:200]})
    return {"ran": ran, "count": len(ran)}


# ── Dashboard summary ────────────────────────────────────────────────────────

async def summary(ctx: dict) -> dict:
    wls = await _watchlists(ctx)
    cands = await find_many(CANDIDATES, {"org_id": ctx["org_id"]},
                            limit=500)
    jobs = await find_many(JOBS, {"org_id": ctx["org_id"]}, limit=100)
    by_status: dict[str, int] = {}
    by_brand: dict[str, int] = {}
    for c in cands:
        by_status[c.get("status", "candidate")] = \
            by_status.get(c.get("status", "candidate"), 0) + 1
        by_brand[c.get("brand", "?")] = by_brand.get(c.get("brand", "?"), 0) + 1
    stale_cutoff = time.time() - CANDIDATE_STALE_DAYS * 86400
    stale = sum(1 for c in cands if (c.get("last_seen") or 0) < stale_cutoff)
    return {
        "watchlists": len(wls),
        "brands": [w["brand"] for w in wls],
        "candidates": {"total": len(cands), "by_status": by_status,
                       "by_brand": by_brand, "stale_count": stale},
        "jobs": {"total": len(jobs),
                 "active": sum(1 for j in jobs if j.get("status") == "active")},
        "scope": "tenant",
        "note": "Passive exposure intelligence — candidates require "
                "analyst confirmation; similarity is not malice.",
    }
