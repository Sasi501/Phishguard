"""M54 — Phishing campaign early-warning engine.

Evidence-driven emergence detection over Campaign DNA observations,
infrastructure signatures, campaign records and email investigations.

Design contract
---------------
* **Emerging suspicion ≠ confirmed threat.**  Candidates are labelled
  ``emerging_suspicion`` by construction.  ``confirmed`` is reachable
  only through analyst feedback or an evidence link to an existing
  incident/campaign — never asserted by the detector itself.
* **Multi-source corroboration**: a candidate needs ≥MIN_CLUSTER distinct
  registrable domains sharing an attribute, and its score rewards
  *independent* indicator types (infra + structure + brand + email).
* **Temporal honesty**: growth is measured from ``recorded_at``
  timestamps; the prediction horizon is explicit (``HORIZON_HOURS``)
  and outcomes are tracked, not invented.
* **Bounded**: observation/infra/email scans are capped; cluster
  membership capped; candidate upserts are idempotent by signature.
"""

import hashlib
import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, find_one, insert_doc, update_one

CANDIDATES = "earlywarn_candidates"
FEEDBACK = "earlywarn_feedback"

WINDOW_HOURS = 72          # emergence observation window
MIN_CLUSTER = 3            # distinct domains required per cluster
MAX_OBS = 2000
MAX_INFRA = 1000
MAX_EMAIL_INV = 500
MAX_MEMBER_DOMAINS = 200
MAX_CANDIDATES = 100
HORIZON_HOURS = 168        # 7-day prediction horizon
GROWTH_WINDOW_S = 86400    # 24h growth measurement

# Per-indicator-type base weights (corroboration, not verdict).
INDICATOR_WEIGHTS = {
    "cert_reuse": 0.50, "nameserver_cluster": 0.45, "asn_cluster": 0.25,
    "page_structure": 0.40, "brand_impersonation": 0.35,
    "mx_cluster": 0.20, "url_pattern": 0.25, "email_coordination": 0.20,
    "infra_reuse_ip": 0.30,
}
# Weak infra-only signals (shared hosting/CDN) can NEVER form a candidate
# alone — at least one structural/identity indicator is required.
STRONG_INDICATORS = {"cert_reuse", "nameserver_cluster", "page_structure",
                     "brand_impersonation"}
MIN_CANDIDATE_SCORE = 0.5

STATUS_LABELS = {
    "emerging": "emerging_suspicion",
    "confirmed": "confirmed_by_analyst_or_link",
    "dismissed": "dismissed_by_analyst",
}


# ── Cluster extraction ──────────────────────────────────────────────────────

def _domain_of(dna: dict) -> str:
    return (dna.get("registrable_domain") or "").lower()


def _obs_keys(obs: dict) -> list[tuple[str, str, dict]]:
    """Extract (indicator_type, cluster_key, evidence) tuples from one
    campaign observation's DNA."""
    dna = obs.get("dna") or {}
    dom = _domain_of(dna)
    if not dom:
        return []
    out: list[tuple[str, str, dict]] = []
    cert = dna.get("certificate_fingerprint")
    if cert:
        out.append(("cert_reuse", f"cert:{cert}",
                    {"attribute": "certificate_fingerprint",
                     "value": cert[:24]}))
    ns = dna.get("nameservers")
    if ns:
        out.append(("nameserver_cluster",
                    "ns:" + hashlib.sha256(
                        "|".join(sorted(ns)).encode()).hexdigest()[:16],
                    {"attribute": "nameservers", "count": len(ns)}))
    for asn in (dna.get("asn") or [])[:4]:
        out.append(("asn_cluster", f"asn:{asn}",
                    {"attribute": "asn", "value": asn}))
    for ip in (dna.get("resolved_ips") or [])[:4]:
        out.append(("infra_reuse_ip", f"ip:{ip}",
                    {"attribute": "resolved_ip", "value": ip}))
    mx = dna.get("mx_records")
    if mx:
        out.append(("mx_cluster",
                    "mx:" + hashlib.sha256(
                        "|".join(sorted(mx)).encode()).hexdigest()[:16],
                    {"attribute": "mx_records", "count": len(mx)}))
    ph = dna.get("page_hash")
    if ph:
        out.append(("page_structure", f"page:{ph}",
                    {"attribute": "page_hash", "value": ph}))
    ptoks = dna.get("path_tokens") or []
    if len(ptoks) >= 2:
        sig = hashlib.sha256(
            "|".join(sorted(ptoks)).encode()).hexdigest()[:16]
        out.append(("url_pattern", f"path:{sig}",
                    {"attribute": "path_tokens",
                     "tokens": ptoks[:8]}))
    for bt in (dna.get("brand_tokens") or [])[:6]:
        out.append(("brand_impersonation", f"brand:{bt.lower()}",
                    {"attribute": "brand_token", "value": bt}))
    return out


def _infra_keys(doc: dict) -> list[tuple[str, str, dict]]:
    sig = doc.get("signature") or {}
    reg = (doc.get("registrable_domain") or "").lower()
    if not reg:
        return []
    out = []
    for ns in (sig.get("nameservers") or [])[:1]:
        out.append(("nameserver_cluster", f"ns-single:{ns.lower()}",
                    {"attribute": "nameserver", "value": ns}))
    fp = sig.get("cert_fingerprint")
    if fp:
        out.append(("cert_reuse", f"cert:{fp}",
                    {"attribute": "certificate_fingerprint",
                     "value": str(fp)[:24]}))
    for ip in (sig.get("ips") or [])[:4]:
        out.append(("infra_reuse_ip", f"ip:{ip}",
                    {"attribute": "resolved_ip", "value": ip}))
    for asn in (sig.get("asns") or [])[:4]:
        try:
            out.append(("asn_cluster", f"asn:{int(asn)}",
                        {"attribute": "asn", "value": int(asn)}))
        except (TypeError, ValueError):
            continue
    return out


def _email_keys(doc: dict) -> list[tuple[str, str, dict]]:
    """Coordinated-email indicator: investigations of kind=email clustered
    by sender/target domain tokens."""
    if doc.get("kind") != "email":
        return []
    report = doc.get("report") or {}
    sender = (report.get("sender") or "").lower()
    target = (doc.get("target") or "").lower()
    keys = []
    for label, val in (("sender", sender), ("target", target)):
        if "@" in val:
            dom = val.split("@")[-1].split(">")[0].strip()
            if dom and "." in dom:
                keys.append(("email_coordination", f"emaildom:{dom}",
                             {"attribute": f"{label}_domain",
                              "value": dom[:120]}))
    return keys


def compute_clusters(observations: list[dict],
                     infra_docs: Optional[list[dict]] = None,
                     email_docs: Optional[list[dict]] = None
                     ) -> list[dict]:
    """Group evidence into emergence clusters.  Pure function — the
    caller supplies already time-windowed documents."""
    clusters: dict[tuple[str, str], dict] = {}

    def add(itype: str, key: str, dom: str, ev: dict, ts: float,
            campaign_id: Optional[str] = None):
        ck = (itype, key)
        c = clusters.setdefault(ck, {
            "indicator": itype, "cluster_key": key,
            "domains": {}, "evidence": ev,
            "first_seen": ts, "last_seen": ts,
            "campaign_ids": set(), "sources": set(),
        })
        c["domains"][dom] = c["domains"].get(dom, 0) + 1
        c["first_seen"] = min(c["first_seen"], ts)
        c["last_seen"] = max(c["last_seen"], ts)
        if campaign_id:
            c["campaign_ids"].add(campaign_id)
        c["sources"].add("campaign_observations")

    for obs in observations:
        dom = _domain_of(obs.get("dna") or {})
        ts = obs.get("recorded_at") or 0
        cid = obs.get("campaign_id")
        for itype, key, ev in _obs_keys(obs):
            add(itype, key, dom, ev, ts, cid)

    for doc in infra_docs or []:
        dom = (doc.get("registrable_domain") or "").lower()
        ts = doc.get("observed_at") or 0
        for itype, key, ev in _infra_keys(doc):
            add(itype, key, dom, ev, ts)

    for doc in email_docs or []:
        ts = doc.get("created_at") or 0
        for itype, key, ev in _email_keys(doc):
            # Email clusters key on domains-of-interest, not the
            # investigation's own domain — store under pseudo-domain.
            pseudo = f"email:{doc.get('investigation_id') or doc.get('_id')}"
            add(itype, key, pseudo, ev, ts)

    out = []
    for (itype, key), c in clusters.items():
        distinct = set(c["domains"])
        # Email pseudo-domains: count distinct email targets instead.
        if itype == "email_coordination":
            distinct = {d for d in distinct if d.startswith("email:")}
        if len(distinct) < MIN_CLUSTER:
            continue
        weight = INDICATOR_WEIGHTS.get(itype, 0.2)
        # Size bonus saturates quickly; corroboration comes from
        # *multiple indicator types* on overlapping domain sets.
        size_bonus = min(0.15, 0.03 * (len(distinct) - MIN_CLUSTER))
        out.append({
            "indicator": itype,
            "cluster_key": key,
            "weight": round(weight + size_bonus, 3),
            "domains": sorted(distinct)[:MAX_MEMBER_DOMAINS],
            "domain_count": len(distinct),
            "obs_count": sum(c["domains"].values()),
            "first_seen": c["first_seen"],
            "last_seen": c["last_seen"],
            "evidence": c["evidence"],
            "campaign_ids": sorted(c["campaign_ids"])[:20],
            "sources": sorted(c["sources"]),
        })
    return out


def _signature(clusters: list[dict]) -> str:
    """Stable candidate signature from member domains."""
    doms = sorted({d for c in clusters for d in c["domains"]})
    return hashlib.sha256("|".join(doms).encode()).hexdigest()[:16]


def _make_bundles(clusters: list[dict]) -> list[dict]:
    """Greedy domain-overlap bundling + gated scoring.

    Shared by live detection and historical evaluation so replayed
    alerts match production behaviour exactly.  Returns candidate
    skeletons (ungated fields already applied).
    """
    clusters = sorted(clusters, key=lambda c: c["weight"],
                      reverse=True)
    used: set[int] = set()
    bundles: list[list[dict]] = []
    for i, c in enumerate(clusters):
        if i in used:
            continue
        bundle = [c]
        used.add(i)
        cdoms = set(c["domains"])
        for j in range(i + 1, len(clusters)):
            if j in used:
                continue
            other = clusters[j]
            if len(cdoms & set(other["domains"])) >= 2 \
                    or (c["indicator"] != other["indicator"]
                        and len(cdoms & set(other["domains"])) >= 1
                        and c["domain_count"] >= MIN_CLUSTER
                        and other["domain_count"] >= MIN_CLUSTER):
                bundle.append(other)
                used.add(j)
                cdoms |= set(other["domains"])
        bundles.append(bundle)

    out = []
    for bundle in bundles:
        indicators = sorted(bundle, key=lambda c: c["weight"],
                            reverse=True)
        # Composite: noisy-or over independent indicator types.
        score = 1.0
        types = set()
        for c in indicators:
            types.add(c["indicator"])
            score *= (1.0 - min(0.9, c["weight"]))
        score = round(1.0 - score, 3)
        corroboration = len(types)
        if corroboration >= 3:
            score = min(1.0, score + 0.1)
        # Shared hosting/CDN must not alert: require a strong indicator
        # and a minimum composite score.
        if not (types & STRONG_INDICATORS) or score < MIN_CANDIDATE_SCORE:
            continue
        all_domains = sorted({d for c in indicators
                              for d in c["domains"]
                              if not d.startswith("email:")})
        out.append({
            "signature": _signature(bundle),
            "score": score,
            "corroboration": corroboration,
            "indicator_types": sorted(types),
            "indicators": indicators,
            "all_domains": all_domains,
            "email_count": sum(1 for c in indicators
                               if c["indicator"] == "email_coordination"),
            "first_seen": min(c["first_seen"] for c in indicators),
            "last_seen": max(c["last_seen"] for c in indicators),
        })
    out.sort(key=lambda b: b["score"], reverse=True)
    return out[:MAX_CANDIDATES]


async def detect(window_hours: int = WINDOW_HOURS,
                 actor: Optional[dict] = None) -> dict:
    """Run emergence detection and upsert candidates.

    Returns new/updated candidates.  Candidates are GLOBAL (shared threat
    surface); analyst feedback is org-scoped separately.
    """
    now = time.time()
    cutoff = now - window_hours * 3600

    obs = await find_many("campaign_observations", {}, limit=MAX_OBS)
    obs = [o for o in obs if (o.get("recorded_at") or 0) >= cutoff]
    infra = await find_many("infra_observations", {}, limit=MAX_INFRA)
    infra = [d for d in infra if (d.get("observed_at") or 0) >= cutoff]
    emails = await find_many("investigations", {"kind": "email"},
                             limit=MAX_EMAIL_INV)
    emails = [e for e in emails if (e.get("created_at") or 0) >= cutoff]

    clusters = compute_clusters(obs, infra, emails)
    if not clusters:
        return {"candidates": [], "clusters": 0, "window_hours": window_hours}

    bundles = _make_bundles(clusters)

    existing = await find_many(CANDIDATES, {}, limit=MAX_CANDIDATES)
    existing_by_sig = {}
    for e in existing:
        existing_by_sig[e.get("signature") or e.get("candidate_id")] = e

    results = []
    for b in bundles:
        sig = b["signature"]
        all_domains = b["all_domains"]
        indicators = b["indicators"]
        score = b["score"]
        corroboration = b["corroboration"]
        first_seen = b["first_seen"]
        last_seen = b["last_seen"]
        obs_24h = sum(1 for c in indicators
                      for d in c["domains"]
                      if (c.get("last_seen") or 0) > now - GROWTH_WINDOW_S)
        growth = {
            "domains_total": len(all_domains),
            "active_24h": obs_24h,
            "window_hours": window_hours,
            "trajectory": ("accelerating" if obs_24h >= MIN_CLUSTER
                           else "steady" if obs_24h > 0 else "dormant"),
        }

        prev = existing_by_sig.get(sig) or existing_by_sig.get(
            f"ew-{sig}")
        candidate = {
            "candidate_id": f"ew-{sig}",
            "signature": sig,
            "status": (prev or {}).get("status", "emerging"),
            "label": STATUS_LABELS.get(
                (prev or {}).get("status", "emerging"),
                "emerging_suspicion"),
            "score": score,
            "corroboration": corroboration,
            "indicators": [{
                "type": c["indicator"], "weight": c["weight"],
                "domains": c["domains"][:50],
                "domain_count": c["domain_count"],
                "evidence": c["evidence"],
                "campaign_ids": c["campaign_ids"][:10],
                "sources": c["sources"],
            } for c in indicators],
            "member_domains": all_domains[:MAX_MEMBER_DOMAINS],
            "email_indicators": b["email_count"],
            "first_seen": first_seen, "last_seen": last_seen,
            "growth": growth,
            "horizon_hours": HORIZON_HOURS,
            "prediction": {
                "claim": "emerging campaign suspicion",
                "horizon_hours": HORIZON_HOURS,
                "measurable_outcome": "analyst confirmation, linked "
                                      "incident, or campaign reaching "
                                      "confirmed size within horizon",
                "is_verified_threat": False,
            },
            "created_at": (prev or {}).get("created_at", now),
            "updated_at": now,
            "scan_count": int((prev or {}).get("scan_count") or 0) + 1,
        }

        # Evidence link: any member campaign with a SOC incident →
        # upgrade label evidence (still not auto-"confirmed").
        cids = {cid for c in indicators for cid in c["campaign_ids"]}
        if cids:
            incs = await find_many("soc_incidents",
                                   {"campaign_id": {"$in": list(cids)}},
                                   limit=10)
            if incs:
                candidate["linked_incidents"] = [
                    i.get("incident_id") for i in incs[:5]]
                candidate["label"] = "emerging_suspicion_with_incident_link"

        if prev:
            await update_one(CANDIDATES,
                             {"candidate_id": candidate["candidate_id"]},
                             {"$set": candidate})
        else:
            await insert_doc(CANDIDATES, candidate)
        results.append(candidate)

    # Emit realtime events for new high-score candidates.
    try:
        from realtime_module.bus import emit_safe
        for cand in results:
            if cand["score"] >= 0.6 and (cand.get("scan_count") or 0) <= 1:
                await emit_safe("*", "earlywarn.candidate",
                                cand["candidate_id"],
                                {"score": cand["score"],
                                 "domains": len(cand["member_domains"]),
                                 "corroboration": cand["corroboration"]},
                                source="earlywarn_module",
                                dedup_window_s=3600)
    except Exception:
        pass

    return {"candidates": results, "clusters": len(clusters),
            "bundles": len(bundles), "window_hours": window_hours,
            "generated_at": now}


# ── Candidate views & analyst workflow ──────────────────────────────────────

async def list_candidates(actor: Optional[dict] = None,
                          status: Optional[str] = None,
                          min_score: float = 0.0,
                          limit: int = 100) -> dict:
    docs = await find_many(CANDIDATES, {}, limit=MAX_CANDIDATES)
    docs.sort(key=lambda d: (d.get("score") or 0,
                             d.get("last_seen") or 0), reverse=True)
    docs = [d for d in docs if (d.get("score") or 0) >= min_score]
    # Join latest per-org feedback.
    org_id = (actor or {}).get("org_id")
    if org_id:
        fbs = await find_many(FEEDBACK, {"org_id": org_id}, limit=500)
        latest = {}
        for f in sorted(fbs, key=lambda x: x.get("ts") or 0):
            latest[f.get("candidate_id")] = f
        for d in docs:
            fb = latest.get(d.get("candidate_id"))
            d["my_feedback"] = ({"verdict": fb.get("verdict"),
                                 "note": fb.get("note"),
                                 "ts": fb.get("ts")} if fb else None)
    if status:
        docs = [d for d in docs
                if (d.get("my_feedback") or {}).get("verdict") == status
                or (not org_id and d.get("status") == status)]
    return {"count": len(docs[:limit]), "candidates": docs[:limit],
            "label_legend": STATUS_LABELS,
            "disclaimer": "Candidates are emerging suspicion, not "
                          "verified threats."}


async def get_candidate(candidate_id: str,
                        actor: Optional[dict] = None) -> dict:
    doc = await find_one(CANDIDATES, {"candidate_id": candidate_id})
    if not doc:
        raise LookupError("candidate not found")
    org_id = (actor or {}).get("org_id")
    if org_id:
        fbs = await find_many(FEEDBACK,
                              {"org_id": org_id,
                               "candidate_id": candidate_id},
                              limit=50)
        doc["feedback_history"] = sorted(
            fbs, key=lambda x: x.get("ts") or 0)
    return {"candidate": doc}


async def feedback(actor: dict, candidate_id: str, verdict: str,
                   note: str = "") -> dict:
    """Analyst confirmation/dismissal — org-scoped, never mutates the
    shared candidate's detector state."""
    doc = await find_one(CANDIDATES, {"candidate_id": candidate_id})
    if not doc:
        raise LookupError("candidate not found")
    verdict = (verdict or "").strip().lower()
    if verdict not in ("confirmed", "dismissed", "watching"):
        raise ValueError("verdict must be confirmed|dismissed|watching")
    org_id = actor.get("org_id") or "default"
    rec = {
        "_id": f"fb-{uuid.uuid4().hex[:12]}",
        "org_id": org_id, "candidate_id": candidate_id,
        "verdict": verdict, "note": str(note or "")[:1000],
        "actor": actor.get("username"), "ts": time.time(),
    }
    await insert_doc(FEEDBACK, rec)
    # Global status reflects analyst consensus only when an org_admin
    # confirms — detector never self-confirms.
    if verdict == "confirmed" and actor.get("org_role") == "org_admin":
        await update_one(CANDIDATES, {"candidate_id": candidate_id},
                         {"$set": {"status": "confirmed",
                                   "label": STATUS_LABELS["confirmed"],
                                   "confirmed_by": actor.get("username"),
                                   "confirmed_at": rec["ts"]}})
    elif verdict == "dismissed" and actor.get("org_role") == "org_admin":
        await update_one(CANDIDATES, {"candidate_id": candidate_id},
                         {"$set": {"status": "dismissed",
                                   "label": STATUS_LABELS["dismissed"],
                                   "dismissed_by": actor.get("username"),
                                   "dismissed_at": rec["ts"]}})
    try:
        from enterprise_module.audit import record as audit_record
        await audit_record(actor.get("username") or "unknown",
                           f"earlywarn.{verdict}", candidate_id,
                           {"note": rec["note"][:200]}, org_id=org_id)
    except Exception:
        pass
    return {"feedback": rec}


# ── Dashboard ───────────────────────────────────────────────────────────────

async def dashboard(actor: Optional[dict] = None) -> dict:
    docs = await find_many(CANDIDATES, {}, limit=MAX_CANDIDATES)
    by_label: dict[str, int] = {}
    for d in docs:
        by_label[d.get("label") or "emerging_suspicion"] = \
            by_label.get(d.get("label") or "emerging_suspicion", 0) + 1
    top = sorted(docs, key=lambda d: d.get("score") or 0,
                 reverse=True)[:10]
    return {
        "total_candidates": len(docs),
        "by_label": by_label,
        "top_candidates": [{
            "candidate_id": d["candidate_id"], "score": d.get("score"),
            "label": d.get("label"), "domains": len(d.get("member_domains")
                                                   or []),
            "corroboration": d.get("corroboration"),
            "trajectory": (d.get("growth") or {}).get("trajectory"),
            "last_seen": d.get("last_seen"),
        } for d in top],
        "window_hours": WINDOW_HOURS, "horizon_hours": HORIZON_HOURS,
        "disclaimer": "Emerging suspicion only — candidates require "
                      "analyst confirmation or incident linkage before "
                      "being treated as verified threats.",
    }


# ── Historical evaluation ───────────────────────────────────────────────────

async def evaluate(max_days: int = 30) -> dict:
    """Temporal replay evaluation over stored campaign observations.

    For each day-bucket boundary, detection runs over the trailing
    WINDOW_HOURS of observations *as of that boundary*.  An
    'established campaign' proxy = a campaign_id accumulating ≥5
    distinct registrable domains OR linked to a SOC incident.

    Metrics: precision/recall of candidate↔campaign overlap, median
    lead time (first alert → campaign establishment), false-alert rate.
    Labelled EXPLORATORY — proxy labels, not ground truth.
    """
    obs = await find_many("campaign_observations", {}, limit=MAX_OBS * 2)
    obs = [o for o in obs if o.get("recorded_at")]
    obs.sort(key=lambda o: o["recorded_at"])
    if not obs:
        return {"error": "no campaign observations to evaluate",
                "exploratory": True}

    # Campaign establishment timeline (proxy label).
    camp_domains: dict[str, set] = {}
    camp_first: dict[str, float] = {}
    for o in obs:
        cid = o.get("campaign_id")
        dom = _domain_of(o.get("dna") or {})
        if not cid or not dom:
            continue
        camp_domains.setdefault(cid, set()).add(dom)
        camp_first[cid] = min(camp_first.get(cid, 1e18), o["recorded_at"])

    incidents = await find_many("soc_incidents", {}, limit=500)
    incident_campaigns = {i.get("campaign_id") for i in incidents
                          if i.get("campaign_id")}

    established = {}
    for cid, doms in camp_domains.items():
        if len(doms) >= 5 or cid in incident_campaigns:
            established[cid] = doms
    if not established:
        return {"error": "no established campaigns (proxy) in data",
                "campaigns_seen": len(camp_domains), "exploratory": True}

    # Daily replay boundaries.
    t0, t1 = obs[0]["recorded_at"], obs[-1]["recorded_at"]
    n_buckets = min(max_days, max(1, int((t1 - t0) / 86400) + 1))
    step = (t1 - t0) / max(1, n_buckets)
    alerts: list[dict] = []   # {t, domains:set, cid_sig}
    for b in range(n_buckets + 1):
        boundary = t0 + b * step
        window_obs = [o for o in obs
                      if boundary - WINDOW_HOURS * 3600
                      <= o["recorded_at"] <= boundary]
        if len(window_obs) < MIN_CLUSTER * 2:
            continue
        clusters = compute_clusters(window_obs, [], [])
        # Replay the SAME gated candidate pipeline as live detection —
        # raw clusters are not alerts.
        for b in _make_bundles(clusters):
            doms = set(b["all_domains"])
            if len(doms) >= MIN_CLUSTER:
                alerts.append({"t": boundary, "domains": doms,
                               "indicator": "+".join(b["indicator_types"])})

    # Merge alerts within 6h into events (avoid double counting).
    alerts.sort(key=lambda a: a["t"])
    events = []
    for a in alerts:
        if events and a["t"] - events[-1]["last_t"] <= 21600 \
                and len(a["domains"] & events[-1]["domains"]) >= 2:
            events[-1]["domains"] |= a["domains"]
            events[-1]["last_t"] = a["t"]
            events[-1]["t"] = min(events[-1]["t"], a["t"])
        else:
            events.append({"t": a["t"], "last_t": a["t"],
                           "domains": set(a["domains"]),
                           "indicators": {a["indicator"]}})

    # Score events vs established campaigns.
    tp_events = fp_events = 0
    matched_campaigns = set()
    lead_times = []
    for ev in events:
        best = None
        for cid, cdoms in established.items():
            overlap = len(ev["domains"] & cdoms)
            if overlap >= 2 and (best is None or overlap > best[1]):
                best = (cid, overlap)
        if best:
            tp_events += 1
            matched_campaigns.add(best[0])
            # Establishment time ≈ first_seen + time to reach 5 domains;
            # use campaign's 5th-domain observation time as proxy confirm.
            times = sorted(o["recorded_at"] for o in obs
                           if o.get("campaign_id") == best[0])
            confirm_t = times[min(4, len(times) - 1)] \
                if len(times) >= 5 else times[-1]
            lead = confirm_t - ev["t"]
            if lead > 0:
                lead_times.append(lead)
        else:
            fp_events += 1

    total_events = len(events)
    precision = (tp_events / total_events) if total_events else None
    recall = (len(matched_campaigns) / len(established)) \
        if established else None
    far = (fp_events / total_events) if total_events else None
    lead_times.sort()
    median_lead_h = (lead_times[len(lead_times) // 2] / 3600
                     if lead_times else None)

    return {
        "exploratory": True,
        "label_note": "Proxy labels: 'established' = ≥5 distinct domains "
                      "or linked SOC incident — NOT verified phishing.",
        "observations": len(obs), "campaigns_seen": len(camp_domains),
        "established_campaigns": len(established),
        "replay_buckets": n_buckets, "alert_events": total_events,
        "true_positive_events": tp_events,
        "false_positive_events": fp_events,
        "precision": round(precision, 3) if precision is not None else None,
        "recall": round(recall, 3) if recall is not None else None,
        "false_alert_rate": round(far, 3) if far is not None else None,
        "median_lead_time_hours": (round(median_lead_h, 1)
                                   if median_lead_h is not None else None),
        "horizon_hours": HORIZON_HOURS,
    }
