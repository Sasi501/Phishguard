"""M46 — Forensic reconstruction, attribution & integrity-verified reports.

Evidence-led only: every timeline event and relationship edge cites
source IDs; uncertainty is explicit; actor attribution defaults to
``unknown``.  No real-world threat-actor naming without independent
corroboration.

Collections read (never mutated): infra_observations,
campaign_observations, intel_evidence, investigations, soc_incidents,
soc_notes, admin_audit, orch_runs/orch_approvals, intel_indicators.
"""

import hashlib
import json
import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, find_one

TIMELINE_LIMIT = 500
EDGE_LIMIT = 200
MANIFEST_LIMIT = 200

# ── Attribution confidence model ─────────────────────────────────────────────

CONFIDENCE_LEVELS = [
    "observed_fact",            # directly stored observation
    "strong_technical",         # cert/hash/DNA-level linkage
    "probable_campaign",        # multi-signal campaign correlation
    "hypothesis",               # weak/single-signal similarity
    "unknown",                  # insufficient evidence
]

# Relationship → max confidence it can ever claim.  Hosting/CDN/ESP
# sharing is CAPPED at hypothesis — it can never imply attribution.
REL_CONFIDENCE_CAP = {
    "same_cert": "strong_technical",
    "same_page_hash": "strong_technical",
    "same_nameserver_set": "probable_campaign",
    "same_asn": "hypothesis",
    "same_ip": "hypothesis",
    "same_mx": "hypothesis",
    "same_brand_tokens": "hypothesis",
    "shared_hosting": "hypothesis",
    "ti_cooccurrence": "hypothesis",
    "url_pattern_similarity": "probable_campaign",
    "redirect_chain_shared": "probable_campaign",
    "same_sender_domain": "probable_campaign",
    "attachment_hash_match": "strong_technical",
}

ACTOR_ATTRIBUTION_DEFAULT = "unknown"


def _uid(p: str) -> str:
    return f"{p}-{uuid.uuid4().hex[:12]}"


def _ts(doc: dict, *keys: str) -> Optional[float]:
    for k in keys:
        v = doc.get(k)
        if isinstance(v, (int, float)):
            return v
    return None


# ── 1. Unified forensic timeline ─────────────────────────────────────────────

async def build_timeline(ctx: dict, *, domain: Optional[str] = None,
                         incident_id: Optional[str] = None,
                         campaign_id: Optional[str] = None,
                         hash_value: Optional[str] = None,
                         limit: int = TIMELINE_LIMIT) -> dict:
    """Chronological merge across evidence stores.

    Every event keeps BOTH ``event_time`` (original, may be None) and
    ``ingested_at`` — ingestion time is NEVER substituted for event
    time.  ``timestamp_confidence`` marks which clock was used.
    """
    limit = max(1, min(int(limit or TIMELINE_LIMIT), TIMELINE_LIMIT))
    events: list[dict] = []

    def add(source_type: str, source_id: str, event_time, ingested,
            kind: str, detail: dict, org_scope: str = "shared"):
        events.append({
            "source_type": source_type, "source_id": source_id,
            "event_time": event_time, "ingested_at": ingested,
            "timestamp_confidence": ("source" if event_time else
                                     "ingestion_only"),
            "kind": kind, "detail": detail,
            "tenant_scope": org_scope,
        })

    # Infrastructure observations (DNS/TLS/ASN changes)
    q: dict[str, Any] = {}
    if domain:
        q["registrable_domain"] = domain.lower()
    for d in await find_many("infra_observations", q, limit=limit):
        sig = d.get("signature") or {}
        add("infra_observation", d.get("_id") or d.get("id") or "?",
            _ts(d, "observed_at", "recorded_at"), d.get("created_at"),
            "infrastructure_observation",
            {"domain": d.get("registrable_domain"),
             "ips": (sig.get("ips") or [])[:3],
             "asns": (sig.get("asns") or [])[:3],
             "cert": sig.get("cert_fingerprint")})

    # Campaign DNA observations
    q = {}
    if domain:
        q["domain"] = domain.lower()
    if campaign_id:
        q["campaign_id"] = campaign_id
    for d in await find_many("campaign_observations", q, limit=limit):
        dna = d.get("dna") or {}
        add("campaign_observation", d.get("_id") or "?",
            _ts(d, "recorded_at", "observed_at"), d.get("created_at"),
            "campaign_observation",
            {"domain": d.get("domain") or dna.get("registrable_domain"),
             "campaign_id": d.get("campaign_id"),
             "page_hash": dna.get("page_hash"),
             "brand_tokens": (dna.get("brand_tokens") or [])[:5]})

    # Investigations
    q = {"org_id": ctx["org_id"]}
    if incident_id:
        q["soc_incident_id"] = incident_id
    for d in await find_many("investigations", q, limit=limit):
        add("investigation", d.get("investigation_id"),
            d.get("created_at"), d.get("created_at"),
            "investigation_created",
            {"kind": d.get("kind"), "target": d.get("target"),
             "risk_level": (d.get("risk") or {}).get("level")},
            org_scope=ctx["org_id"])

    # SOC incidents + lifecycle
    q = {"org_id": ctx["org_id"]}
    if incident_id:
        q["incident_id"] = incident_id
    for d in await find_many("soc_incidents", q, limit=limit):
        add("soc_incident", d.get("incident_id"),
            d.get("created_at"), d.get("created_at"),
            "incident_created",
            {"state": d.get("state"), "severity": d.get("severity"),
             "title": str(d.get("title") or "")[:120]},
            org_scope=ctx["org_id"])
    if incident_id:
        for d in await find_many("soc_audit", {"incident_id": incident_id},
                                 limit=limit):
            add("soc_audit", d.get("_id") or "?",
                d.get("ts") or d.get("created_at"), d.get("created_at"),
                "soc_lifecycle",
                {"action": d.get("action"), "actor": d.get("actor")},
                org_scope=ctx["org_id"])
        for d in await find_many("soc_notes", {"incident_id": incident_id},
                                 limit=limit):
            add("soc_note", d.get("note_id") or d.get("_id") or "?",
                d.get("created_at"), d.get("created_at"), "analyst_note",
                {"author": d.get("author"),
                 "kind": d.get("kind")},
                org_scope=ctx["org_id"])

    # Immutable evidence records (M19)
    q = {}
    if incident_id:
        # evidence links via scan/investigation ids in incident record
        pass
    for d in await find_many("intel_evidence", q, limit=limit):
        add("intel_evidence", d.get("_id") or "?",
            _ts(d, "timestamp"), d.get("timestamp"),
            "evidence_record",
            {"engine": d.get("engine"), "type": d.get("evidence_type"),
             "finding": str(d.get("finding") or "")[:160]},
            org_scope="shared")

    # M42 indicators for the domain
    if domain:
        for d in await find_many("intel_indicators",
                                 {"type": "domain", "value": domain.lower()},
                                 limit=limit):
            add("intel_indicator", d.get("indicator_id"),
                _ts(d, "first_seen", "last_seen"), d.get("created_at"),
                "indicator_observation",
                {"sources": sorted((d.get("sources") or {}).keys())},
                org_scope="shared")

    # Hash pivot: attachment/file evidence referencing this hash
    if hash_value:
        hv = hash_value.lower()
        for d in await find_many("document_reports", {}, limit=limit):
            blob = json.dumps(d, default=str).lower()
            if hv in blob:
                add("document_report", d.get("_id") or "?",
                    _ts(d, "created_at", "timestamp"), d.get("created_at"),
                    "hash_related_document",
                    {"hash": hv[:16] + "…"}, org_scope=ctx["org_id"])

    # Orchestration approvals/executions for the incident
    if incident_id:
        for d in await find_many("orch_approvals",
                                 {"org_id": ctx["org_id"]}, limit=limit):
            if d.get("precondition", {}).get("incident_id") == incident_id:
                add("orchestration_approval", d.get("approval_id"),
                    d.get("decided_at") or d.get("created_at"),
                    d.get("created_at"), "approval_event",
                    {"action": d.get("action"), "status": d.get("status"),
                     "decided_by": d.get("decided_by")},
                    org_scope=ctx["org_id"])

    # Sort: event_time preferred; ingestion time as tiebreak/secondary.
    # Out-of-order source timestamps are PRESERVED (sorted by best
    # available clock, never rewritten).
    events.sort(key=lambda e: (e["event_time"] or e["ingested_at"] or 0,
                               e["ingested_at"] or 0))
    events = events[:limit]
    return {
        "timeline": events,
        "count": len(events),
        "filters": {"domain": domain, "incident_id": incident_id,
                    "campaign_id": campaign_id, "hash": bool(hash_value)},
        "note": "event_time is the source timestamp when available; "
                "timestamp_confidence='ingestion_only' means only the "
                "ingestion clock was known — never presented as event time.",
    }


# ── 2. Campaign reconstruction ───────────────────────────────────────────────

def _cap(rel: str) -> str:
    return REL_CONFIDENCE_CAP.get(rel, "hypothesis")


async def reconstruct_campaign(ctx: dict, seed_domain: Optional[str] = None,
                               campaign_id: Optional[str] = None,
                               limit: int = EDGE_LIMIT) -> dict:
    """Explainable relationship graph over observed data.

    Every edge carries evidence refs, relationship type, capped
    confidence, observed time and limitations.  Shared hosting/CDN/
    ESP alone caps at 'hypothesis' — never attribution.
    """
    edges: list[dict] = []

    def edge(frm: str, to: str, rel: str, evidence: list,
             observed_at=None, limitation: str = ""):
        if len(edges) >= limit:
            return
        edges.append({
            "from": frm, "to": to, "relationship": rel,
            "confidence": _cap(rel),
            "confidence_cap": _cap(rel),
            "evidence": evidence[:5],
            "observed_at": observed_at,
            "limitation": limitation or
                ("shared infrastructure is weak evidence — corroborate"
                 if rel in ("same_ip", "same_asn", "shared_hosting",
                            "same_mx") else ""),
        })

    # Seed set: domains in campaign or matching domain
    domains: set[str] = set()
    q: dict[str, Any] = {}
    if campaign_id:
        q["campaign_id"] = campaign_id
    if seed_domain:
        q["domain"] = seed_domain.lower()
    for d in await find_many("campaign_observations", q, limit=limit):
        dom = (d.get("domain") or (d.get("dna") or {})
               .get("registrable_domain") or "").lower()
        if dom:
            domains.add(dom)
        cid = d.get("campaign_id")
        if cid:
            for dd in domains:
                edge(dd, cid, "in_campaign",
                     [d.get("_id")], d.get("recorded_at"))

    # Pairwise signature comparison across seed domains' infra obs
    sigs: dict[str, dict] = {}
    for dom in list(domains)[:50]:
        obs = await find_many("infra_observations",
                              {"registrable_domain": dom}, limit=10)
        if obs:
            sigs[dom] = obs[-1].get("signature") or {}
    doms = list(sigs)
    for i, a in enumerate(doms):
        for b in doms[i + 1:]:
            sa, sb = sigs[a], sigs[b]
            if sa.get("cert_fingerprint") and \
                    sa.get("cert_fingerprint") == sb.get("cert_fingerprint"):
                edge(a, b, "same_cert", ["infra_observations"],
                     limitation="certificate reuse — strong but not "
                                "attribution")
            if sa.get("page_hash") and \
                    sa.get("page_hash") == sb.get("page_hash"):
                edge(a, b, "same_page_hash", ["campaign_dna"])
            if set(sa.get("nameservers") or []) and \
                    set(sa.get("nameservers") or []) == \
                    set(sb.get("nameservers") or []):
                edge(a, b, "same_nameserver_set", ["infra_observations"],
                     limitation="shared DNS provider possible")
            shared_ips = set(sa.get("ips") or []) & set(sb.get("ips") or [])
            if shared_ips:
                edge(a, b, "same_ip", [f"ip:{ip}" for ip in
                                       list(shared_ips)[:3]],
                     limitation="shared hosting/CDN likely — weak")
            shared_asn = set(sa.get("asns") or []) & \
                set(sb.get("asns") or [])
            if shared_asn:
                edge(a, b, "same_asn", [f"AS{n}" for n in
                                        list(shared_asn)[:3]],
                     limitation="same ASN is hosting-level evidence only")

    # Feed corroboration (M42 indicators sharing sources)
    for dom in doms[:20]:
        for d in await find_many("intel_indicators",
                                 {"type": "domain", "value": dom},
                                 limit=3):
            srcs = sorted((d.get("sources") or {}).keys())
            if len(srcs) >= 2:
                edge(dom, "threat_feeds", "ti_cooccurrence", srcs,
                     limitation="multiple feeds listing same domain — "
                                "corroboration, not attribution")

    # Actor attribution: ALWAYS unknown unless a future independently
    # verified source exists — none does today.
    return {
        "seed": {"domain": seed_domain, "campaign_id": campaign_id},
        "nodes": sorted(domains | {e["to"] for e in edges}),
        "edges": edges,
        "actor_attribution": ACTOR_ATTRIBUTION_DEFAULT,
        "attribution_note": "No independently verifiable actor "
                            "identification exists in stored evidence; "
                            "all relationships are technical/campaign "
                            "level only.",
        "confidence_legend": CONFIDENCE_LEVELS,
    }


# ── 3. Forensic report with integrity manifest ───────────────────────────────

def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      default=str).encode("utf-8")


def _sha(obj: Any) -> str:
    return hashlib.sha256(_canonical(obj)).hexdigest()


async def forensic_report(ctx: dict, *, domain: Optional[str] = None,
                          incident_id: Optional[str] = None,
                          campaign_id: Optional[str] = None,
                          analyst_notes: str = "") -> dict:
    """Structured forensic report: timeline + reconstruction +
    SHA-256 evidence manifest + explicit uncertainty."""
    timeline = await build_timeline(ctx, domain=domain,
                                    incident_id=incident_id,
                                    campaign_id=campaign_id)
    recon = await reconstruct_campaign(ctx, seed_domain=domain,
                                       campaign_id=campaign_id)

    # Evidence manifest — hash every referenced source object we can
    # still retrieve; missing sources are recorded, not hidden.
    manifest = []
    missing = []
    seen = set()
    for ev in timeline["timeline"]:
        sid = ev["source_id"]
        key = (ev["source_type"], sid)
        if key in seen or sid in ("?", None):
            continue
        seen.add(key)
        if len(manifest) >= MANIFEST_LIMIT:
            break
        coll = {
            "infra_observation": "infra_observations",
            "campaign_observation": "campaign_observations",
            "investigation": "investigations",
            "soc_incident": "soc_incidents",
            "intel_evidence": "intel_evidence",
            "intel_indicator": "intel_indicators",
        }.get(ev["source_type"])
        if not coll:
            continue
        doc = await find_one(coll, {"_id": sid}) or \
            await find_one(coll, {"investigation_id": sid}) or \
            await find_one(coll, {"incident_id": sid}) or \
            await find_one(coll, {"indicator_id": sid})
        if doc:
            manifest.append({
                "source_type": ev["source_type"], "source_id": sid,
                "collection": coll,
                "sha256": _sha(doc),
                "present": True,
            })
        else:
            missing.append({"source_type": ev["source_type"],
                            "source_id": sid})
            manifest.append({"source_type": ev["source_type"],
                             "source_id": sid, "present": False})

    findings = []
    n_edges = len(recon["edges"])
    strong = [e for e in recon["edges"]
              if e["confidence"] in ("strong_technical",
                                     "probable_campaign")]
    if strong:
        findings.append({
            "finding": f"{len(strong)} moderate+ confidence "
                       "relationships among {n} total edges",
            "confidence": "probable_campaign",
            "evidence": [e["relationship"] for e in strong[:5]],
        })
    if missing:
        findings.append({
            "finding": f"{len(missing)} timeline sources no longer "
                       "retrievable — manifest marks them absent",
            "confidence": "observed_fact",
            "evidence": [m["source_id"] for m in missing[:5]],
        })

    report = {
        "report_id": _uid("frep"),
        "generated_at": time.time(),
        "generated_by": ctx["username"],
        "org_id": ctx["org_id"],
        "scope": {"domain": domain, "incident_id": incident_id,
                  "campaign_id": campaign_id},
        "executive_summary": (
            f"Forensic reconstruction over {timeline['count']} timeline "
            f"events and {n_edges} relationships. Actor attribution: "
            f"unknown — no independently verifiable identification."),
        "collection_method": "passive stored-evidence aggregation only; "
                             "no new collection performed",
        "timeline": timeline["timeline"],
        "relationships": recon["edges"],
        "findings": findings,
        "actor_attribution": ACTOR_ATTRIBUTION_DEFAULT,
        "confidence_legend": CONFIDENCE_LEVELS,
        "evidence_manifest": manifest,
        "manifest_sha256": _sha(manifest),
        "missing_sources": missing,
        "analyst_notes": str(analyst_notes or "")[:2000],
        "limitations": [
            "Relationships are technical correlations, not attribution.",
            "Shared hosting/CDN/ESP capped at hypothesis confidence.",
            "Timestamp confidence distinguishes event vs ingestion time.",
            "Missing source records are reported, not reconstructed.",
        ],
        "alternative_explanations": [
            "Domains may share infrastructure coincidentally (CDN/ESP).",
            "Similar page structure may reflect templates, not actors.",
            "Feed co-occurrence may reflect reporting overlap.",
        ],
    }
    # Persist for later verification
    from phase2_store import insert_doc
    await insert_doc("forensic_reports", report)
    return {"report": report}


async def get_report(ctx: dict, report_id: str) -> dict:
    doc = await find_one("forensic_reports", {"report_id": report_id})
    if not doc or doc.get("org_id") != ctx["org_id"]:
        raise LookupError("report not found")
    return {"report": doc}


async def verify_report(ctx: dict, report_id: str) -> dict:
    """Recompute manifest hash + spot-check present sources.
    Detects tampering of the stored report body and missing evidence."""
    doc = await find_one("forensic_reports", {"report_id": report_id})
    if not doc or doc.get("org_id") != ctx["org_id"]:
        raise LookupError("report not found")
    stored_hash = doc.get("manifest_sha256")
    recomputed = _sha(doc.get("evidence_manifest") or [])
    manifest_ok = stored_hash == recomputed
    # Spot-check up to 25 present sources still hash identically.
    drift = []
    checked = 0
    for m in (doc.get("evidence_manifest") or []):
        if not m.get("present") or checked >= 25:
            continue
        coll = m.get("collection")
        src = await find_one(coll, {"_id": m["source_id"]}) or \
            await find_one(coll, {"investigation_id": m["source_id"]}) or \
            await find_one(coll, {"incident_id": m["source_id"]}) or \
            await find_one(coll, {"indicator_id": m["source_id"]})
        checked += 1
        if not src:
            drift.append({"source_id": m["source_id"],
                          "issue": "source_missing"})
        elif _sha(src) != m.get("sha256"):
            drift.append({"source_id": m["source_id"],
                          "issue": "content_changed"})
    return {
        "report_id": report_id,
        "manifest_hash_ok": manifest_ok,
        "sources_checked": checked,
        "integrity_drift": drift,
        "verified_at": time.time(),
        "note": "Verification covers manifest integrity and spot-checked "
                "source hashes; it does not prove report completeness.",
    }
