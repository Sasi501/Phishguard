"""
Campaign DNA Fingerprinting — similarity engine and campaign store.

Similarity model
----------------
Fingerprints are compared across independent evidence dimensions. Each
individual signal contributes a bounded weight; contributions are capped per
dimension group so one dimension cannot dominate. Missing evidence never
counts as a mismatch — a signal only contributes when both sides present
the value and it matches.

Classification (conservative — association evidence, never attribution):

* ``strong_candidate`` — score >= STRONG_THRESHOLD and >= STRONG_MIN_DIMS
* ``possible``         — score >= POSSIBLE_THRESHOLD and >= MIN_DIMS
* ``weak``             — some shared evidence below the possible threshold
* ``insufficient``     — no meaningful shared evidence

Shared infrastructure alone (e.g. one common IP or CDN edge) cannot reach
``possible`` because a single weak signal stays below threshold; signals
from popular/shared providers therefore carry low weight by design.
"""

import logging
import time
import uuid
from typing import Any, Optional

from phase2_store import find_many, find_one, insert_doc, update_one

logger = logging.getLogger("phishguard.campaign")

OBSERVATIONS_COLLECTION = "campaign_observations"
CAMPAIGNS_COLLECTION = "campaigns"

# ── Configurable thresholds ──────────────────────────────────────────────────
STRONG_THRESHOLD = 0.60
STRONG_MIN_DIMS = 3
POSSIBLE_THRESHOLD = 0.45
MIN_DIMS = 2
# Per-dimension-group contribution caps (anti-inflation).
GROUP_CAPS = {
    "infrastructure": 0.40,
    "url_redirect": 0.20,
    "destination": 0.20,
    "brand": 0.15,
    "page": 0.15,
    "threat_intel": 0.15,
}
MAX_CANDIDATES = 200
# Classifications that justify linking an observation to a campaign.
LINKABLE = {"strong_candidate", "possible"}

# Signal weights. Each entry: (dimension_group, weight, description).
SIGNALS = {
    "shared_ip": ("infrastructure", 0.30, "shared resolved IP address"),
    "shared_registrable_infra": ("infrastructure", 0.25,
                                 "same registrable domain, different host"),
    "shared_mx_or_rdns": ("infrastructure", 0.15,
                          "shared MX records or reverse-DNS name"),
    "shared_ssl_issuer": ("infrastructure", 0.08, "identical TLS issuer"),
    "shared_nameserver": ("infrastructure", 0.10, "shared authoritative nameserver"),
    "shared_asn": ("infrastructure", 0.12, "shared BGP ASN"),
    "shared_cert_fingerprint": ("infrastructure", 0.25,
                                "identical TLS certificate fingerprint"),
    "redirect_host_overlap": ("url_redirect", 0.15, "overlapping redirect hosts"),
    "url_path_similarity": ("url_redirect", 0.08, "similar URL path tokens"),
    "form_host_overlap": ("destination", 0.18, "shared form-action destinations"),
    "brand_overlap": ("brand", 0.12, "shared impersonated-brand tokens"),
    "page_structure_similarity": ("page", 0.12, "matching page/form structure"),
    "shared_ti_sources": ("threat_intel", 0.15, "overlapping threat-feed sources"),
}

_CLASSIFICATION_ORDER = ["insufficient", "weak", "possible", "strong_candidate"]


def _jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _present(value) -> bool:
    """True when a fingerprint feature carries usable evidence."""
    return value not in (None, "", [], {})


def compare_fingerprints(new: dict[str, Any], old: dict[str, Any],
                         thresholds: Optional[dict] = None) -> dict[str, Any]:
    """Compare two DNA fingerprints v2.

    Returns an explainable comparison:
        classification, score, dimensions_matched, contributions[] (per-signal
        weight actually applied), reasons_for[], reasons_against[].
    """
    th = {
        "strong": STRONG_THRESHOLD, "strong_dims": STRONG_MIN_DIMS,
        "possible": POSSIBLE_THRESHOLD, "min_dims": MIN_DIMS,
    }
    if thresholds:
        th.update(thresholds)

    contributions: list[dict[str, Any]] = []
    reasons_for: list[str] = []
    reasons_against: list[str] = []
    group_totals: dict[str, float] = {}
    dims: set[str] = set()

    def add(signal: str, detail: str = ""):
        group, weight, desc = SIGNALS[signal]
        group_totals[group] = group_totals.get(group, 0.0) + weight
        dims.add(group)
        contributions.append({
            "signal": signal, "dimension": group, "weight": weight,
            "description": desc, "detail": detail,
        })
        reasons_for.append(f"{desc}" + (f" ({detail})" if detail else ""))

    # ── Infrastructure ────────────────────────────────────────────────────
    new_ips = set(new.get("resolved_ips") or [])
    old_ips = set(old.get("resolved_ips") or [])
    shared_ips = sorted(new_ips & old_ips)
    if shared_ips:
        add("shared_ip", ", ".join(shared_ips[:3]))

    new_reg = new.get("registrable_domain")
    old_reg = old.get("registrable_domain")
    if (new_reg and old_reg and new_reg == old_reg
            and new.get("hostname") != old.get("hostname")):
        add("shared_registrable_infra", new_reg)

    new_mx = set(new.get("mx_records") or [])
    old_mx = set(old.get("mx_records") or [])
    new_rdns = (new.get("rdns") or "").lower() or None
    old_rdns = (old.get("rdns") or "").lower() or None
    shared_mx = sorted(new_mx & old_mx)
    if shared_mx:
        add("shared_mx_or_rdns", f"MX: {', '.join(shared_mx[:2])}")
    elif new_rdns and new_rdns == old_rdns:
        add("shared_mx_or_rdns", f"rDNS: {new_rdns}")

    new_iss = (new.get("ssl_issuer") or "").lower()
    old_iss = (old.get("ssl_issuer") or "").lower()
    if new_iss and old_iss and new_iss == old_iss and new_iss != "unknown":
        add("shared_ssl_issuer", new_iss)

    new_ns = set(new.get("nameservers") or [])
    old_ns = set(old.get("nameservers") or [])
    if new_ns & old_ns:
        add("shared_nameserver", ", ".join(sorted(new_ns & old_ns)[:2]))

    # M31 — ASN / certificate fingerprint (only compared when both sides
    # carry collected values; missing ≠ different).
    new_asn = set(new.get("asn") or [])
    old_asn = set(old.get("asn") or [])
    if new_asn and old_asn and (new_asn & old_asn):
        add("shared_asn", ", ".join(str(a) for a in sorted(new_asn & old_asn)))
    new_fp = (new.get("certificate_fingerprint") or "").lower()
    old_fp = (old.get("certificate_fingerprint") or "").lower()
    if new_fp and old_fp and new_fp == old_fp:
        add("shared_cert_fingerprint", new_fp[:16] + "…")

    # ── URL / redirect ────────────────────────────────────────────────────
    red_j = _jaccard(set(new.get("redirect_hosts") or []),
                     set(old.get("redirect_hosts") or []))
    if red_j >= 0.5:
        add("redirect_host_overlap", f"Jaccard {red_j:.2f}")

    path_j = _jaccard(set(new.get("path_tokens") or []),
                      set(old.get("path_tokens") or []))
    if path_j >= 0.5:
        add("url_path_similarity", f"Jaccard {path_j:.2f}")

    # ── Destination / forms ───────────────────────────────────────────────
    form_j = _jaccard(set(new.get("form_hosts") or []),
                      set(old.get("form_hosts") or []))
    if form_j >= 0.5:
        add("form_host_overlap", f"Jaccard {form_j:.2f}")

    # ── Brand ─────────────────────────────────────────────────────────────
    brand_j = _jaccard(set(new.get("brand_tokens") or []),
                       set(old.get("brand_tokens") or []))
    if brand_j > 0:
        shared_brands = sorted(set(new.get("brand_tokens") or [])
                               & set(old.get("brand_tokens") or []))
        add("brand_overlap", ", ".join(shared_brands))

    # ── Page structure ────────────────────────────────────────────────────
    new_page = new.get("page") or {}
    old_page = old.get("page") or {}
    same_hash = bool(new.get("page_hash")) and new.get("page_hash") == old.get("page_hash")
    same_cats = (set(new_page.get("field_categories") or [])
                 == set(old_page.get("field_categories") or []))
    if same_hash or (same_cats and (new_page.get("credential_forms") or 0) > 0):
        add("page_structure_similarity",
            "identical structure hash" if same_hash else "matching field categories")

    # ── Threat intelligence overlap ───────────────────────────────────────
    shared_ti = sorted(set(new.get("ti_sources") or []) & set(old.get("ti_sources") or []))
    if shared_ti:
        add("shared_ti_sources", ", ".join(shared_ti))

    # ── Score with per-group caps ─────────────────────────────────────────
    capped = {g: min(total, GROUP_CAPS.get(g, 0.4)) for g, total in group_totals.items()}
    score = round(min(sum(capped.values()), 1.0), 3)

    # Reasons against / caveats
    if "infrastructure" not in dims:
        reasons_against.append("No shared infrastructure evidence (IPs, MX, rDNS, TLS issuer).")
    if "url_redirect" not in dims:
        reasons_against.append("URL paths and redirect chains do not overlap.")
    if "destination" not in dims and "page" not in dims:
        reasons_against.append("No shared form destinations or page-structure similarity.")
    if "brand" not in dims:
        reasons_against.append("No shared impersonated-brand tokens.")
    if "threat_intel" not in dims:
        reasons_against.append("No overlapping threat-intelligence sources.")
    if len(dims) < th["min_dims"]:
        reasons_against.append(
            f"Evidence spans only {len(dims)} dimension(s); "
            f"{th['min_dims']} required for a possible relationship."
        )

    # ── Classification ────────────────────────────────────────────────────
    if score >= th["strong"] and len(dims) >= th["strong_dims"]:
        classification = "strong_candidate"
    elif score >= th["possible"] and len(dims) >= th["min_dims"]:
        classification = "possible"
    elif score >= 0.20 and dims:
        classification = "weak"
    else:
        classification = "insufficient"

    return {
        "classification": classification,
        "score": score,
        "dimensions_matched": len(dims),
        "dimension_groups": sorted(dims),
        "group_contributions": {g: round(v, 3) for g, v in capped.items()},
        "contributions": contributions,
        "reasons_for": reasons_for,
        "reasons_against": reasons_against,
        "is_heuristic_similarity": True,
        "not_attribution": True,
    }


# Backwards-compatible alias used by earlier callers/tests.
def compare_dna(new: dict[str, Any], old: dict[str, Any]) -> dict[str, Any]:
    result = compare_fingerprints(new, old)
    return {
        "score": result["score"],
        "confidence": result["classification"],
        "matched_dimensions": result["dimension_groups"],
        "matched_signals": {c["signal"]: c["detail"] for c in result["contributions"]},
        "qualifies": result["classification"] in LINKABLE,
        "classification": result["classification"],
        "reasons_for": result["reasons_for"],
        "reasons_against": result["reasons_against"],
    }


async def _ensure_indexes() -> None:
    """Create Mongo indexes once per process (no-op on memory backend)."""
    global _indexes_ensured
    if _indexes_ensured:
        return
    _indexes_ensured = True
    try:
        from phase2_store import _mongo_collection
        obs = await _mongo_collection(OBSERVATIONS_COLLECTION)
        if obs is not None:
            await obs.create_index("campaign_id")
            await obs.create_index("domain")
            await obs.create_index("url")
        camps = await _mongo_collection(CAMPAIGNS_COLLECTION)
        if camps is not None:
            await camps.create_index("last_seen")
    except Exception as exc:
        logger.debug("Campaign index creation skipped: %s", exc)


_indexes_ensured = False


async def record_observation(dna: dict[str, Any]) -> dict[str, Any]:
    """Persist a DNA observation and return campaign match results.

    * Re-observing the same URL updates the existing observation instead of
      duplicating it.
    * The observation joins the campaign of its best linkable match, or a new
      campaign is created. Other matched campaigns are recorded as related
      (weak links never merge campaigns).
    """
    await _ensure_indexes()

    # Re-observation of the same URL → update, don't duplicate.
    existing = await find_one(
        OBSERVATIONS_COLLECTION,
        {"url": dna.get("url"), "domain": dna.get("registrable_domain")},
    )

    # Find candidate observations from *other* registrable domains.
    candidates = await find_many(OBSERVATIONS_COLLECTION, {}, limit=MAX_CANDIDATES)

    matches = []
    related_campaign_ids: set[str] = set()
    best_campaign_id = None
    best_score = -1.0

    for obs in candidates:
        if existing and obs.get("_id") == existing.get("_id"):
            continue
        old_dna = obs.get("dna") or {}
        # Same site is not a campaign relationship.
        if old_dna.get("registrable_domain") == dna.get("registrable_domain"):
            continue
        cmp_result = compare_fingerprints(dna, old_dna)
        if cmp_result["classification"] not in LINKABLE:
            continue
        entry = {
            "url": obs.get("url"),
            "domain": old_dna.get("registrable_domain"),
            "observation_id": obs.get("_id"),
            "campaign_id": obs.get("campaign_id"),
            "score": cmp_result["score"],
            "classification": cmp_result["classification"],
            "confidence": cmp_result["classification"],
            "dimensions_matched": cmp_result["dimensions_matched"],
            "dimension_groups": cmp_result["dimension_groups"],
            "reasons_for": cmp_result["reasons_for"],
            "reasons_against": cmp_result["reasons_against"],
            "link_type": "possible_campaign_link",
            "is_heuristic_similarity": True,
            "not_attribution": True,
        }
        matches.append(entry)
        if obs.get("campaign_id"):
            related_campaign_ids.add(obs["campaign_id"])
        if cmp_result["score"] > best_score:
            best_score = cmp_result["score"]
            best_campaign_id = obs.get("campaign_id")

    matches.sort(key=lambda m: m["score"], reverse=True)

    if best_campaign_id:
        campaign_id = best_campaign_id
        related_campaign_ids.discard(campaign_id)
    elif existing and existing.get("campaign_id"):
        # Re-observation with no new linkable match keeps its campaign.
        campaign_id = existing["campaign_id"]
    else:
        campaign_id = f"camp-{uuid.uuid4().hex[:12]}"
        await insert_doc(CAMPAIGNS_COLLECTION, {
            "_id": campaign_id,
            "created_at": time.time(),
            "member_urls": [],
            "member_domains": [],
            "related_campaign_ids": [],
            "match_count": 0,
        })

    obs_doc = {
        "url": dna.get("url"),
        "domain": dna.get("registrable_domain"),
        "dna": dna,
        "campaign_id": campaign_id,
        "related_campaign_ids": sorted(related_campaign_ids),
        "match_evidence": matches[:5],
        "recorded_at": time.time(),
    }
    if existing:
        obs_id = existing.get("_id")
        await update_one(OBSERVATIONS_COLLECTION, {"_id": obs_id},
                         {"$set": obs_doc})
    else:
        obs_id = f"obs-{uuid.uuid4().hex[:12]}"
        obs_doc["_id"] = obs_id
        await insert_doc(OBSERVATIONS_COLLECTION, obs_doc)

    update_fields = {
        "$addToSet": {
            "member_urls": dna.get("url"),
            "member_domains": dna.get("registrable_domain"),
        },
        "$inc": {"match_count": len(matches)},
        "$set": {"last_seen": time.time()},
    }
    if related_campaign_ids:
        update_fields["$addToSet"]["related_campaign_ids"] = {
            "$each": sorted(related_campaign_ids)
        }
    await update_one(CAMPAIGNS_COLLECTION, {"_id": campaign_id}, update_fields)

    # Record reverse relationship edges on related campaigns (no merging).
    for rel_id in related_campaign_ids:
        await update_one(CAMPAIGNS_COLLECTION, {"_id": rel_id}, {
            "$addToSet": {"related_campaign_ids": campaign_id},
            "$set": {"last_seen": time.time()},
        })

    # M53 — campaign observation event (global/broadcast).
    try:
        from realtime_module.bus import emit_safe
        await emit_safe("*", "campaign.observation", campaign_id,
                        {"url": (dna.get("url") or "")[:300],
                         "domain": dna.get("registrable_domain"),
                         "observation_id": obs_id,
                         "match_count": len(matches),
                         "updated_existing": bool(existing)},
                        source="campaign_module",
                        dedup_window_s=120)
    except Exception:
        pass

    return {
        "observation_id": obs_id,
        "campaign_id": campaign_id,
        "updated_existing": bool(existing),
        "related_campaign_ids": sorted(related_campaign_ids),
        "matches": matches[:10],
        "match_count": len(matches),
    }


async def find_similar(dna: dict[str, Any], record: bool = False) -> dict[str, Any]:
    """Compare a fingerprint against stored observations without recording."""
    candidates = await find_many(OBSERVATIONS_COLLECTION, {}, limit=MAX_CANDIDATES)
    results = []
    for obs in candidates:
        old_dna = obs.get("dna") or {}
        if old_dna.get("registrable_domain") == dna.get("registrable_domain"):
            continue
        cmp_result = compare_fingerprints(dna, old_dna)
        results.append({
            "url": obs.get("url"),
            "domain": old_dna.get("registrable_domain"),
            "campaign_id": obs.get("campaign_id"),
            "comparison": cmp_result,
        })
    results.sort(key=lambda r: r["comparison"]["score"], reverse=True)
    return {
        "fingerprint_domain": dna.get("registrable_domain"),
        "candidates_scanned": len(candidates),
        "similar": [r for r in results
                    if r["comparison"]["classification"] in LINKABLE][:20],
        "all_comparisons": results[:50],
    }


async def get_campaign(campaign_id: str) -> Optional[dict]:
    campaign = await find_one(CAMPAIGNS_COLLECTION, {"_id": campaign_id})
    if not campaign:
        return None
    members = await find_many(
        OBSERVATIONS_COLLECTION, {"campaign_id": campaign_id}, limit=MAX_CANDIDATES
    )
    campaign["observations"] = [
        {
            "observation_id": m.get("_id"),
            "url": m.get("url"),
            "domain": (m.get("dna") or {}).get("registrable_domain"),
            "hostname": (m.get("dna") or {}).get("hostname"),
            "brand_tokens": (m.get("dna") or {}).get("brand_tokens", []),
            "resolved_ips": (m.get("dna") or {}).get("resolved_ips", []),
            "ssl_issuer": (m.get("dna") or {}).get("ssl_issuer"),
            "age_days": (m.get("dna") or {}).get("age_days"),
            "ti_hits": (m.get("dna") or {}).get("ti_hits"),
            "page_hash": (m.get("dna") or {}).get("page_hash"),
            "match_evidence": m.get("match_evidence") or [],
            "related_campaign_ids": m.get("related_campaign_ids") or [],
            "recorded_at": m.get("recorded_at"),
        }
        for m in members
    ]
    return campaign


async def list_campaigns(limit: int = 50) -> list[dict]:
    campaigns = await find_many(CAMPAIGNS_COLLECTION, {}, limit=limit)
    campaigns.sort(key=lambda c: c.get("last_seen") or c.get("created_at") or 0,
                   reverse=True)
    for c in campaigns:
        c["member_count"] = len(c.get("member_urls") or c.get("member_domains") or [])
    return campaigns
