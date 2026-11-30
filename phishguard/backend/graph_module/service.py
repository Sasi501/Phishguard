"""
PhishGuard — Threat Relationship Graph service.

Persistence uses ``phase2_store`` (MongoDB when reachable, in-memory
otherwise). Edges are deduplicated by canonical ``_id``; ``first_seen`` /
``last_seen`` are preserved across re-observation. Graph traversal is
depth- and node-bounded; similarity edges reuse Campaign DNA's
``compare_fingerprints`` so relationship confidence stays consistent with
campaign matching — weak evidence stays a weak candidate.
"""

import logging
import time
from typing import Any, Optional

from phase2_store import delete_many, find_many, find_one, insert_doc, update_one
from campaign_module.service import compare_fingerprints, OBSERVATIONS_COLLECTION
from .graph import (ENTITY_TYPES, MAX_GRAPH_EDGES, MAX_GRAPH_NODES,
                    RELATIONSHIP_TYPES, entities_and_edges_from_dna,
                    entity_id, make_entity, subgraph)

logger = logging.getLogger("phishguard.graph")

ENTITIES_COLLECTION = "graph_entities"
EDGES_COLLECTION = "graph_edges"

MAX_DEPTH = 2
MAX_NEIGHBORS = 60
SIMILARITY_SCAN_LIMIT = 200   # reuse campaign MAX_CANDIDATES bound


async def _upsert_entity(entity: dict) -> None:
    existing = await find_one(ENTITIES_COLLECTION, {"_id": entity["_id"]})
    if existing:
        await update_one(ENTITIES_COLLECTION, {"_id": entity["_id"]}, {
            "$set": {"last_seen": time.time()},
            "$max": {"first_seen": entity.get("first_seen", time.time())},
        })
        # merge non-empty attrs without clobbering
        fields = {k: v for k, v in entity.items()
                  if k not in ("_id", "first_seen", "last_seen") and v}
        if fields:
            await update_one(ENTITIES_COLLECTION, {"_id": entity["_id"]},
                             {"$set": fields})
    else:
        await insert_doc(ENTITIES_COLLECTION, entity)


async def _upsert_edge(edge: dict) -> None:
    """Insert edge, or refresh last_seen/evidence on re-observation."""
    existing = await find_one(EDGES_COLLECTION, {"_id": edge["_id"]})
    if existing:
        await update_one(EDGES_COLLECTION, {"_id": edge["_id"]}, {
            "$set": {"last_seen": time.time(), "evidence": edge["evidence"],
                     "confidence": edge["confidence"],
                     "source": edge["source"]},
        })
    else:
        await insert_doc(EDGES_COLLECTION, edge)


async def ingest_dna(dna: dict[str, Any],
                     campaign_id: str | None = None) -> dict[str, Any]:
    """Persist entities+edges derived from a DNA fingerprint; return counts."""
    entities, edges = entities_and_edges_from_dna(dna, campaign_id)
    for e in entities:
        await _upsert_entity(e)
    for r in edges:
        await _upsert_edge(r)
    return {"entities": len(entities), "edges": len(edges)}


async def add_similarity_edges(dna: dict[str, Any],
                               campaign_id: str | None) -> list[dict[str, Any]]:
    """Compare against stored campaign observations; persist ``similar_to``
    edges only for linkable classifications. Weak/insufficient evidence never
    creates an edge."""
    candidates = await find_many(OBSERVATIONS_COLLECTION, {},
                                 limit=SIMILARITY_SCAN_LIMIT)
    reg = (dna.get("registrable_domain") or "").lower()
    created = []
    for obs in candidates:
        old_dna = obs.get("dna") or {}
        if (old_dna.get("registrable_domain") or "").lower() == reg:
            continue
        cmp_result = compare_fingerprints(dna, old_dna)
        # Only linkable classifications become edges — identical to the
        # campaign LINKABLE set. Weak/insufficient evidence remains a
        # candidate signal, never a graph relationship.
        if cmp_result["classification"] not in ("strong_candidate", "possible"):
            continue
        old_domain = old_dna.get("registrable_domain") or old_dna.get("hostname")
        if not old_domain:
            continue
        src = entity_id("domain", reg or dna.get("hostname") or "")
        dst = entity_id("domain", old_domain.lower())
        if src == dst:
            continue
        edge = {
            "_id": f"similar_to:{'|'.join(sorted([src, dst]))}",
            "src": src, "rel": "similar_to", "dst": dst,
            "evidence": {
                "score": cmp_result["score"],
                "classification": cmp_result["classification"],
                "dimensions_matched": cmp_result["dimensions_matched"],
                "dimension_groups": cmp_result["dimension_groups"],
                "reasons_for": cmp_result["reasons_for"][:5],
                "not_attribution": True,
            },
            "confidence": "heuristic",   # similarity, never observed fact
            "confidence_kind": "heuristic_similarity",
            "source": "campaign_dna",
            "first_seen": time.time(), "last_seen": time.time(),
        }
        await _upsert_edge(edge)
        await _upsert_entity(make_entity("domain", old_domain.lower()))
        created.append({"src": src, "dst": dst,
                        "classification": cmp_result["classification"],
                        "score": cmp_result["score"]})
    return created


async def neighbors(entity_type: str, value: str,
                    depth: int = 1) -> dict[str, Any]:
    """Bounded BFS around an entity. Cycle-safe via visited set."""
    depth = max(1, min(depth, MAX_DEPTH))
    start = entity_id(entity_type, value)
    node_ids = {start}
    edge_ids: set[str] = set()
    frontier = {start}
    truncated = False

    for _ in range(depth):
        if len(node_ids) >= MAX_GRAPH_NODES:
            truncated = True
            break
        edges = await find_many(EDGES_COLLECTION, {},
                                limit=MAX_GRAPH_EDGES * 4)
        next_frontier: set[str] = set()
        for e in edges:
            if e.get("_id") in edge_ids:
                continue
            if e.get("src") in frontier or e.get("dst") in frontier:
                edge_ids.add(e["_id"])
                other = e["dst"] if e["src"] in frontier else e["src"]
                if len(node_ids) < MAX_GRAPH_NODES:
                    node_ids.add(other)
                    next_frontier.add(other)
                else:
                    truncated = True
        frontier = next_frontier
        if not frontier:
            break

    nodes = [n for n in (await find_many(ENTITIES_COLLECTION, {},
                                         limit=MAX_GRAPH_NODES * 2))
             if n.get("_id") in node_ids][:MAX_GRAPH_NODES]
    edges_out = [e for e in await find_many(EDGES_COLLECTION, {},
                                            limit=MAX_GRAPH_EDGES * 4)
                 if e.get("_id") in edge_ids][:MAX_GRAPH_EDGES]
    return {"center": start, "depth": depth,
            "graph": subgraph(nodes, edges_out),
            "edge_count": len(edges_out), "truncated": truncated}


async def investigation_summary(domain: str) -> dict[str, Any]:
    """Analyst summary for a domain: ego network + evidence highlights."""
    domain = (domain or "").strip().lower()
    if not domain:
        return {"error": "domain required"}
    result = await neighbors("domain", domain, depth=1)
    g = result["graph"]
    node_map = {n["_id"]: n for n in g["nodes"]}
    by_rel: dict[str, int] = {}
    infra_shared: list[str] = []
    for e in g["edges"]:
        by_rel[e["rel"]] = by_rel.get(e["rel"], 0) + 1
        if e["rel"] == "similar_to":
            infra_shared.append(e["dst"])
    center = node_map.get(entity_id("domain", domain), {})
    return {
        "domain": domain,
        "center_found": bool(center),
        "entity": center or None,
        "relationship_counts": by_rel,
        "similar_domains": sorted(set(infra_shared)),
        "node_count": len(g["nodes"]),
        "edge_count": len(g["edges"]),
        "truncated": g.get("truncated") or result["truncated"],
        "caveat": ("Relationships are observed facts or heuristic "
                   "similarity — shared infrastructure does not prove "
                   "common attribution."),
        "graph": g,
    }


async def campaign_graph(campaign_id: str) -> dict[str, Any]:
    """Graph view for a campaign: member domains + shared infrastructure."""
    from campaign_module.service import get_campaign
    campaign = await get_campaign(campaign_id)
    if not campaign:
        return {"error": "campaign not found"}
    member_domains = sorted(set(campaign.get("member_domains") or []))
    node_ids = {entity_id("domain", d) for d in member_domains}
    node_ids.add(entity_id("campaign", campaign_id))
    # pull edges touching member domains (bounded scan)
    all_edges = await find_many(EDGES_COLLECTION, {}, limit=MAX_GRAPH_EDGES * 4)
    relevant = [e for e in all_edges
                if e.get("src") in node_ids or e.get("dst") in node_ids]
    # include shared-infra neighbors of member domains
    extra_ids = set()
    for e in relevant:
        extra_ids.add(e["src"]); extra_ids.add(e["dst"])
    all_nodes = await find_many(ENTITIES_COLLECTION, {}, limit=MAX_GRAPH_NODES * 2)
    nodes = [n for n in all_nodes if n.get("_id") in extra_ids][:MAX_GRAPH_NODES]
    return {
        "campaign_id": campaign_id,
        "member_domains": member_domains,
        "related_campaign_ids": campaign.get("related_campaign_ids") or [],
        "graph": subgraph(nodes, relevant),
    }


async def filter_graph(entity_type: Optional[str] = None,
                       rel_type: Optional[str] = None,
                       confidence: Optional[str] = None,
                       limit: int = 100) -> dict[str, Any]:
    """Filtered graph retrieval with hard limits."""
    limit = max(1, min(limit, MAX_GRAPH_NODES))
    edges = await find_many(EDGES_COLLECTION, {}, limit=MAX_GRAPH_EDGES * 4)
    if rel_type:
        edges = [e for e in edges if e.get("rel") == rel_type]
    if confidence:
        edges = [e for e in edges if e.get("confidence") == confidence]
    node_ids = set()
    for e in edges[:limit * 2]:
        node_ids.add(e["src"]); node_ids.add(e["dst"])
    nodes = await find_many(ENTITIES_COLLECTION, {}, limit=MAX_GRAPH_NODES * 2)
    if entity_type:
        nodes = [n for n in nodes if n.get("type") == entity_type
                 and n.get("_id") in node_ids]
    else:
        nodes = [n for n in nodes if n.get("_id") in node_ids]
    return {"graph": subgraph(nodes[:limit], edges[:limit]),
            "filters": {"entity_type": entity_type, "rel_type": rel_type,
                        "confidence": confidence}}
