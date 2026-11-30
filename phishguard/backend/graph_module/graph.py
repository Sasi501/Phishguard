"""
PhishGuard — Threat Relationship Graph (pure model, no I/O).

Entities and typed, evidence-carrying edges derived from Campaign DNA v2
fingerprints and Phase II scan contexts. The graph records *observed
relationships and heuristic similarity* — it never asserts shared
attribution. Infrastructure edges are facts about the scanned destination;
``similar_to`` edges carry the campaign classifier's confidence and remain
weak candidates when evidence is thin.

Entity types: domain, ip, nameserver, mx, tls_issuer, brand, campaign,
ti_source, url.
"""

import time
from typing import Any

ENTITY_TYPES = {
    "domain", "ip", "nameserver", "mx", "tls_issuer", "tls_certificate",
    "asn", "brand", "campaign", "ti_source", "url",
}

# Relationship types → (confidence semantics, direction note).
RELATIONSHIP_TYPES = {
    "resolves_to":      "observed_dns",
    "delegated_to":     "observed_dns",
    "has_mx":           "observed_dns",
    "uses_tls_issuer":  "observed_tls",
    "presents_certificate": "observed_tls",
    "belongs_to_asn":   "observed_bgp",
    "brand_associated": "heuristic_signal",
    "member_of":        "observed_campaign",
    "similar_to":       "heuristic_similarity",
    "observed_in_feed": "observed_ti",
    "redirects_to":     "observed_http",
    "form_posts_to":    "observed_http",
}

MAX_NEIGHBOR_DEPTH = 2
MAX_GRAPH_NODES = 200
MAX_GRAPH_EDGES = 500


def entity_id(entity_type: str, value: str) -> str:
    return f"{entity_type}:{(value or '').strip().lower()}"


def make_entity(entity_type: str, value: str, **attrs) -> dict:
    assert entity_type in ENTITY_TYPES, f"unknown entity type {entity_type}"
    return {
        "_id": entity_id(entity_type, value),
        "type": entity_type,
        "value": (value or "").strip().lower(),
        **{k: v for k, v in attrs.items() if v is not None},
        "first_seen": attrs.get("first_seen") or time.time(),
        "last_seen": time.time(),
        "data_availability": attrs.get("data_availability", "available"),
    }


def make_edge(src: str, rel: str, dst: str, evidence: dict,
              confidence: str = "observed", source: str = "scan") -> dict:
    """Canonical edge; ``_id`` dedups undirected infra edges by sorted pair."""
    assert rel in RELATIONSHIP_TYPES, f"unknown relationship {rel}"
    pair = "|".join(sorted([src, dst]))
    return {
        "_id": f"{rel}:{pair}",
        "src": src, "rel": rel, "dst": dst,
        "evidence": evidence,
        "confidence": confidence,          # observed | heuristic | weak_candidate
        "confidence_kind": RELATIONSHIP_TYPES[rel],
        "source": source,
        "first_seen": time.time(),
        "last_seen": time.time(),
    }


def entities_and_edges_from_dna(dna: dict[str, Any],
                                campaign_id: str | None = None) -> tuple[list[dict], list[dict]]:
    """Derive graph elements from a Campaign DNA v2 fingerprint.

    Only features actually present in the fingerprint produce edges — DNA v2
    explicitly marks nameservers/ASN/cert fingerprint as unavailable, so no
    edge is invented for them.
    """
    entities: list[dict] = []
    edges: list[dict] = []

    host = (dna.get("hostname") or "").lower()
    reg = (dna.get("registrable_domain") or host).lower()
    url = dna.get("url") or ""

    domain_node = entity_id("domain", reg or host)
    entities.append(make_entity("domain", reg or host,
                                hostname=host, url=url))
    if url:
        entities.append(make_entity("url", url, registrable_domain=reg))
        edges.append(make_edge(entity_id("url", url), "redirects_to",
                               domain_node, {"via": "scan"}, source="scan"))

    # DNS infrastructure — observed facts.
    for ip in dna.get("resolved_ips") or []:
        nid = entity_id("ip", ip)
        entities.append(make_entity("ip", ip))
        edges.append(make_edge(domain_node, "resolves_to", nid,
                               {"record": "A"}, source="dns"))
    for ns in dna.get("nameservers") or []:
        nid = entity_id("nameserver", ns)
        entities.append(make_entity("nameserver", ns))
        edges.append(make_edge(domain_node, "delegated_to", nid,
                               {"record": "NS"}, source="dns"))
    for mx in dna.get("mx_records") or []:
        nid = entity_id("mx", mx)
        entities.append(make_entity("mx", mx))
        edges.append(make_edge(domain_node, "has_mx", nid,
                               {"record": "MX"}, source="dns"))
    rdns = (dna.get("rdns") or "").strip().lower()
    if rdns:
        nid = entity_id("domain", rdns)
        entities.append(make_entity("domain", rdns, note="reverse_dns"))
        edges.append(make_edge(domain_node, "resolves_to", nid,
                               {"record": "PTR"}, source="dns"))

    # TLS issuer — issuer-level only.
    issuer = (dna.get("ssl_issuer") or "").strip().lower()
    if issuer and issuer != "unknown":
        nid = entity_id("tls_issuer", issuer)
        entities.append(make_entity("tls_issuer", issuer))
        edges.append(make_edge(domain_node, "uses_tls_issuer", nid,
                               {"issuer": issuer}, source="tls"))

    # M31 — certificate fingerprint & ASN (only when actually collected).
    cert_fp = (dna.get("certificate_fingerprint") or "").strip().lower()
    if cert_fp:
        nid = entity_id("tls_certificate", cert_fp)
        entities.append(make_entity("tls_certificate", cert_fp,
                                    issuer=issuer or None))
        edges.append(make_edge(domain_node, "presents_certificate", nid,
                               {"algorithm": "sha256",
                                "fingerprint": cert_fp}, source="tls"))
    for asn in dna.get("asn") or []:
        nid = entity_id("asn", str(asn))
        entities.append(make_entity("asn", str(asn)))
        edges.append(make_edge(domain_node, "belongs_to_asn", nid,
                               {"asn": asn}, source="bgp"))

    # Brand tokens — heuristic association signal, never ownership.
    for brand in dna.get("brand_tokens") or []:
        nid = entity_id("brand", brand)
        entities.append(make_entity("brand", brand))
        edges.append(make_edge(domain_node, "brand_associated", nid,
                               {"basis": "hostname/url token match"},
                               confidence="heuristic", source="dna"))

    # Campaign membership.
    if campaign_id:
        cid = entity_id("campaign", campaign_id)
        entities.append(make_entity("campaign", campaign_id))
        edges.append(make_edge(domain_node, "member_of", cid,
                               {"campaign_id": campaign_id},
                               confidence="observed", source="campaign"))

    # Threat-feed observations.
    for src_name in dna.get("ti_sources") or []:
        nid = entity_id("ti_source", src_name)
        entities.append(make_entity("ti_source", src_name))
        edges.append(make_edge(domain_node, "observed_in_feed", nid,
                               {"feed": src_name}, confidence="observed",
                               source="threat_intel"))

    # Redirect / form-post destinations (bounded — hosts only).
    for host in (dna.get("redirect_hosts") or [])[:10]:
        nid = entity_id("domain", host.lower())
        edges.append(make_edge(domain_node, "redirects_to", nid,
                               {"hop": "redirect_chain"},
                               confidence="observed", source="redirect"))
    for host in (dna.get("form_hosts") or [])[:10]:
        nid = entity_id("domain", host.lower())
        edges.append(make_edge(domain_node, "form_posts_to", nid,
                               {"hop": "form_action"},
                               confidence="observed", source="guardian"))

    # Deduplicate entities/edges by _id.
    uniq_e = {e["_id"]: e for e in entities}
    uniq_r = {r["_id"]: r for r in edges}
    return list(uniq_e.values()), list(uniq_r.values())


def subgraph(nodes: list[dict], edges: list[dict],
             max_nodes: int = MAX_GRAPH_NODES,
             max_edges: int = MAX_GRAPH_EDGES) -> dict:
    """Bounded graph payload — hard caps prevent unbounded expansion."""
    nodes = nodes[:max_nodes]
    keep = {n["_id"] for n in nodes}
    bounded = [e for e in edges if e["src"] in keep and e["dst"] in keep][:max_edges]
    return {"nodes": nodes, "edges": bounded,
            "truncated": len(nodes) >= max_nodes or len(edges) > max_edges}
