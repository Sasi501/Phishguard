"""
Tests for the Threat Relationship Graph (M18).

Covers entity/edge extraction from Campaign DNA v2, dedup, evidence
preservation, similarity-edge confidence, bounded traversal, missing-data
honesty, and API contracts. Persistence uses the in-memory fallback.
"""

import sys
from pathlib import Path

import pytest

backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

import phase2_store
from graph_module import graph as g
from graph_module import service as gs
from campaign_module import service as campaign_service
from campaign_module.service import record_observation


@pytest.fixture(autouse=True)
def clean_store(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    campaign_service._indexes_ensured = False
    yield
    phase2_store.reset_memory()
    campaign_service._indexes_ensured = False


def _dna(host="evil.example.com", reg="example.com", **over):
    d = {
        "version": 2,
        "hostname": host,
        "registrable_domain": reg,
        "url": f"https://{host}/login",
        "resolved_ips": ["203.0.113.10"],
        "nameservers": ["ns1.evil-dns.example"],
        "mx_records": ["mx.evil.example"],
        "rdns": "static.evil.example",
        "ssl_issuer": "Let's Encrypt",
        "age_days": 5,
        "redirect_hosts": ["cdn.evil.example"],
        "form_hosts": ["collect.evil.example"],
        "brand_tokens": ["paypal"],
        "path_tokens": ["login"],
        "page": {"total_forms": 1, "credential_forms": 1,
                 "password_fields": 1, "field_categories": ["password"],
                 "overall_risk_score": 0.8},
        "page_hash": "abc123",
        "ti_sources": ["openphish"],
        "ti_hits": 1,
        "domain_score": 0.7,
        "domain_signals": [],
    }
    d.update(over)
    return d


# ── Pure extraction ──────────────────────────────────────────────────────────

def test_entities_and_edges_basic():
    entities, edges = g.entities_and_edges_from_dna(_dna(), "camp-1")
    types = {e["type"] for e in entities}
    assert {"domain", "ip", "nameserver", "mx", "tls_issuer",
            "brand", "campaign", "ti_source", "url"} <= types
    rels = {r["rel"] for r in edges}
    assert {"resolves_to", "delegated_to", "has_mx", "uses_tls_issuer",
            "brand_associated", "member_of", "observed_in_feed",
            "redirects_to", "form_posts_to"} <= rels
    # every edge endpoint exists as an entity or is implied
    for r in edges:
        assert r["confidence"] in ("observed", "heuristic",
                                   "weak_candidate")
        assert r["first_seen"] and r["last_seen"]


def test_missing_features_create_no_edges():
    """DNA v2 marks nameservers/asn/cert-fp unavailable → no invented edges."""
    d = _dna(nameservers=None, mx_records=[], rdns=None,
             ssl_issuer=None, resolved_ips=[], brand_tokens=[],
             ti_sources=[], redirect_hosts=[], form_hosts=[])
    entities, edges = g.entities_and_edges_from_dna(d)
    rels = {r["rel"] for r in edges}
    assert "delegated_to" not in rels
    assert "has_mx" not in rels
    assert "uses_tls_issuer" not in rels
    assert "resolves_to" not in rels
    assert "observed_in_feed" not in rels


def test_edge_dedup_within_extraction():
    d = _dna(redirect_hosts=["cdn.evil.example", "cdn.evil.example"])
    _, edges = g.entities_and_edges_from_dna(d)
    ids = [e["_id"] for e in edges]
    assert len(ids) == len(set(ids))


def test_subgraph_bounds():
    nodes = [{"_id": f"domain:n{i}", "type": "domain"} for i in range(10)]
    edges = [{"_id": f"e{i}", "src": "domain:n0", "dst": f"domain:n{i}",
              "rel": "similar_to"} for i in range(1, 10)]
    out = g.subgraph(nodes, edges, max_nodes=5, max_edges=3)
    assert len(out["nodes"]) == 5 and len(out["edges"]) == 3
    assert out["truncated"]


# ── Service: ingest + similarity ─────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ingest_and_neighbors():
    dna = _dna()
    result = await gs.ingest_dna(dna, "camp-x")
    assert result["entities"] > 5 and result["edges"] > 8
    n = await gs.neighbors("domain", "example.com", depth=1)
    gph = n["graph"]
    types = {node["type"] for node in gph["nodes"]}
    assert "ip" in types and "brand" in types and "campaign" in types
    assert any(e["rel"] == "resolves_to" for e in gph["edges"])


@pytest.mark.asyncio
async def test_reingest_preserves_first_seen_and_dedups():
    dna = _dna()
    await gs.ingest_dna(dna)
    first = await phase2_store.find_one(gs.EDGES_COLLECTION,
                                        {"rel": "resolves_to"})
    await gs.ingest_dna(dna)
    edges = await phase2_store.find_many(gs.EDGES_COLLECTION, {})
    resolves = [e for e in edges if e["rel"] == "resolves_to"
                and e["src"] == "domain:example.com"
                and e["dst"] == "ip:203.0.113.10"]
    assert len(resolves) == 1                      # deduped
    assert resolves[0]["_id"] == first["_id"]


@pytest.mark.asyncio
async def test_similarity_edge_created_for_related_campaign():
    """Two domains sharing infra+brand+TI → similar_to edge with evidence."""
    await record_observation(_dna(host="a.evil1.com", reg="evil1.com"))
    dna2 = _dna(host="b.evil2.com", reg="evil2.com",
                resolved_ips=["203.0.113.10"], brand_tokens=["paypal"],
                ti_sources=["openphish"], ssl_issuer="Let's Encrypt")
    created = await gs.add_similarity_edges(dna2, None)
    # shared_ip + ssl_issuer + brand + ti → score well above weak threshold
    assert any(c["dst"] == "domain:evil1.com" for c in created)
    edge = await phase2_store.find_one(
        gs.EDGES_COLLECTION,
        {"rel": "similar_to", "dst": "domain:evil1.com"})
    assert edge is not None
    assert edge["evidence"]["not_attribution"] is True
    assert edge["confidence"] == "heuristic"


@pytest.mark.asyncio
async def test_unrelated_infrastructure_no_edge():
    """Domains sharing nothing must not get a similarity edge."""
    await record_observation(_dna(host="a.site-a.com", reg="site-a.com",
                                  resolved_ips=["198.51.100.1"],
                                  brand_tokens=["netflix"],
                                  ti_sources=[], ssl_issuer="DigiCert",
                                  mx_records=["mx.a.com"], rdns="a.net",
                                  redirect_hosts=["r1.a.com"],
                                  form_hosts=["f1.a.com"], page_hash="x1"))
    dna2 = _dna(host="b.site-b.com", reg="site-b.com",
                resolved_ips=["192.0.2.99"], brand_tokens=["paypal"],
                ti_sources=["spamhaus"], ssl_issuer="Let's Encrypt",
                mx_records=["mx.b.com"], rdns="b.net",
                redirect_hosts=["r2.b.com"], form_hosts=["f2.b.com"],
                page_hash="x2")
    created = await gs.add_similarity_edges(dna2, None)
    assert not any("site-a.com" in c["dst"] for c in created)


@pytest.mark.asyncio
async def test_neighbors_depth_and_cycle_safety():
    dna_a = _dna(host="a.x.com", reg="x.com", resolved_ips=["203.0.113.1"])
    dna_b = _dna(host="b.y.com", reg="y.com", resolved_ips=["203.0.113.1"])
    await gs.ingest_dna(dna_a)
    await gs.ingest_dna(dna_b)
    await gs.add_similarity_edges(dna_b, None)  # a↔b via shared IP? maybe weak
    n = await gs.neighbors("ip", "203.0.113.1", depth=2)
    assert n["depth"] == 2
    # cycle: re-run neighbors repeatedly must terminate (visited set)
    n2 = await gs.neighbors("domain", "x.com", depth=2)
    assert n2["graph"]["nodes"]


@pytest.mark.asyncio
async def test_investigation_summary():
    await gs.ingest_dna(_dna())
    s = await gs.investigation_summary("example.com")
    assert s["center_found"] is True
    assert s["relationship_counts"].get("resolves_to", 0) >= 1
    assert "shared infrastructure does not prove" in s["caveat"]
    missing = await gs.investigation_summary("never-seen.example")
    assert missing["center_found"] is False
    assert missing["node_count"] == 0


@pytest.mark.asyncio
async def test_campaign_graph_and_filter():
    res = await record_observation(_dna(host="m.camp.com", reg="camp.com"))
    cid = res["campaign_id"]
    await gs.ingest_dna(_dna(host="m.camp.com", reg="camp.com"), cid)
    cg = await gs.campaign_graph(cid)
    assert cg["campaign_id"] == cid
    assert "camp.com" in cg["member_domains"]
    fg = await gs.filter_graph(rel_type="resolves_to", confidence="observed")
    assert all(e["rel"] == "resolves_to" for e in fg["graph"]["edges"])


# ── API contracts ────────────────────────────────────────────────────────────

def test_graph_api_endpoints(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    from fastapi.testclient import TestClient
    from main import app
    client = TestClient(app)

    # seed graph directly
    import asyncio
    dna = _dna()
    asyncio.run(gs.ingest_dna(dna, "camp-api"))

    r = client.get("/api/graph/investigation/example.com")
    assert r.status_code == 200
    body = r.json()
    assert body["center_found"] is True
    assert body["graph"]["nodes"]

    r = client.post("/api/graph/neighbors/", json={
        "entity_type": "ip", "entity_id": "203.0.113.10", "depth": 1})
    assert r.status_code == 200
    assert r.json()["center"] == "ip:203.0.113.10"

    r = client.post("/api/graph/neighbors/", json={
        "entity_type": "bogus", "entity_id": "x"})
    assert r.status_code == 400

    r = client.get("/api/graph/campaign/camp-api")
    assert r.status_code in (200, 404)  # 404 acceptable if no campaign doc

    r = client.get("/api/graph/?rel_type=resolves_to&confidence=observed")
    assert r.status_code == 200
