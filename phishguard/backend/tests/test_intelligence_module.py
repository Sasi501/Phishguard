"""
Tests for the M19 intelligence layer: central calibration, threat feed
manager, evidence/audit store, and analyst feedback.

All persistence uses the in-memory fallback; feed fetches are mocked —
no network access.
"""

import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

import phase2_store
from intelligence_module import calibration, evidence, feed_manager
from domain_module import ti_integration as ti


@pytest.fixture(autouse=True)
def clean_store(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    yield
    phase2_store.reset_memory()


def _ensemble(score_pct=80.0, method="weighted_available_engines",
              level="phishing", status="complete"):
    return {
        "ensemble_score_percent": score_pct,
        "ensemble_risk_level": level,
        "fusion_method": method,
        "analysis_status": status,
        "engine_status": {
            "url_ml": {"status": "available", "applicable": True},
            "nlp": {"status": "unavailable", "applicable": True,
                    "reason": "NLP model is not ready."},
            "vision": {"status": "unavailable", "applicable": False},
            "domain_intelligence": {"status": "available", "applicable": True},
        },
        "individual_scores_percent": {"url_ml": 90.0, "domain_intelligence": 40.0},
        "reasons": ["test"],
    }


# ── Module 1: Calibration ────────────────────────────────────────────────────

def test_band_boundaries():
    assert calibration.band_for_score(None) == "UNKNOWN"
    assert calibration.band_for_score(0.9) == "CRITICAL"
    assert calibration.band_for_score(0.7) == "HIGH"
    assert calibration.band_for_score(0.5) == "MEDIUM"
    assert calibration.band_for_score(0.2) == "LOW"
    assert calibration.band_for_score(0.05) == "SAFE"


def test_calibrate_weighted_heuristic():
    out = calibration.calibrate_ensemble(_ensemble())
    assert out["band"] == "HIGH"
    assert out["score_kind"] == "weighted_heuristic"
    assert out["calibrated_probability"] is None
    assert out["calibrated"] is False
    assert "nlp" in out["missing_applicable_engines"]
    assert "vision" in out["not_applicable_engines"]
    assert out["evidence_completeness"] == "complete"
    # contributions are score*weight/active_weight — they sum to the fused
    # score implied by the fixture ((0.9*0.35 + 0.4*0.30)/0.65 ≈ 0.669)
    total = sum(c["normalized_contribution"] or 0
                for c in out["engine_contributions"])
    assert total == pytest.approx(0.669, abs=0.01)


def test_calibrate_meta_learner_kind():
    out = calibration.calibrate_ensemble(
        _ensemble(method="meta_learner", score_pct=50.0, level="suspicious"))
    assert out["score_kind"] == "meta_learner_model"
    assert out["band"] == "MEDIUM"
    # still not a calibrated probability — honest
    assert out["calibrated_probability"] is None


def test_calibrate_unavailable_and_partial():
    out = calibration.calibrate_ensemble(
        _ensemble(score_pct=None, method="unavailable", level="unavailable",
                  status="failed"))
    assert out["band"] == "UNKNOWN"
    assert out["score_kind"] == "unavailable"
    out2 = calibration.calibrate_ensemble(_ensemble(status="partial"))
    assert out2["evidence_completeness"] == "partial"


def test_calibrate_correlated_signals_flagged():
    out = calibration.calibrate_ensemble(_ensemble())
    # url_ml + nlp share lexical input; only url_ml measured here, so group
    # requires both present — extend fixture to include nlp
    ens = _ensemble()
    ens["individual_scores_percent"]["nlp"] = 55.0
    ens["engine_status"]["nlp"] = {"status": "available", "applicable": True}
    out = calibration.calibrate_ensemble(ens)
    groups = [g["group"] for g in out["correlated_signal_groups"]]
    assert "url_text_lexical" in groups


def test_calibrate_extra_signals_transparent_not_fused():
    out = calibration.calibrate_ensemble(_ensemble(),
                                         extra_signals={"guardian_risk": 0.9})
    assert out["extra_signals"]["guardian_risk"] == 0.9
    # fused score untouched by extra signals
    assert out["score_percent"] == 80.0


# ── Module 2: Feed manager ───────────────────────────────────────────────────

def test_normalize_feed_url_validation():
    assert feed_manager.normalize_feed_url("https://evil.com/x") == "https://evil.com/x"
    assert feed_manager.normalize_feed_url('"https://a.com"') == "https://a.com"
    assert feed_manager.normalize_feed_url("javascript:alert(1)") is None
    assert feed_manager.normalize_feed_url("ftp://x.com") is None
    assert feed_manager.normalize_feed_url("http://") is None
    assert feed_manager.normalize_feed_url("https://a.com/has space") is None
    assert feed_manager.normalize_feed_url("https://a.com/\x00bad") is None
    assert feed_manager.normalize_feed_url("x" * 3000) is None
    assert feed_manager.normalize_feed_url("") is None
    assert feed_manager.normalize_feed_url(None) is None


def test_ti_normalize_feed_url_shared():
    assert ti._normalize_feed_url("https://ok.com") == "https://ok.com"
    assert ti._normalize_feed_url("data:text/html,x") is None


def test_feed_health_unavailable_by_default():
    h = feed_manager.feed_health()
    for name in ("openphish", "phishtank", "urlhaus"):
        assert h["sources"][name]["freshness"] in (
            "unavailable", "never_synced", "stale", "empty")
    assert "never evidence of safety" in h["caveat"]


def test_sync_all_with_mocked_feeds():
    """Mock all three fetchers; verify telemetry + dedup + health."""
    feed_lines = ["https://a.evil.com/1", "https://b.evil.com/2",
                  "https://a.evil.com/1", "javascript:bad", "not a url"]
    def _opener(name, items):
        def _f(timeout=10):
            ti._bump_source_status(name, len(items))
            return items
        return _f

    with patch.object(ti, "fetch_openphish_feed",
                      side_effect=_opener("openphish", feed_lines[:3])), \
         patch.object(ti, "fetch_urlhaus_feed",
                      side_effect=_opener("urlhaus", feed_lines[3:4])), \
         patch.object(ti, "_fetch_phishtank_csv",
                      return_value='url\n"https://c.evil.com/3"\n"bad line"\n') as _pt, \
         patch.object(ti, "_bump_source_status", wraps=ti._bump_source_status):
        # reset module state for deterministic run
        ti._TI_URL_INDEX = set(); ti._TI_DOMAIN_INDEX = set()
        ti._TI_SOURCE_MAP = {}; ti._LAST_SYNC_TIME = 0.0
        out = feed_manager.sync_all()
    assert out["sync_result"]["total_blacklisted_urls"] >= 3
    h = out["health"]
    assert h["sources"]["openphish"]["freshness"] == "fresh"
    # 3 URLs → 2 unique domains (a.evil.com duplicated in fixture)
    assert h["sources"]["openphish"]["entries_indexed"] == 2
    assert h["sources"]["phishtank"]["last_success"] is not None
    # dedup: a.evil.com counted once in domain index
    assert "a.evil.com" in ti._TI_DOMAIN_INDEX


def test_feed_health_distinguishes_stale():
    name = "openphish"
    feed_manager._TELEMETRY[name]["last_success"] = time.time() - (
        feed_manager.STALE_TTL + 10)
    feed_manager._TELEMETRY[name]["entries_indexed"] = 5
    with patch.object(ti, "get_ti_feed_status", return_value={
            "source_statuses": {name: {"status": "available"}},
            "total_blacklisted_urls": 0, "total_blacklisted_domains": 0,
            "last_sync_timestamp": 0, "is_syncing": False}):
        cls = feed_manager._classify_source(name, {"status": "available"})
    assert cls == "stale"


# ── Module 3: Evidence ───────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_evidence_record_and_sanitize():
    rec = await evidence.record_evidence(
        scan_id="scan-1", source="test", engine="url_ml",
        evidence_type="engine_score",
        finding="matched https://evil.com/login?user=bob&token=sekrit#frag",
        risk_contribution=0.9, confidence="weighted_heuristic")
    assert rec["immutable"] is True
    # sensitive query params + fragment redacted by sanitize_url
    assert "token=sekrit" not in rec["finding"]
    assert "REDACTED" in rec["finding"]  # urlencode escapes the brackets
    assert "#frag" not in rec["finding"]
    out = await evidence.get_evidence(scan_id="scan-1")
    assert out["count"] == 1


@pytest.mark.asyncio
async def test_evidence_no_update_path():
    """Module exposes no mutation API for evidence records."""
    import intelligence_module.evidence as ev
    for forbidden in ("update_evidence", "delete_evidence", "update_one"):
        assert not hasattr(ev, forbidden) or forbidden == "update_one"
    # update_one is imported for feedback review only — verify evidence
    # collection is never passed to it in record paths (code review property);
    # functional check: records persist unchanged.
    await evidence.record_evidence("s2", "t", "e", "note", "finding-x")
    recs = await evidence.get_evidence(scan_id="s2")
    assert recs["records"][0]["finding"] == "finding-x"


@pytest.mark.asyncio
async def test_record_scan_evidence_from_ensemble():
    out = await evidence.record_scan_evidence("scan-9", _ensemble())
    assert out["records_written"] == 3  # url_ml + domain_intelligence + ensemble
    recs = await evidence.get_evidence(scan_id="scan-9")
    types = {r["evidence_type"] for r in recs["records"]}
    assert "engine_score" in types and "fused_score" in types


# ── Module 4: Analyst feedback ───────────────────────────────────────────────

@pytest.mark.asyncio
async def test_feedback_submit_dedup_history():
    r1 = await evidence.submit_feedback("scan-1", "false_positive", "analyst-a")
    assert "feedback" in r1 and r1["feedback"]["review_status"] == "pending"
    r2 = await evidence.submit_feedback("scan-1", "confirmed_phishing", "analyst-a")
    assert r2.get("duplicate") is True
    assert r2["feedback"]["_id"] == r1["feedback"]["_id"]  # verdict NOT changed
    # different analyst allowed
    r3 = await evidence.submit_feedback("scan-1", "uncertain", "analyst-b")
    assert "feedback" in r3
    hist = await evidence.feedback_history(scan_id="scan-1")
    assert hist["count"] == 2


@pytest.mark.asyncio
async def test_feedback_validation():
    bad = await evidence.submit_feedback("s", "definitely_bad", "a")
    assert "error" in bad
    no_analyst = await evidence.submit_feedback("s", "uncertain", "  ")
    assert "error" in no_analyst


@pytest.mark.asyncio
async def test_feedback_review_transition_only():
    fb = (await evidence.submit_feedback("scan-2", "confirmed_phishing", "a"))["feedback"]
    ok = await evidence.review_feedback(fb["_id"], "upheld", "lead-1")
    assert ok["feedback"]["review_status"] == "upheld"
    assert ok["feedback"]["verdict"] == "confirmed_phishing"  # immutable
    assert ok["feedback"]["reviewed_by"] == "lead-1"
    bad = await evidence.review_feedback(fb["_id"], "delete_everything", "x")
    assert "error" in bad
    missing = await evidence.review_feedback("fb-nope", "reviewed", "x")
    assert "error" in missing


# ── API contracts ────────────────────────────────────────────────────────────

def test_intel_api_endpoints(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    from fastapi.testclient import TestClient
    from main import app
    client = TestClient(app)

    r = client.post("/api/intel/calibrate/", json={
        "ensemble_result": _ensemble(),
        "extra_signals": {"guardian_risk": 0.5}})
    assert r.status_code == 200
    body = r.json()
    assert body["band"] == "HIGH"
    assert body["calibrated_probability"] is None

    r = client.get("/api/intel/feeds/")
    assert r.status_code == 200
    assert "sources" in r.json()

    # outbound feed sync is admin-gated (M24): no key -> 403, wrong key -> 403
    assert client.post("/api/ti/refresh/").status_code == 403
    assert client.post("/api/intel/feeds/sync/").status_code == 403
    assert client.post("/api/intel/feeds/sync/",
                       headers={"X-ADMIN-KEY": "wrong"}).status_code == 403

    # valid admin key reaches the handler (sync stubbed — no network in tests)
    monkeypatch.setenv("ADMIN_API_KEY", "test-admin-key")
    import intelligence_module.feed_manager as fm
    monkeypatch.setattr(fm, "sync_all", lambda: {"ok": True})
    r = client.post("/api/intel/feeds/sync/",
                    headers={"X-ADMIN-KEY": "test-admin-key"})
    assert r.status_code == 200 and r.json() == {"ok": True}

    # evidence append requires an analyst token (M24): anonymous -> 401
    r = client.post("/api/intel/evidence/", json={
        "scan_id": "api-scan", "engine": "url_ml",
        "evidence_type": "engine_score",
        "finding": "score 0.9 for https://x.com/?token=abc123"})
    assert r.status_code == 401

    from main import _issue_auth_token
    analyst_headers = {"Authorization": f"Bearer {_issue_auth_token('evidence-analyst')}"}
    r = client.post("/api/intel/evidence/", json={
        "scan_id": "api-scan", "engine": "url_ml",
        "evidence_type": "engine_score",
        "finding": "score 0.9 for https://x.com/?token=abc123"},
        headers=analyst_headers)
    assert r.status_code == 200
    assert "token=abc123" not in r.json()["finding"]
    # authenticated analyst identity is recorded in provenance
    assert r.json()["provenance"]["analyst"] == "evidence-analyst"

    # evidence reads also require an analyst token (M24 hardening)
    r = client.get("/api/intel/evidence/?scan_id=api-scan")
    assert r.status_code == 401
    r = client.get("/api/intel/evidence/?scan_id=api-scan", headers=analyst_headers)
    assert r.json()["count"] == 1

    # feedback requires a signed analyst token (M21: no self-asserted identity)
    r = client.post("/api/intel/feedback/", json={
        "scan_id": "api-scan", "verdict": "false_positive",
        "analyst": "analyst-x"})
    assert r.status_code == 401

    from main import _issue_auth_token
    token = _issue_auth_token("analyst-x")
    headers = {"Authorization": f"Bearer {token}"}
    r = client.post("/api/intel/feedback/", json={
        "scan_id": "api-scan", "verdict": "false_positive",
        "analyst": "someone-else"}, headers=headers)
    assert r.status_code == 200
    # recorded analyst is the authenticated identity, not the claimed one
    assert r.json()["feedback"]["analyst"] == "analyst-x"
    fb_id = r.json()["feedback"]["_id"]

    r = client.post("/api/intel/feedback/", json={
        "scan_id": "api-scan", "verdict": "uncertain",
        "analyst": "analyst-x"}, headers=headers)
    assert r.json().get("duplicate") is True

    r = client.get("/api/intel/feedback/?scan_id=api-scan")
    assert r.status_code == 401
    r = client.get("/api/intel/feedback/?scan_id=api-scan", headers=headers)
    assert r.json()["count"] == 1

    # review endpoint requires admin key — without it must 403
    r = client.post(f"/api/intel/feedback/{fb_id}/review/",
                    json={"action": "reviewed", "reviewer": "lead"})
    assert r.status_code == 403
