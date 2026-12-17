"""OCI29 — residual security/reliability regression tests.

Covers the fixes landed in OCI29:
* queued-future cancellation releases inference-pool accounting
* pool admission bound + InferenceBusy
* fusion engine workers route through the shared pool (InferenceBusy ->
  honest engine error, never a crash or silent skip)
* vision cache payload redacts raw OCR text/URLs
* archive_guard rejects symlink/special-file zip members
* ML_SHAP_ENABLED=0 yields honest empty explanations
* _internal_error preserves deliberate HTTP statuses
"""
import asyncio
import io
import os
import threading
import time
import zipfile
from unittest.mock import AsyncMock, patch

import pytest

import main as m
from infra_module import inference_pool as pool


# ─── inference_pool accounting ───────────────────────────────────────────────

@pytest.mark.asyncio
async def test_pool_pending_returns_to_baseline_after_work():
    before = pool.pending_count()
    assert await pool.run_inference(lambda: 21 * 2) == 42
    assert pool.pending_count() == before


@pytest.mark.asyncio
async def test_pool_queued_future_cancellation_releases_pending():
    """A future cancelled while still QUEUED never runs _work — the
    submitter must release the admission count (OCI29 defect fix)."""
    before = pool.pending_count()
    blockers = []
    release = threading.Event()

    def block():
        release.wait(timeout=10)
        return "b"

    # Occupy every worker so the target stays queued.
    for _ in range(pool.MAX_WORKERS):
        blockers.append(asyncio.ensure_future(pool.run_inference(block)))
    await asyncio.sleep(0.3)
    assert pool.pending_count() >= pool.MAX_WORKERS

    async def target():
        return await pool.run_inference(lambda: "never")

    task = asyncio.ensure_future(target())
    await asyncio.sleep(0.2)  # let it enqueue
    queued_pending = pool.pending_count()
    assert queued_pending > before
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # Give the cancellation path a moment, then verify accounting freed.
    await asyncio.sleep(0.2)
    release.set()
    await asyncio.gather(*blockers, return_exceptions=True)
    await asyncio.sleep(0.2)
    assert pool.pending_count() == before


@pytest.mark.asyncio
async def test_pool_admission_bound_raises_busy():
    release = threading.Event()
    inflight = []

    def block():
        release.wait(timeout=10)
        return "b"

    total = pool.MAX_WORKERS + pool.QUEUE_MAX
    try:
        for _ in range(total):
            inflight.append(asyncio.ensure_future(pool.run_inference(block)))
        await asyncio.sleep(0.4)
        with pytest.raises(pool.InferenceBusy):
            await pool.run_inference(lambda: "x", wait_s=0.05)
    finally:
        release.set()
        await asyncio.gather(*inflight, return_exceptions=True)
        await asyncio.sleep(0.2)
    assert pool.pending_count() == 0 or pool.pending_count() <= 0


# ─── fusion engine workers share the pool ────────────────────────────────────

@pytest.mark.asyncio
async def test_fusion_engine_pool_busy_marks_engine_error():
    """InferenceBusy inside an engine call must degrade to an honest
    engine_status error — never crash the scan or fake a score."""
    from ensemble_module import fusion_engine
    from contextlib import ExitStack
    from unittest.mock import patch

    async def boom(fn, *a, **k):
        raise pool.InferenceBusy("capacity")

    with ExitStack() as stack:
        stack.enter_context(patch.multiple(
            fusion_engine, ML_READY=True, NLP_READY=False,
            VISION_READY=False, DOMAIN_READY=False))
        stack.enter_context(patch(
            "detector.hitl_service.check_hitl_override",
            new=AsyncMock(return_value=None)))
        stack.enter_context(patch.object(
            fusion_engine._inference_pool, "run_inference",
            side_effect=boom))
        res = await fusion_engine.calculate_ensemble_score(
            "https://example.com/", text=None, image_bytes=None)
    assert res["engine_status"]["url_ml"]["status"] == "error"
    assert "capacity" in res["engine_status"]["url_ml"]["reason"]
    # No engines measured -> honest failure, not a fabricated verdict.
    assert res["analysis_status"] == "failed"
    assert res["ensemble_score_percent"] is None


# ─── vision cache redaction ──────────────────────────────────────────────────

def test_vision_cache_payload_redacts_ocr_text():
    result = {
        "vision_score": 0.4,
        "visual_intel": {
            "features": {
                "ocr": {"status": "completed",
                        "text_excerpt": "SSN 123-45-6789 secret body",
                        "mean_score": 0.9},
                "ocr_urls": ["https://exfil.example/x"],
                "palette": {"score": 0.5},
            }
        },
    }
    payload = m._vision_cache_payload(result)
    ocr = payload["visual_intel"]["features"]["ocr"]
    assert ocr["text_excerpt"] == ""
    assert ocr["cache_redacted"] is True
    assert ocr["text_excerpt_chars"] == len("SSN 123-45-6789 secret body")
    assert payload["visual_intel"]["features"]["ocr_urls"] == []
    assert payload["visual_intel"]["features"]["palette"]["score"] == 0.5
    # Original (fresh response) untouched.
    assert result["visual_intel"]["features"]["ocr"]["text_excerpt"].startswith("SSN")


def test_vision_cache_payload_handles_missing_visual_intel():
    payload = m._vision_cache_payload({"vision_score": 0.1})
    assert payload["vision_score"] == 0.1


# ─── archive guard: symlink / special members ────────────────────────────────

def _zip_with_mode(name: str, mode_bits: int) -> bytes:
    buf = io.BytesIO()
    zi = zipfile.ZipInfo(name)
    zi.external_attr = (mode_bits << 16) | 0o600
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(zi, b"x")
    return buf.getvalue()


def test_archive_guard_rejects_symlink_member():
    from document_module.archive_guard import inspect_zip
    data = _zip_with_mode("word/media/evil.png", 0o120777)  # S_IFLNK
    res = inspect_zip(data)
    assert res["ok"] is False
    assert any(e.startswith("symlink_member") for e in res["errors"])


def test_archive_guard_rejects_device_member():
    from document_module.archive_guard import inspect_zip
    data = _zip_with_mode("word/media/dev", 0o020666)  # S_IFCHR
    res = inspect_zip(data)
    assert res["ok"] is False
    assert any(e.startswith("special_file_member") for e in res["errors"])


def test_archive_guard_accepts_regular_zip():
    from document_module.archive_guard import inspect_zip
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", b"<Types/>")
        z.writestr("word/document.xml", b"<w/>")
    res = inspect_zip(buf.getvalue())
    assert res["ok"] is True


# ─── ML SHAP honesty ─────────────────────────────────────────────────────────

def test_ml_shap_disabled_returns_empty_explanations():
    """ML_SHAP_ENABLED=0 → shap_features [] (honest 'no explanation'),
    never a silent importance substitution."""
    from ml.ml_service import predict_url
    with patch.dict(os.environ, {"ML_SHAP_ENABLED": "0"}):
        res = predict_url("https://example.com/path?q=1")
    assert res["shap_features"] == []
    assert 0.0 <= res["ml_score"] <= 1.0


# ─── copilot worker shares the pool ──────────────────────────────────────────

@pytest.mark.asyncio
async def test_copilot_run_blocking_uses_inference_pool():
    """soc copilot LLM calls must go through the bounded pool — the old
    run_in_executor(None, ...) used the unbounded default executor."""
    from soc_module import copilot
    seen = {}

    async def fake_run(fn, *a, **k):
        seen["fn"] = fn
        return "llm-answer"

    with patch.object(pool, "run_inference", side_effect=fake_run):
        out = await copilot._run_blocking(lambda x: x + 1, 41)
    assert out == "llm-answer"
    assert seen["fn"](41) == 42


@pytest.mark.asyncio
async def test_copilot_run_blocking_busy_returns_none_for_fallback():
    """InferenceBusy must degrade to the deterministic fallback, not 500."""
    from soc_module import copilot

    async def busy(fn, *a, **k):
        raise pool.InferenceBusy("capacity")

    with patch.object(pool, "run_inference", side_effect=busy):
        assert await copilot._run_blocking(lambda: "x") is None


# ─── no unaccounted to_thread in engine paths ────────────────────────────────

def test_no_asyncio_to_thread_in_fusion_or_main_inference_paths():
    """Regression guard: engine workers must not bypass the shared pool via
    asyncio.to_thread (unbounded default executor, no pending accounting)."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    for rel in ("ensemble_module/fusion_engine.py", "main.py",
                "infra_module/service.py", "soc_module/copilot.py"):
        src = (root / rel).read_text(encoding="utf-8")
        # Comments/docstrings may mention the old pattern; flag only calls.
        assert "await asyncio.to_thread(" not in src, rel
        assert "run_in_executor(None" not in src, rel


# ─── _internal_error preserves HTTP statuses ─────────────────────────────────

def test_internal_error_preserves_http_exception():
    from fastapi import HTTPException
    exc = HTTPException(status_code=503, detail="busy")
    out = m._internal_error(exc)
    assert out.status_code == 503
    assert out.detail == "busy"
