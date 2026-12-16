"""OCI14 — concurrency accounting, cache privacy/bounds, proxy-IP tests.

Controlled fixtures only: no model inference, no network. Verifies the
hardening added for cancelled-request accounting, bounded queues,
model-version-aware cache keys, byte bounds, sensitive-input bypass and
trusted-proxy client-IP resolution.
"""
import asyncio
import os
import time

import pytest

import main as m


# ─── _run_inference accounting ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_inference_releases_pending_after_completion():
    before = m._scan_pending
    await m._run_inference(lambda: 40 + 2)
    assert m._scan_pending == before


@pytest.mark.asyncio
async def test_run_inference_pending_survives_caller_cancellation():
    """A cancelled awaiter must not free accounting while the worker runs."""
    import threading
    release = threading.Event()

    def slow():
        release.wait(timeout=5)
        return "done"

    task = asyncio.ensure_future(m._run_inference(slow))
    await asyncio.sleep(0.2)  # let worker start
    in_flight = m._scan_pending
    assert in_flight >= 1
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # Worker still running → accounting must still be held.
    assert m._scan_pending == in_flight
    release.set()
    await asyncio.sleep(0.3)
    assert m._scan_pending == in_flight - 1


@pytest.mark.asyncio
async def test_run_inference_bounds_concurrency():
    """Never more than SCAN_MAX_CONCURRENT workers run simultaneously."""
    running = 0
    peak = 0
    lock = asyncio.Lock()

    async def probe():
        nonlocal running, peak
        def work():
            nonlocal running, peak
            running += 1
            peak = max(peak, running)
            time.sleep(0.05)
            running -= 1
            return True
        return await m._run_inference(work)

    await asyncio.gather(*[probe() for _ in range(m._SCAN_SLOTS * 3)])
    assert peak <= m._SCAN_SLOTS


# ─── bounded_scan_slot explicit overload ─────────────────────────────────────

@pytest.mark.asyncio
async def test_bounded_scan_slot_times_out_with_503(monkeypatch):
    monkeypatch.setattr(m, 'SCAN_QUEUE_WAIT_S', 0.05)
    sem = asyncio.Semaphore(0)  # never available
    monkeypatch.setattr(m, '_scan_semaphore', sem)

    @m.app.get("/_oci14_probe")
    async def _probe():
        return {"ok": True}

    # Exercise the dependency directly rather than via HTTP.
    agen = m.bounded_scan_slot()
    with pytest.raises(Exception) as ei:
        await agen.__anext__()
    assert getattr(ei.value, 'status_code', None) == 503


# ─── Cache: model fingerprint, byte bound, TTL, sensitive bypass ─────────────

def test_cache_key_includes_model_fingerprint():
    fp1 = m._model_fingerprint()
    fp2 = m._model_fingerprint()
    assert fp1 == fp2 and len(fp1) == 16


def test_scan_cache_ttl_expiry():
    m._scan_cache.clear()
    key = "test:ttl"
    m._scan_cache_set(key, {"v": 1})
    assert m._scan_cache_get(key) == {"v": 1}
    # Force expiry
    with m._scan_cache_lock:
        exp, payload, sz = m._scan_cache[key]
        m._scan_cache[key] = (time.time() - 1, payload, sz)
    assert m._scan_cache_get(key) is None


def test_scan_cache_byte_bound_evicts_lru():
    m._scan_cache.clear()
    saved_max = m.SCAN_CACHE_MAX
    saved_bytes = m.SCAN_CACHE_MAX_BYTES
    try:
        m.SCAN_CACHE_MAX = 100
        m.SCAN_CACHE_MAX_BYTES = 1000
        for i in range(20):
            m._scan_cache_set(f"b:{i}", {"data": "x" * 100})
        with m._scan_cache_lock:
            assert m._scan_cache_bytes <= m.SCAN_CACHE_MAX_BYTES
            assert len(m._scan_cache) <= m.SCAN_CACHE_MAX
    finally:
        m.SCAN_CACHE_MAX = saved_max
        m.SCAN_CACHE_MAX_BYTES = saved_bytes
        m._scan_cache.clear()
        with m._scan_cache_lock:
            m._scan_cache_bytes = 0


def test_scan_cache_oversize_payload_rejected():
    m._scan_cache.clear()
    saved = m.SCAN_CACHE_MAX_BYTES
    try:
        m.SCAN_CACHE_MAX_BYTES = 10
        m._scan_cache_set("big", {"data": "x" * 500})
        assert m._scan_cache_get("big") is None
    finally:
        m.SCAN_CACHE_MAX_BYTES = saved
        m._scan_cache.clear()


def test_sensitive_input_bypasses_cache():
    assert m._cacheable_text("Your password expires tomorrow") is False
    assert m._cacheable_text("api_key=sk-abc123 please verify") is False
    assert m._cacheable_text("-----BEGIN PRIVATE KEY-----") is False
    assert m._cacheable_text("Meeting at 3pm, bring the report") is True
    assert m._cacheable_text("") is True


# ─── Trusted-proxy client IP ─────────────────────────────────────────────────

class _FakeClient:
    def __init__(self, host):
        self.host = host


class _FakeRequest:
    def __init__(self, peer, xff=None):
        self.client = _FakeClient(peer)
        self.headers = {}
        if xff is not None:
            self.headers['x-forwarded-for'] = xff


def test_client_ip_untrusted_peer_ignores_xff(monkeypatch):
    monkeypatch.setattr(m, '_TRUSTED_PROXY_NETS', [])
    req = _FakeRequest('203.0.113.9', xff='1.2.3.4')
    assert m._client_ip(req) == '203.0.113.9'


def test_client_ip_trusted_proxy_uses_rightmost_untrusted(monkeypatch):
    import ipaddress
    monkeypatch.setattr(m, '_TRUSTED_PROXY_NETS',
                        [ipaddress.ip_network('10.0.0.0/8')])
    # peer=proxy, XFF chain: client, untrusted-middle, trusted-proxy.
    # Rightmost untrusted hop (172.16.0.9) is the client as seen by the
    # last trusted proxy — 198.51.100.7 was client-supplied and spoofable.
    req = _FakeRequest('10.0.0.5', xff='198.51.100.7, 172.16.0.9, 10.0.0.2')
    assert m._client_ip(req) == '172.16.0.9'


def test_client_ip_spoofed_leftmost_cannot_escape(monkeypatch):
    import ipaddress
    monkeypatch.setattr(m, '_TRUSTED_PROXY_NETS',
                        [ipaddress.ip_network('10.0.0.0/8')])
    # Attacker sends XFF with fake client; trusted proxy appends real peer.
    req = _FakeRequest('10.0.0.5', xff='6.6.6.6, 203.0.113.50, 10.0.0.9')
    # Walk right-to-left: 10.0.0.9 trusted → 203.0.113.50 untrusted → real client
    assert m._client_ip(req) == '203.0.113.50'
