"""OCI29 — shared bounded inference executor with true work accounting.

Single process-wide pool for ALL CPU/network-bound engine work (ensemble
engine workers, infra collection, feed sync, OCR-adjacent helpers). One
bound covers every caller — previously ``asyncio.to_thread`` inside
``fusion_engine`` bypassed ``main._scan_pending`` entirely and spawned
unbounded default-executor threads.

Accounting contract:
- ``_pending`` counts items admitted to the executor (running + queued).
- It is incremented BEFORE submit and decremented inside the worker's
  ``finally`` — i.e. only when work ACTUALLY finishes.
- If the queued future is cancelled before it ever runs (client disconnect
  propagating through ``asyncio.wrap_future`` or executor shutdown), the
  worker never executes, so the submitter releases the count itself —
  guarded by ``cf.cancelled()`` which is terminal and only true when the
  work never started. No double-decrement is possible.
- Shutdown: ``begin_shutdown`` rejects new admissions immediately;
  ``drain`` waits (bounded) for in-flight work; ``shutdown`` cancels
  still-queued futures.
"""
from __future__ import annotations

import asyncio
import os
import threading
from concurrent.futures import ThreadPoolExecutor

# Same knobs main.py historically exposed — keep names/semantics.
MAX_WORKERS = max(int(os.environ.get('SCAN_MAX_CONCURRENT', '4')), 1)
QUEUE_MAX = int(os.environ.get('SCAN_QUEUE_MAX', str(MAX_WORKERS * 4)))
WAIT_S = float(os.environ.get('SCAN_QUEUE_WAIT_SECONDS', '15'))
DRAIN_S = float(os.environ.get('SCAN_SHUTDOWN_DRAIN_SECONDS', '30'))

_executor = ThreadPoolExecutor(
    max_workers=MAX_WORKERS, thread_name_prefix='pg-infer')
_pending = 0
_pending_lock = threading.Lock()
_shutting_down = False


class InferenceBusy(Exception):
    """Admission queue full or shutdown in progress."""


def pending_count() -> int:
    with _pending_lock:
        return _pending


def is_shutting_down() -> bool:
    return _shutting_down


async def run_inference(fn, *args, wait_s: float | None = None, **kwargs):
    """Run ``fn`` on the bounded pool with admission control.

    ``wait_s`` overrides the admission wait (defaults to WAIT_S) so callers
    can keep their own configurable knob. Raises ``InferenceBusy`` when the
    queue is full or shutdown began.
    """
    global _pending
    loop = asyncio.get_running_loop()
    deadline = loop.time() + (WAIT_S if wait_s is None else wait_s)
    while True:
        with _pending_lock:
            if _shutting_down:
                raise InferenceBusy('Inference pool is shutting down.')
            if _pending < MAX_WORKERS + QUEUE_MAX:
                _pending += 1
                break
        if loop.time() >= deadline:
            raise InferenceBusy('Inference capacity exhausted; retry later.')
        await asyncio.sleep(0.05)

    def _work():
        global _pending
        try:
            return fn(*args, **kwargs)
        finally:
            with _pending_lock:
                _pending -= 1

    try:
        cf = _executor.submit(_work)
    except Exception:
        # Executor already shut down (or rejected) — release the count.
        with _pending_lock:
            _pending -= 1
        raise
    try:
        return await asyncio.wrap_future(cf)
    except asyncio.CancelledError:
        # Client disconnect / outer cancellation. If the queued future was
        # cancelled before starting, _work never ran and would never
        # decrement — release the admission count exactly once here.
        # cf.cancelled() is terminal: True only when work never started.
        if cf.cancelled():
            with _pending_lock:
                _pending -= 1
        raise


def begin_shutdown() -> None:
    """Stop accepting new work; queued futures may still be cancelled later."""
    global _shutting_down
    _shutting_down = True


async def drain(timeout: float = DRAIN_S) -> int:
    """Wait up to ``timeout`` seconds for in-flight work to finish.

    Returns the remaining pending count (0 = fully drained).
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if pending_count() == 0:
            return 0
        await asyncio.sleep(0.1)
    return pending_count()


def shutdown(cancel_futures: bool = True) -> None:
    """Stop the executor. Running workers finish (wait=False); queued
    futures are cancelled when ``cancel_futures`` — their pending counts
    are released by the submitter-side CancelledError path above."""
    _executor.shutdown(wait=False, cancel_futures=cancel_futures)
