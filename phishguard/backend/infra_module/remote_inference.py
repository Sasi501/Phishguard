"""OCI-DEPLOY — configurable remote inference adapter.

Lets each ML engine (URL CatBoost, DistilBERT, XLM-R, EfficientNet-B3,
ensemble meta-learner) be served by an independently deployed inference
service while keeping the existing in-process implementations as the
default and as an explicit, labelled fallback.

Configuration (all optional; unset = pure local behaviour, unchanged):

    PG_REMOTE_<ENGINE>_URL       e.g. PG_REMOTE_URL_ML_URL=https://…
    PG_REMOTE_<ENGINE>_TOKEN     bearer token (sent only to that engine)
    PG_REMOTE_<ENGINE>_TIMEOUT_S request timeout, default 30
    PG_REMOTE_<ENGINE>_MAX_CONC  in-flight cap, default 4
    PG_REMOTE_MODE               prefer (default) | remote_only | local
    PG_REMOTE_CB_FAILURES        circuit-breaker trip threshold, default 3
    PG_REMOTE_CB_COOLDOWN_S      open-state cooldown, default 30

Engines: URL_ML, NLP_DISTILBERT, NLP_XLMR, VISION, META.

Failure semantics: unavailable/timeout/circuit-open raise
``RemoteInferenceError``. Callers decide the fallback; the result dicts
always carry ``inference_backend`` so a remote answer or a local fallback
is never silently ambiguous. Scores are range-validated — a malformed
remote payload is an error, never a fabricated verdict.
"""
from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable, Optional

import httpx

# ── Errors ───────────────────────────────────────────────────────────────────


class RemoteInferenceError(Exception):
    """Remote inference failed or returned an invalid payload."""


class RemoteUnavailable(RemoteInferenceError):
    """Engine not configured, circuit open, or breaker tripped."""


# ── Circuit breaker ──────────────────────────────────────────────────────────


class _CircuitBreaker:
    """closed -> open after `threshold` consecutive failures; half-open
    probe after `cooldown` seconds; any success closes again."""

    def __init__(self, threshold: int, cooldown_s: float):
        self.threshold = threshold
        self.cooldown_s = cooldown_s
        self._failures = 0
        self._opened_at: Optional[float] = None
        self._lock = threading.Lock()

    def allow(self) -> bool:
        with self._lock:
            if self._opened_at is None:
                return True
            if time.monotonic() - self._opened_at >= self.cooldown_s:
                return True  # half-open: let one probe through
            return False

    def on_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._opened_at = None

    def on_failure(self) -> None:
        with self._lock:
            self._failures += 1
            if self._failures >= self.threshold:
                self._opened_at = time.monotonic()

    @property
    def state(self) -> str:
        with self._lock:
            if self._opened_at is None:
                return "closed"
            if time.monotonic() - self._opened_at >= self.cooldown_s:
                return "half_open"
            return "open"


# ── Client ───────────────────────────────────────────────────────────────────

_VALIDATE_SCORE = Callable[[dict], None]


class RemoteInferenceClient:
    """Synchronous, bounded, circuit-broken JSON inference client.

    All engine call sites run inside ``asyncio.to_thread`` workers, so a
    sync httpx client is the correct (and simplest) transport. Concurrency
    is bounded per engine by a semaphore; the breaker is shared-safe.
    """

    def __init__(
        self,
        name: str,
        base_url: str,
        token: str = "",
        timeout_s: float = 30.0,
        max_concurrency: int = 4,
        cb_failures: int = 3,
        cb_cooldown_s: float = 30.0,
        transport: Optional[httpx.BaseTransport] = None,
    ):
        self.name = name
        self.base_url = base_url.rstrip("/")
        self._token = token
        self._timeout_s = timeout_s
        self._sem = threading.BoundedSemaphore(max(1, max_concurrency))
        self._breaker = _CircuitBreaker(cb_failures, cb_cooldown_s)
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=httpx.Timeout(timeout_s, connect=min(10.0, timeout_s)),
            headers=headers,
            transport=transport,
        )

    # -- introspection -----------------------------------------------------

    @property
    def circuit_state(self) -> str:
        return self._breaker.state

    def close(self) -> None:
        self._client.close()

    # -- core call -----------------------------------------------------------

    def predict(
        self,
        payload: dict,
        validate: Optional[_VALIDATE_SCORE] = None,
    ) -> dict:
        """POST /predict and return the validated JSON object.

        Raises RemoteUnavailable when the breaker is open, and
        RemoteInferenceError on transport errors, non-2xx, or a payload
        that fails ``validate`` (or lacks a dict body).
        """
        if not self._breaker.allow():
            raise RemoteUnavailable(
                f"{self.name}: circuit breaker open "
                f"({self._breaker.state})")
        if not self._sem.acquire(blocking=False):
            raise RemoteUnavailable(
                f"{self.name}: concurrency limit reached")
        try:
            try:
                resp = self._client.post("/predict", json=payload)
            except httpx.HTTPError as exc:
                self._breaker.on_failure()
                raise RemoteInferenceError(
                    f"{self.name}: transport error: {exc}") from exc
            if resp.status_code != 200:
                self._breaker.on_failure()
                raise RemoteInferenceError(
                    f"{self.name}: HTTP {resp.status_code}")
            try:
                body = resp.json()
            except ValueError as exc:
                self._breaker.on_failure()
                raise RemoteInferenceError(
                    f"{self.name}: invalid JSON response") from exc
            if not isinstance(body, dict):
                self._breaker.on_failure()
                raise RemoteInferenceError(
                    f"{self.name}: non-object response")
            try:
                if validate is not None:
                    validate(body)
                _default_validate(body)
            except RemoteInferenceError:
                self._breaker.on_failure()
                raise
            except Exception as exc:
                self._breaker.on_failure()
                raise RemoteInferenceError(
                    f"{self.name}: payload validation failed: {exc}") from exc
            self._breaker.on_success()
            return body
        finally:
            self._sem.release()

    def health(self) -> bool:
        try:
            return self._client.get("/health", timeout=5.0).status_code == 200
        except httpx.HTTPError:
            return False


def _default_validate(body: dict) -> None:
    """Every engine response must carry a numeric score in [0,1]-ish range
    under one of the known score keys — prevents a confused/mocked peer
    from injecting fabricated verdicts."""
    for key in ("ml_score", "nlp_score", "vision_score", "meta_score",
                "phishing_probability", "score"):
        if key in body:
            v = body[key]
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                if not (0.0 <= float(v) <= 1.0):
                    raise RemoteInferenceError(
                        f"score {key}={v} outside [0,1]")
            else:
                raise RemoteInferenceError(
                    f"score {key} is not numeric: {type(v).__name__}")
            return
    # meta-learner may return class probabilities instead
    if "probabilities" in body and isinstance(body["probabilities"], list):
        return
    raise RemoteInferenceError("response carries no recognizable score")


# ── Registry / env wiring ────────────────────────────────────────────────────

# Engine -> env prefix suffix. Kept explicit so a token for one engine can
# never be sent to another service.
ENGINES = {
    "URL_ML": "URL_ML",
    "NLP_DISTILBERT": "NLP_DISTILBERT",
    "NLP_XLMR": "NLP_XLMR",
    "VISION": "VISION",
    "META": "META",
}

_clients: dict[str, RemoteInferenceClient] = {}
_clients_lock = threading.Lock()


def remote_mode() -> str:
    return os.environ.get("PG_REMOTE_MODE", "prefer").strip().lower()


def engine_configured(engine: str) -> bool:
    return bool(os.environ.get(f"PG_REMOTE_{engine}_URL", "").strip())


def _check_transport_security(base_url: str) -> None:
    """Remote inference carries model inputs/outputs — plaintext http is
    only acceptable for loopback development. Override with
    PG_REMOTE_ALLOW_INSECURE_HTTP=1 for trusted private networks."""
    if os.environ.get("PG_REMOTE_ALLOW_INSECURE_HTTP", "").strip() == "1":
        return
    from urllib.parse import urlparse
    p = urlparse(base_url)
    if p.scheme == "https":
        return
    host = (p.hostname or "").lower()
    if p.scheme == "http" and host in ("localhost", "127.0.0.1", "::1"):
        return
    raise RemoteInferenceError(
        f"{base_url!r}: remote inference requires https:// "
        "(set PG_REMOTE_ALLOW_INSECURE_HTTP=1 only for trusted networks)")


def get_client(engine: str) -> Optional[RemoteInferenceClient]:
    """Return the configured client for *engine*, or None when unset or
    when PG_REMOTE_MODE=local. Clients are created lazily and reused."""
    if remote_mode() == "local":
        return None
    if not engine_configured(engine):
        return None
    _check_transport_security(os.environ[f"PG_REMOTE_{engine}_URL"].strip())
    with _clients_lock:
        if engine in _clients:
            return _clients[engine]
        env = f"PG_REMOTE_{engine}"
        client = RemoteInferenceClient(
            name=engine.lower(),
            base_url=os.environ[f"{env}_URL"].strip(),
            token=os.environ.get(f"{env}_TOKEN", "").strip(),
            timeout_s=float(os.environ.get(f"{env}_TIMEOUT_S", "30")),
            max_concurrency=int(os.environ.get(f"{env}_MAX_CONC", "4")),
            cb_failures=int(os.environ.get("PG_REMOTE_CB_FAILURES", "3")),
            cb_cooldown_s=float(
                os.environ.get("PG_REMOTE_CB_COOLDOWN_S", "30")),
        )
        _clients[engine] = client
        return client


def reset_clients() -> None:
    """Drop all cached clients (tests / config reload)."""
    with _clients_lock:
        for c in _clients.values():
            c.close()
        _clients.clear()


def remote_result(engine: str, body: dict) -> dict:
    """Tag a remote payload with its provenance — additive key only."""
    out = dict(body)
    out["inference_backend"] = f"remote:{engine.lower()}"
    return out


def local_result(engine: str, body: dict) -> dict:
    out = dict(body)
    out["inference_backend"] = f"local:{engine.lower()}"
    return out


def engine_call(
    engine: str,
    payload: dict,
    local_fn: Callable[[], dict],
    validate: Optional[_VALIDATE_SCORE] = None,
) -> dict:
    """Dispatch one engine call: remote when configured, else local.

    * engine not configured            -> plain local call, result untouched
    * remote succeeds                  -> result tagged ``remote:<engine>``
    * remote fails, mode=prefer        -> local fallback tagged
      ``local:<engine>`` + ``remote_error`` (explicit, never silent)
    * remote fails, mode=remote_only   -> RemoteInferenceError propagates;
      the engine reports unavailable rather than inventing a score
    """
    try:
        client = get_client(engine)
    except RemoteInferenceError as exc:
        # e.g. insecure transport — treat like any remote failure
        if remote_mode() == "remote_only":
            raise
        out = local_fn()
        if isinstance(out, dict):
            out = dict(out)
            out["inference_backend"] = f"local:{engine.lower()}"
            out["remote_error"] = str(exc)[:300]
        return out
    if client is None:
        return local_fn()
    try:
        return remote_result(engine, client.predict(payload, validate=validate))
    except RemoteInferenceError as exc:
        if remote_mode() == "remote_only":
            raise
        out = local_fn()
        if isinstance(out, dict):
            out = dict(out)
            out["inference_backend"] = f"local:{engine.lower()}"
            out["remote_error"] = str(exc)[:300]
        return out
