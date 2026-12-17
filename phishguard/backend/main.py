from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Request, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from typing import Optional
import asyncio
import base64
import copy
import hashlib
import ipaddress
import hmac
import json
import os
import re
import logging
import secrets
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from db import init_db, get_db, hash_password, verify_password, PersistenceUnavailable
from domain_module.url_sanitizer import sanitize_url as _log_safe_url

logger = logging.getLogger("phishguard.health")


def _internal_error(exc: Exception) -> HTTPException:
    """Log diagnostics server-side without disclosing internals to API clients."""
    # OCI29 — preserve deliberate HTTP statuses (e.g. 503 inference-capacity
    # from _run_inference) instead of masking them as generic 500s.
    if isinstance(exc, HTTPException):
        return exc
    logger.error("Unhandled API error: %s", exc)
    return HTTPException(status_code=500, detail="Internal server error.")

# Import engines
try:
    from ml.ml_service import predict_url, is_ml_available
    ML_READY = is_ml_available()
except ImportError:
    ML_READY = False
    
try:
    from nlp.nlp_service import analyze_text_with_nlp, is_nlp_available
    NLP_READY = is_nlp_available()
except ImportError:
    NLP_READY = False
    
try:
    from vision_module.vision_service import analyze_image_with_vision, is_vision_available
    VISION_READY = is_vision_available()
except ImportError:
    VISION_READY = False
    
try:
    from domain_module.domain_service import analyze_domain
    DOMAIN_READY = True
except ImportError:
    DOMAIN_READY = False
    
try:
    from ensemble_module.fusion_engine import calculate_ensemble_score
    ENSEMBLE_READY = True
except ImportError:
    ENSEMBLE_READY = False

app = FastAPI(
    title="PhishGuard AI Backend",
    description="Multi-modal AI phishing detection API",
    version="1.0.0"
)

APP_SECRET_KEY = os.environ.get("APP_SECRET_KEY") or os.environ.get("DJANGO_SECRET_KEY") or secrets.token_urlsafe(32)


def _issue_auth_token(username: str) -> str:
    """Issue a signed, server-generated auth token for this prototype."""
    issued_at = int(time.time())
    expires_at = issued_at + 3600
    payload = {"sub": username, "iat": issued_at, "exp": expires_at}
    payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload_json).decode("ascii").rstrip("=")
    digest = hmac.new(APP_SECRET_KEY.encode("utf-8"), payload_json, hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return f"{payload_b64}.{sig_b64}"


def _validate_auth_token(token: Optional[str]) -> Optional[str]:
    """Return the username if the supplied token is valid and unexpired."""
    if not token or "." not in token:
        return None
    payload_b64, sig_b64 = token.split(".", 1)
    try:
        payload_bytes = base64.urlsafe_b64decode(
            payload_b64 + "=" * (-len(payload_b64) % 4))
    except Exception:
        return None
    expected_sig = base64.urlsafe_b64encode(
        hmac.new(APP_SECRET_KEY.encode("utf-8"), payload_bytes, hashlib.sha256).digest()
    ).decode("ascii").rstrip("=")
    if not hmac.compare_digest(sig_b64, expected_sig):
        return None
    try:
        payload = json.loads(payload_bytes)
    except Exception:
        return None
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp < int(time.time()):
        return None
    uname = payload.get("sub")
    return uname if isinstance(uname, str) and uname else None


@app.on_event("startup")
async def startup_event():
    await init_db()
    # DEP-01.1 — unique username index makes concurrent duplicate
    # registrations fail closed (E11000 -> 409) instead of creating
    # duplicate accounts. Best-effort: a pre-existing duplicate would
    # fail index creation, which we log but do not crash startup for.
    try:
        db = get_db()
        if db is not None:
            await db.users.create_index(
                [("username", 1)], unique=True, name="uq_users_username")
            # F21 — canonical-identity uniqueness: username_key is the
            # case-folded form written on every new registration. Partial
            # index so legacy docs (no key yet) do not block creation;
            # backfill is a separate approved migration.
            await db.users.create_index(
                [("username_key", 1)], unique=True,
                name="uq_users_username_key",
                partialFilterExpression={"username_key": {"$exists": True}})
    except Exception as exc:
        logging.getLogger(__name__).warning(
            "users.username unique index unavailable: %s", exc)

# Restrict CORS to local dev origins, Chrome extensions, and any explicit
# production origins listed in CORS_ORIGINS (comma-separated). Production
# deployments MUST set CORS_ORIGINS to the public dashboard domain.
_cors_origins = [o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_origin_regex=r"^(https?://(localhost|127\.0\.0\.1):\d+|chrome-extension://.*)$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Trusted-host validation — only enforced when TRUSTED_HOSTS is configured
# (comma-separated). Production deployments SHOULD set this; local dev can
# leave it unset. Prevents DNS-rebinding-style Host-header abuse.
_trusted_hosts = [h.strip() for h in os.environ.get("TRUSTED_HOSTS", "").split(",") if h.strip()]
if _trusted_hosts:
    from fastapi.middleware.trustedhost import TrustedHostMiddleware
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=_trusted_hosts)

# Rate limiter — Redis-backed when REDIS_URL is set, falls back to in-memory
RATE_LIMIT_WINDOW = int(os.environ.get('RATE_LIMIT_WINDOW', 60))  # seconds
RATE_LIMIT_REQUESTS = int(os.environ.get('RATE_LIMIT_REQUESTS', 60))  # requests per window
_RATE_LIMIT_STORE: dict = {}  # in-memory fallback
_RATE_STORE_MAX_IPS = 10000   # hard cap — beyond this, sweep stale entries


def _rate_store_sweep(now: float) -> None:
    """Drop IPs whose timestamps are all outside the window. Called when the
    store grows past _RATE_STORE_MAX_IPS so the dict can't grow unboundedly
    under many-source traffic (OCI10)."""
    window_start = now - RATE_LIMIT_WINDOW
    stale = [ip for ip, ts in _RATE_LIMIT_STORE.items()
             if not ts or ts[-1] <= window_start]
    for ip in stale:
        _RATE_LIMIT_STORE.pop(ip, None)


_redis_client = None
try:
    _redis_url = os.environ.get('REDIS_URL')
    if _redis_url:
        import redis.asyncio as aioredis
        _redis_client = aioredis.from_url(_redis_url, decode_responses=True)
except Exception:
    _redis_client = None

async def _check_rate_limit_redis(client_ip: str) -> bool:
    """Returns True if request is allowed. Uses Redis sliding-window counter."""
    key = f'rl:{client_ip}'
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW
    pipe = _redis_client.pipeline()
    pipe.zremrangebyscore(key, '-inf', window_start)
    pipe.zadd(key, {str(now): now})
    pipe.zcard(key)
    pipe.expire(key, RATE_LIMIT_WINDOW + 1)
    results = await pipe.execute()
    count = results[2]
    return count <= RATE_LIMIT_REQUESTS

def _check_rate_limit_memory(client_ip: str) -> bool:
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW
    entries = [t for t in _RATE_LIMIT_STORE.get(client_ip, []) if t > window_start]
    if len(_RATE_LIMIT_STORE) > _RATE_STORE_MAX_IPS:
        _rate_store_sweep(now)
    if len(entries) >= RATE_LIMIT_REQUESTS:
        _RATE_LIMIT_STORE[client_ip] = entries
        return False
    entries.append(now)
    _RATE_LIMIT_STORE[client_ip] = entries
    return True


# OCI14 — client-IP resolution behind a reverse proxy.
# X-Forwarded-For is client-controllable; it is honoured ONLY when the
# direct peer is a configured trusted proxy (TRUSTED_PROXIES env, comma-
# separated IPs/CIDRs — e.g. the nginx/Caddy container subnet). Even then,
# the header is walked right-to-left past trusted hops so a client cannot
# prepend a spoofed address to escape its bucket.
_TRUSTED_PROXY_NETS = None


def _trusted_proxy_nets():
    global _TRUSTED_PROXY_NETS
    if _TRUSTED_PROXY_NETS is None:
        nets = []
        for item in os.environ.get('TRUSTED_PROXIES', '').split(','):
            item = item.strip()
            if not item:
                continue
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                continue
        _TRUSTED_PROXY_NETS = nets
    return _TRUSTED_PROXY_NETS


def _is_trusted_proxy(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in _trusted_proxy_nets())


def _client_ip(request: Request) -> str:
    try:
        peer = request.client.host if request.client else 'unknown'
    except Exception:
        peer = 'unknown'
    if peer == 'unknown' or not _is_trusted_proxy(peer):
        return peer
    xff = request.headers.get('x-forwarded-for', '')
    hops = [h.strip() for h in xff.split(',') if h.strip()]
    for hop in reversed(hops):
        if not _is_trusted_proxy(hop):
            return hop
    return peer

# Bounded scan concurrency — heavy analysis endpoints share a small
# semaphore so bursts queue instead of exhausting CPU/RAM. Inference is
# CPU/GIL-bound; SCAN_MAX_CONCURRENT should stay small on the Always-Free
# shape (default 4; each in-flight scan can hold tens of MB plus model
# working set). 0 or negative disables the bound (not recommended).
SCAN_MAX_CONCURRENT = int(os.environ.get('SCAN_MAX_CONCURRENT', '4'))

# OCI14/OCI29 — true inference accounting lives in
# infra_module.inference_pool: ONE bounded executor shared by every engine
# worker (ensemble fusion engines included — their former asyncio.to_thread
# calls bypassed this accounting entirely). _scan_pending is released
# inside the worker's finally — i.e. only when inference ACTUALLY finishes,
# and the submitter releases it for futures cancelled while still queued.
from infra_module import inference_pool as _inference_pool

_SCAN_SLOTS = _inference_pool.MAX_WORKERS
_scan_semaphore = asyncio.Semaphore(_SCAN_SLOTS)
SCAN_QUEUE_MAX = _inference_pool.QUEUE_MAX
SCAN_QUEUE_WAIT_S = _inference_pool.WAIT_S


def __getattr__(name):
    """PEP 562 — keep the historical module attributes readable for tests
    and ops scripts now that accounting lives in inference_pool."""
    if name == '_scan_pending':
        return _inference_pool.pending_count()
    if name == '_scan_executor':
        return _inference_pool._executor
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _shutdown_scan_executor():
    """OCI14/OCI29 — graceful shutdown: reject new work, drain in-flight
    inference (bounded), then stop the executor without hanging on stuck
    workers. atexit covers interpreter exit paths that skip FastAPI
    shutdown events."""
    _inference_pool.begin_shutdown()
    _inference_pool.shutdown(cancel_futures=True)


import atexit
atexit.register(_shutdown_scan_executor)


@app.on_event("shutdown")
async def _graceful_shutdown_drain():
    """OCI29 — on SIGTERM/uvicorn shutdown: stop admissions immediately and
    give running inference up to SCAN_SHUTDOWN_DRAIN_SECONDS to finish so
    in-flight scans can return honest results instead of being orphaned.
    Remaining queued futures are then cancelled (their pending counts are
    released by the submitter-side cancellation path in inference_pool)."""
    _inference_pool.begin_shutdown()
    remaining = await _inference_pool.drain(timeout=_inference_pool.DRAIN_S)
    if remaining:
        import logging
        logging.getLogger("phishguard").warning(
            "shutdown drain timed out with %d inference item(s) still "
            "running; cancelling queued work", remaining)
    _inference_pool.shutdown(cancel_futures=True)


async def _run_inference(fn, *args, **kwargs):
    """Run CPU-bound inference on the bounded shared executor.

    - At most MAX_WORKERS + QUEUE_MAX items are ever inside the executor
      (running + queued) across ALL callers — ensemble engine workers,
      infra collection, feed sync — so its internal queue can never exceed
      QUEUE_MAX.
    - Waiters get up to SCAN_QUEUE_WAIT_S, then an explicit 503 — no
      unbounded queueing.
    - _pending is decremented in the worker's finally (or by the submitter
      for never-started cancelled futures), so a cancelled HTTP request
      cannot free accounting while inference continues.
    """
    try:
        return await _inference_pool.run_inference(
            fn, *args, wait_s=SCAN_QUEUE_WAIT_S, **kwargs)
    except _inference_pool.InferenceBusy as e:
        raise HTTPException(status_code=503, detail=str(e))


async def bounded_scan_slot():
    """FastAPI dependency: bound concurrent heavy scan/analysis work.

    Plain async-generator dependency (FastAPI supports ``yield`` deps
    natively across versions — ``@asynccontextmanager`` wrapping is *not*
    portable and broke TestClient on the locked FastAPI version).

    Waits up to SCAN_QUEUE_WAIT_S for a slot, then returns an explicit 503
    instead of queueing forever (OCI14).
    """
    try:
        await asyncio.wait_for(
            _scan_semaphore.acquire(), timeout=SCAN_QUEUE_WAIT_S)
    except asyncio.TimeoutError:
        raise HTTPException(
            status_code=503,
            detail='Scan capacity exhausted; retry later.')
    try:
        yield
    finally:
        _scan_semaphore.release()


# ─── Bounded scan-result cache (OCI10) ──────────────────────────────────────
# Identical repeat submissions (same text / same image bytes) return the
# cached verdict instead of re-running CPU-bound inference. Detection
# quality is unchanged — inference is deterministic for identical input.
# URL/ensemble scans are deliberately NOT cached: verdicts are
# time-sensitive and a stale "safe" is a security risk.
SCAN_CACHE_ENABLED = os.environ.get("SCAN_CACHE_ENABLED", "1") != "0"
SCAN_CACHE_TTL = int(os.environ.get("SCAN_CACHE_TTL_SECONDS", "300"))
SCAN_CACHE_MAX = int(os.environ.get("SCAN_CACHE_MAX_ENTRIES", "512"))
# OCI14 — byte bound in addition to entry count: a cache of 512 large
# vision payloads could otherwise retain tens of MB. Payloads are stored
# deep-copied; size is estimated from the serialized JSON.
SCAN_CACHE_MAX_BYTES = int(
    os.environ.get("SCAN_CACHE_MAX_BYTES", str(64 * 1024 * 1024)))
_scan_cache: "OrderedDict[str, tuple[float, dict, int]]" = OrderedDict()
_scan_cache_bytes = 0
_scan_cache_lock = threading.Lock()

# Model-version-aware invalidation: cached verdicts are only valid for the
# exact weights that produced them. The fingerprint is (mtime_ns, size) of
# each engine's model file, computed lazily once — a redeploy or model swap
# changes it and orphans every stale entry naturally via new keys.


def _model_fingerprint() -> str:
    paths = []
    try:
        import ml.ml_service as _ml
        paths.append(getattr(_ml, 'MODEL_PATH', ''))
    except Exception:
        pass
    try:
        from vision_module import vision_service as _vs
        paths.append(getattr(_vs, 'MODEL_PATH', ''))
    except Exception:
        pass
    try:
        from nlp import nlp_service as _ns
        paths.append(getattr(_ns, 'MODEL_DIR', ''))
    except Exception:
        pass
    parts = []
    for p in paths:
        if not p:
            continue
        try:
            if os.path.isdir(p):
                # Directory model (NLP): fingerprint dir stat plus each
                # top-level file's mtime+size so weight swaps invalidate.
                entries = []
                for name in sorted(os.listdir(p)):
                    fp = os.path.join(p, name)
                    if os.path.isfile(fp):
                        st = os.stat(fp)
                        entries.append(f"{name}:{st.st_mtime_ns}:{st.st_size}")
                st = os.stat(p)
                parts.append(f"{p}:{st.st_mtime_ns}:dir[{';'.join(entries)}]")
            else:
                st = os.stat(p)
                parts.append(f"{p}:{st.st_mtime_ns}:{st.st_size}")
        except OSError:
            parts.append(f"{p}:missing")
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def _scan_cache_get(key: str):
    if not SCAN_CACHE_ENABLED:
        return None
    now = time.time()
    with _scan_cache_lock:
        item = _scan_cache.get(key)
        if not item:
            return None
        expires_at, payload, _sz = item
        if expires_at < now:
            del _scan_cache[key]
            return None
        _scan_cache.move_to_end(key)
        return copy.deepcopy(payload)


def _scan_cache_set(key: str, payload: dict) -> None:
    global _scan_cache_bytes
    if not SCAN_CACHE_ENABLED:
        return
    try:
        size = len(json.dumps(payload, default=str).encode("utf-8"))
    except Exception:
        size = SCAN_CACHE_MAX_BYTES + 1  # unserializable → too big, skip
    if size > SCAN_CACHE_MAX_BYTES:
        return
    with _scan_cache_lock:
        old = _scan_cache.get(key)
        if old:
            _scan_cache_bytes -= old[2]
        _scan_cache[key] = (time.time() + SCAN_CACHE_TTL, payload, size)
        _scan_cache_bytes += size
        _scan_cache.move_to_end(key)
        while (len(_scan_cache) > SCAN_CACHE_MAX
               or _scan_cache_bytes > SCAN_CACHE_MAX_BYTES):
            _k, _v = _scan_cache.popitem(last=False)
            _scan_cache_bytes -= _v[2]


# OCI14 — sensitive inputs bypass the cache entirely. Scan inputs can
# contain credentials, personal data or confidential message bodies; a
# deterministic cache still retains derived evidence (e.g. SHAP tokens)
# for other callers. Matching is deliberately conservative — a false
# positive only costs a recompute, a false negative retains sensitive
# data. Set SCAN_CACHE_SENSITIVE=1 to re-enable caching for them.
SCAN_CACHE_SENSITIVE = os.environ.get("SCAN_CACHE_SENSITIVE", "0") != "0"
_SENSITIVE_RE = re.compile(
    r"(password|passwd|api[_-]?key|secret|bearer\s+[a-z0-9._\-]{10,}|"
    r"-----BEGIN|ssn|social security|credit card|card number|"
    r"account number|routing number|one[- ]time (pass)?code|otp\b)",
    re.IGNORECASE)


def _cacheable_text(text: str) -> bool:
    return SCAN_CACHE_SENSITIVE or not _SENSITIVE_RE.search(text or "")


def _vision_cache_payload(result: dict) -> dict:
    """OCI29 — privacy-minimised copy of a vision result for the shared
    scan cache.

    ``visual_intel`` embeds raw OCR text (``features.ocr.text_excerpt``,
    up to 4000 chars) and extracted URLs (``ocr_urls``). Image bytes cannot
    be screened by ``_SENSITIVE_RE``, so a screenshot containing personal
    data would otherwise retain that text in the process-wide cache for
    the full TTL and serve it to any caller submitting identical bytes.
    The cached copy therefore keeps every score/status/feature but drops
    the raw text payloads and marks the redaction explicitly. Fresh
    (uncached) responses are untouched — the caller still receives full
    evidence; only retention is minimised.
    """
    payload = copy.deepcopy(result)
    vi = payload.get("visual_intel") or {}
    feats = vi.get("features") or {}
    ocr = feats.get("ocr")
    if isinstance(ocr, dict):
        excerpt = ocr.get("text_excerpt") or ""
        ocr["text_excerpt"] = ""
        ocr["text_excerpt_chars"] = len(excerpt)
        ocr["cache_redacted"] = True
    if "ocr_urls" in feats:
        feats["ocr_urls"] = []
        feats["ocr_urls_redacted"] = True
    return payload


@app.middleware("http")
async def rate_limiter(request: Request, call_next):
    client_ip = _client_ip(request)
    try:
        if _redis_client:
            allowed = await _check_rate_limit_redis(client_ip)
        else:
            allowed = _check_rate_limit_memory(client_ip)
    except Exception:
        allowed = _check_rate_limit_memory(client_ip)
    if not allowed:
        return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
    return await call_next(request)


@app.middleware("http")
async def persistence_backend_header(request: Request, call_next):
    """M38: every API response declares which persistence backend served it.

    Values: ``mongodb`` (durable), ``memory`` (temporary dev fallback —
    NOT durable), ``unavailable``/``unknown``.  Additive header only; no
    contract change.  Never exposes connection strings or credentials.
    """
    response = await call_next(request)
    try:
        from phase2_store import current_backend
        backend = current_backend()
        response.headers["X-PhishGuard-Persistence"] = (
            backend if backend in ("mongodb", "memory") else "unknown")
    except Exception:
        pass
    return response


@app.exception_handler(PersistenceUnavailable)
async def persistence_unavailable_handler(request: Request, exc: PersistenceUnavailable):
    """M38: strict-mode persistence failures surface as honest 503s."""
    return JSONResponse(
        status_code=503,
        content={"detail": "Persistence backend unavailable",
                 "persistence": "unavailable"},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """F09 — catch-all so unexpected failures return a consistent JSON 500
    instead of Starlette's plain-text traceback page.  HTTPException keeps
    its own handler; details are logged server-side, never leaked."""
    logger.error("Unhandled API error on %s %s: %s",
                 request.method, request.url.path, exc, exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error."},
    )


# Admin dependency for protecting sensitive endpoints (use ADMIN_API_KEY env var)
from fastapi import Depends, Header

def require_admin(x_admin_key: str = Header(None, alias="X-ADMIN-KEY")):
    expected = os.environ.get('ADMIN_API_KEY')
    if not expected:
        # No admin key configured; deny by default to avoid accidental exposure
        raise HTTPException(status_code=403, detail='Admin key not configured')
    if x_admin_key != expected:
        raise HTTPException(status_code=403, detail='Forbidden')
    return True


def require_analyst(authorization: Optional[str] = Header(None)):
    """Require a valid signed auth token (issued by /api/login/ or /api/register/).

    Returns the authenticated username — callers must use THIS identity, never
    a client-supplied analyst name, so feedback provenance cannot be spoofed.
    """
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
    username = _validate_auth_token(token)
    if not username:
        raise HTTPException(status_code=401,
                            detail="Valid analyst auth token required")
    return username

class TextRequest(BaseModel):
    text: str

class DomainRequest(BaseModel):
    url: str

@app.get("/api/health/")
async def health_check():
    database = get_db()
    database_ready = False
    database_reason = "MongoDB unavailable"
    if database is not None:
        try:
            import asyncio
            await asyncio.wait_for(database.command("ping"), timeout=0.3)
            database_ready = True
            database_reason = None
        except Exception as exc:
            logger.warning("MongoDB readiness check failed: %s", exc)

    # M38: explicit persistence health — mode, reachability, fallback volume.
    try:
        from phase2_store import store_health
        persistence = await store_health()
    except Exception:
        persistence = {"state": "unavailable", "mode": "auto",
                       "reachable": False}

    def readiness(ready: bool, reason: str | None = None) -> dict:
        status = {"ready": ready}
        if reason:
            status["reason"] = reason
        return status

    return {
        "status": "ok",
        "service": "PhishGuard FastAPI",
        # M56 — versioned API contract marker. Clients may assert this
        # to detect incompatible backends; additive only, bump on
        # breaking response-shape changes.
        "api_contract_version": "1.0",
        "persistence": persistence,
        # DEP-01.1 — lets clients (extension "Initialize Account") reflect
        # the server's registration policy without guessing from errors.
        "auth": {"registration_mode": _registration_mode()},
        "engines": {
            "url_ml": readiness(ML_READY),
            "nlp": readiness(NLP_READY),
            "vision": readiness(VISION_READY),
            "domain": readiness(DOMAIN_READY),
            "xai": readiness(
                ENSEMBLE_READY,
                None if ENSEMBLE_READY else "XAI analysis implementation is unavailable",
            ),
            "hitl": readiness(
                database_ready,
                None if database_ready else database_reason,
            ),
            "database": readiness(database_ready, database_reason),
            "ml_ready": ML_READY,
            "nlp_ready": NLP_READY,
            "vision_ready": VISION_READY,
            "domain_ready": DOMAIN_READY,
            "ensemble_ready": ENSEMBLE_READY
        }
    }

# ─── Global Stats ────────────────────────────────────────────────────────────

@app.get("/api/stats/")
async def api_stats():
    active_engines = sum([ML_READY, NLP_READY, VISION_READY, DOMAIN_READY, ENSEMBLE_READY])
    db = get_db()
    try:
        global_stats = await db.stats.find_one({"_id": "global"}) or {"total_scans": 0, "threats_blocked": 0}
    except Exception:
        global_stats = {"total_scans": 0, "threats_blocked": 0}
    return {
        "total_scans": global_stats.get("total_scans", 0),
        "threats_blocked": global_stats.get("threats_blocked", 0),
        "active_engines": active_engines
    }

# ─── Threat Intelligence Feeds ──────────────────────────────────────────────────

@app.get("/api/ti/status/")
async def api_ti_status():
    """Return status telemetry of Threat Intelligence feeds."""
    from domain_module.ti_integration import get_ti_feed_status
    return get_ti_feed_status()

@app.post("/api/ti/refresh/", dependencies=[Depends(require_admin)])
async def api_ti_refresh():
    """Trigger live sync of OpenPhish, PhishTank, and URLhaus feeds into fast O(1) memory index."""
    from domain_module.ti_integration import sync_threat_feeds_now
    return await _run_inference(sync_threat_feeds_now)

# ─── Authentication ──────────────────────────────────────────────────────────

# DEP-01.1 — credential validation + registration access control.
_USERNAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.\-]{2,31}$')
_USERNAME_MAX = 32
_PASSWORD_MIN = 12      # registration policy only — login never enforces it
_PASSWORD_MAX = 128     # reject oversized; NEVER silently truncate

# Registration modes (env REGISTRATION_MODE):
#   disabled    — no self-service registration (production default)
#   development — open registration for local/dev use
#   invite      — registration requires invite_code == REGISTRATION_INVITE_CODE
def _registration_mode() -> str:
    mode = os.environ.get('REGISTRATION_MODE', 'disabled').strip().lower()
    return mode if mode in ('disabled', 'development', 'invite') else 'disabled'


def _registration_invite_ok(invite_code: Optional[str]) -> bool:
    expected = os.environ.get('REGISTRATION_INVITE_CODE', '')
    if not expected:
        return False
    import hmac as _hmac
    return _hmac.compare_digest(
        str(invite_code or ''), expected)


# Auth-scoped rate limiting — much tighter than the global limiter and
# keyed by BOTH client IP (trusted-proxy aware via _client_ip) and the
# normalized username, so distributed attempts against one account are
# still bounded. Memory-backed; auth volume is low.
AUTH_RATE_LIMIT_REQUESTS = int(
    os.environ.get('AUTH_RATE_LIMIT_REQUESTS', '10'))
AUTH_RATE_LIMIT_WINDOW = int(
    os.environ.get('AUTH_RATE_LIMIT_WINDOW', '300'))
_AUTH_ATTEMPTS: dict = {}
_AUTH_STORE_MAX_KEYS = 10000


def _auth_rate_limited(key: str) -> bool:
    now = time.time()
    window_start = now - AUTH_RATE_LIMIT_WINDOW
    entries = [t for t in _AUTH_ATTEMPTS.get(key, []) if t > window_start]
    if len(_AUTH_ATTEMPTS) > _AUTH_STORE_MAX_KEYS:
        stale = [k for k, ts in _AUTH_ATTEMPTS.items()
                 if not ts or ts[-1] <= window_start]
        for k in stale:
            _AUTH_ATTEMPTS.pop(k, None)
    if len(entries) >= AUTH_RATE_LIMIT_REQUESTS:
        _AUTH_ATTEMPTS[key] = entries
        return True
    entries.append(now)
    _AUTH_ATTEMPTS[key] = entries
    return False


def _check_auth_rate_limit(request: Request, username: str) -> None:
    """429 when either the IP bucket or the per-username bucket is full."""
    ip_key = f"ip:{_client_ip(request)}"
    user_key = f"user:{(username or '').strip().lower()}"
    if _auth_rate_limited(ip_key) or _auth_rate_limited(user_key):
        raise HTTPException(
            status_code=429,
            detail="Too many authentication attempts — try again later")


def _validate_registration_credentials(username: str, password: str) -> str:
    """Return the normalized username or raise 400. Passwords are validated
    for length only — never inspected, logged, or truncated."""
    u = (username or "").strip()
    if not u:
        raise HTTPException(status_code=400, detail="Username is required")
    if len(u) > _USERNAME_MAX or not _USERNAME_RE.match(u):
        raise HTTPException(
            status_code=400,
            detail="Username must be 3-32 characters: letters, digits, "
                   "underscore, dot or hyphen; must start with a letter "
                   "or digit")
    if not password or not password.strip():
        raise HTTPException(status_code=400, detail="Password is required")
    if len(password) < _PASSWORD_MIN:
        raise HTTPException(
            status_code=400,
            detail=f"Password must be at least {_PASSWORD_MIN} characters")
    if len(password) > _PASSWORD_MAX:
        raise HTTPException(
            status_code=400,
            detail=f"Password must be at most {_PASSWORD_MAX} characters")
    return u


class AuthRequest(BaseModel):
    username: str = Field(..., max_length=256)
    password: str = Field(..., max_length=512)
    invite_code: Optional[str] = Field(default=None, max_length=256)


_DUMMY_PASSWORD_HASH: Optional[str] = None


def _dummy_hash() -> str:
    """Lazily computed PBKDF2 hash used to keep login timing uniform when
    the username does not exist (anti-enumeration)."""
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        _DUMMY_PASSWORD_HASH = hash_password(
            "dummy-password-for-timing-parity")
    return _DUMMY_PASSWORD_HASH


@app.post("/api/login/")
async def login(req: AuthRequest, request: Request):
    """Authenticate a user and issue a signed auth token.

    Always returns the same 401 for unknown user / bad password / malformed
    input so the endpoint cannot be used to enumerate accounts.
    """
    _check_auth_rate_limit(request, req.username)
    db = get_db()
    if db is None:
        raise HTTPException(status_code=503, detail="Database unavailable")
    uname = (req.username or "").strip()
    if not uname or len(uname) > _USERNAME_MAX or len(req.password or "") > _PASSWORD_MAX:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    # F21 — canonical identity: login is case-insensitive so a case variant
    # resolves to the SAME account (never a different user). The issued
    # token carries the stored display username; all authorization lookups
    # already fold case downstream.
    user = await db.users.find_one(
        {"username": uname},
        collation={"locale": "en", "strength": 2})
    stored = user.get("password", "") if user else _dummy_hash()
    # verify_password runs PBKDF2 either way — uniform work per attempt.
    if user and verify_password(req.password, stored):
        return {"token": _issue_auth_token(user["username"]),
                "message": "Login successful"}
    raise HTTPException(status_code=401, detail="Invalid credentials")


@app.post("/api/register/")
async def register(req: AuthRequest, request: Request):
    """Register a user — gated by REGISTRATION_MODE (disabled default)."""
    _check_auth_rate_limit(request, req.username)
    mode = _registration_mode()
    if mode == "disabled":
        raise HTTPException(
            status_code=403,
            detail="Registration is disabled on this server")
    if mode == "invite" and not _registration_invite_ok(req.invite_code):
        raise HTTPException(
            status_code=403,
            detail="A valid registration invite code is required")
    uname = _validate_registration_credentials(req.username, req.password)
    db = get_db()
    if db is None:
        raise HTTPException(status_code=503, detail="Database unavailable")
    # F21 — canonical identity: reject ANY case-folded variant of an
    # existing username so two accounts can never share one downstream
    # (lowercased) identity in org_members / SOC roles / audit logs.
    if await db.users.find_one(
            {"username": uname},
            collation={"locale": "en", "strength": 2}):
        raise HTTPException(status_code=409, detail="Username already taken")
    try:
        await db.users.insert_one(
            {"username": uname, "username_key": uname.lower(),
             "password": hash_password(req.password)})
    except Exception as exc:
        # Unique-index race: a concurrent registration won — report 409,
        # never a 500 or a duplicate document.
        if "duplicate" in str(exc).lower() or "E11000" in str(exc):
            raise HTTPException(
                status_code=409, detail="Username already taken") from exc
        raise
    return {"token": _issue_auth_token(uname),
            "message": "User registered successfully"}


# ─── Input validation helpers ────────────────────────────────────────────────

MAX_URL_LENGTH = 2048
MAX_TEXT_LENGTH = 5000
MAX_IMAGE_BYTES = 10 * 1024 * 1024  # 10 MB
ALLOWED_IMAGE_TYPES = {'image/jpeg', 'image/png', 'image/webp', 'image/gif'}

def _validate_url(url: str) -> None:
    _validate_url_syntax(url)
    try:
        from domain_module.redirect_unwrapper import validate_url_for_fetch
        validate_url_for_fetch(url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f'Unsafe URL destination: {exc}') from exc


def _validate_url_syntax(url: str) -> None:
    if not url or len(url) > MAX_URL_LENGTH:
        raise HTTPException(status_code=400, detail=f'URL must be 1–{MAX_URL_LENGTH} characters')
    parsed = urlparse(url)
    if parsed.scheme not in ('http', 'https'):
        raise HTTPException(status_code=400, detail='URL must use http or https scheme')
    if not parsed.hostname:
        raise HTTPException(status_code=400, detail='URL hostname is required')
    try:
        parsed.port
    except ValueError as exc:
        raise HTTPException(status_code=400, detail='URL port is invalid') from exc

async def _validate_image(image: UploadFile) -> bytes:
    content_type = (image.content_type or '').lower()
    if content_type not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(status_code=400, detail=f'Unsupported image type: {content_type}')
    data = await image.read()
    if len(data) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=400, detail='Image exceeds 10 MB limit')
    try:
        import io
        from PIL import Image
        with Image.open(io.BytesIO(data)) as img:
            img.verify()
    except Exception:
        raise HTTPException(status_code=400, detail='Invalid or corrupt image data')
    return data


@app.post("/api/analyze-text/", dependencies=[Depends(bounded_scan_slot)])
async def analyze_text(request: TextRequest):
    if not NLP_READY:
        raise HTTPException(status_code=503, detail="NLP Engine is not available yet.")
    
    if not request.text or len(request.text) > MAX_TEXT_LENGTH:
        raise HTTPException(status_code=400, detail=f'Invalid text input. Must be 1–{MAX_TEXT_LENGTH} characters.')

    # OCI14 — cache key carries a model fingerprint so verdicts computed
    # under different weights can never be served after a model swap.
    cacheable = _cacheable_text(request.text)
    cache_key = None
    if cacheable:
        cache_key = ("text:" + _model_fingerprint() + ":"
                     + hashlib.sha256(request.text.encode("utf-8")).hexdigest())
        cached = _scan_cache_get(cache_key)
        if cached is not None:
            cached["cache_hit"] = True
            return cached

    try:
        # to_thread: inference is CPU/GIL-bound; calling it directly would
        # block the event loop (health checks, other requests) for seconds.
        result = await _run_inference(analyze_text_with_nlp, request.text)
        if cacheable and cache_key:
            _scan_cache_set(cache_key, result)
        result["cache_hit"] = False
        return result
    except Exception as e:
        raise _internal_error(e)

@app.post("/api/analyze-vision/", dependencies=[Depends(bounded_scan_slot)])
async def analyze_vision(image: UploadFile = File(...),
                         url: Optional[str] = Form(None)):
    if not VISION_READY:
        raise HTTPException(status_code=503, detail="Vision Engine is not available yet.")
    try:
        image_bytes = await _validate_image(image)
        # OCI14 — vision results embed visual_intel evidence derived from
        # the image; cache only when enabled for this engine.
        vision_cache_on = os.environ.get(
            "SCAN_CACHE_VISION", "1") != "0"
        cache_key = None
        if vision_cache_on:
            cache_key = ("vision:" + _model_fingerprint() + ":"
                         + hashlib.sha256(image_bytes).hexdigest())
            cached = _scan_cache_get(cache_key)
            if cached is not None:
                cached["cache_hit"] = True
                return cached
        # to_thread: keep the event loop responsive during inference.
        result = await _run_inference(analyze_image_with_vision, image_bytes)
        # M40 — additive visual brand-intelligence evidence (never a verdict).
        try:
            from vision_module.visual_intel import analyze_visual_intelligence
            vi = await _run_inference(
                analyze_visual_intelligence, image_bytes,
                page_url=url or "", input_scope="submitted_image")
            result["visual_intel"] = vi
        except Exception:
            pass
        if vision_cache_on and cache_key:
            _scan_cache_set(cache_key, _vision_cache_payload(result))
        result["cache_hit"] = False
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


@app.post('/api/screenshot/')
async def screenshot_endpoint(url: str = Form(...)):
    """Capture or generate a screenshot for the given URL. Returns JPEG bytes base64-encoded and metadata."""
    from vision_module.screenshot_pipeline import capture_screenshot
    try:
        _validate_url(url)
        res = await _run_inference(capture_screenshot, url)
        # Return metadata and base64-encoded image for simplicity
        import base64
        img_b64 = base64.b64encode(res['image_bytes']).decode('ascii') if res.get('image_bytes') else None
        return {
            'original_url': res.get('original_url'),
            'final_url': res.get('final_url'),
            'width': res.get('width'),
            'height': res.get('height'),
            'phash': res.get('phash'),
            'elapsed': res.get('elapsed'),
            'image_base64': img_b64,
            'error': res.get('error')
        }
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)

@app.get("/api/analyze-domain/")
async def analyze_domain_help():
    return {
        "detail": "This endpoint accepts POST requests with JSON { 'url': 'https://example.com' }. Use POST to analyze a domain."
    }

@app.post("/api/analyze-domain/", dependencies=[Depends(bounded_scan_slot)])
async def analyze_domain_endpoint(request: DomainRequest):
    if not DOMAIN_READY:
        raise HTTPException(status_code=503, detail="Domain Engine is not available yet.")
    _validate_url_syntax(request.url)
        
    try:
        # OCI14 — domain analysis is network+CPU bound; keep off the loop.
        result = await _run_inference(analyze_domain, request.url)
        return result
    except Exception as e:
        raise _internal_error(e)

@app.post("/api/unwrap-redirect/", dependencies=[Depends(bounded_scan_slot)])
async def unwrap_redirect_endpoint(request: DomainRequest):
    """
    Dedicated endpoint to unwrap a URL's full redirect chain.
    Returns the original URL, final destination, every hop in between,
    meta-refresh detections, shortener flags, and domain metadata.
    """
    _validate_url_syntax(request.url)
    
    try:
        from domain_module.shortener_expander import is_likely_shortener, expand_short_url
        from domain_module.redirect_unwrapper import unwrap_url
        from domain_module.domain_intelligence import get_domain_metadata, calculate_domain_risk
        
        is_shortener = is_likely_shortener(request.url)
        
        # Unwrap the full chain (network-bound; keep off the event loop)
        if is_shortener:
            unwrap_result = await _run_inference(expand_short_url, request.url)
        else:
            unwrap_result = await _run_inference(unwrap_url, request.url)
        
        final_url = unwrap_result.get("final_url", request.url)
        
        blocked = unwrap_result.get("resolution_state") == "blocked"
        if blocked:
            blocked_reason = unwrap_result.get("blocked_reason") or "Unsafe destination blocked by URL validation."
            metadata = {"status": "restricted", "reason": blocked_reason}
            risk = {
                "status": "restricted",
                "reason": blocked_reason,
                "domain_score": None,
                "domain_risk_level": "unavailable",
                "domain_signals": [],
                "metadata": metadata,
            }
        else:
            metadata = get_domain_metadata(final_url)
            risk = calculate_domain_risk(metadata)
        
        # Update stats safely
        try:
            db = get_db()
            if db is not None:
                stats_inc = {"total_scans": 1}
                if risk.get("domain_risk_level") == "phishing":
                    stats_inc["threats_blocked"] = 1
                await db.stats.update_one({"_id": "global"}, {"$inc": stats_inc})
        except Exception:
            pass
        
        # SECURITY: Sanitize error messages, blocked_reason, and URLs before API response
        from domain_module.domain_service import _extract_safe_error_codes, _sanitize_blocked_reason
        from domain_module.url_sanitizer import sanitize_url, sanitize_redirect_chain
        
        raw_errors = unwrap_result.get("errors", [])
        safe_errors = _extract_safe_error_codes(raw_errors)
        raw_blocked_reason = unwrap_result.get("blocked_reason")
        safe_blocked_reason = _sanitize_blocked_reason(raw_blocked_reason)
        
        # Sanitize all URLs
        safe_original_url = sanitize_url(request.url)
        safe_final_url = sanitize_url(final_url)
        safe_redirect_chain = sanitize_redirect_chain(unwrap_result.get("redirect_chain", []))
        
        return {
            "original_url": safe_original_url,  # Sanitized
            "final_url": safe_final_url,  # Sanitized
            "is_shortener": is_shortener,
            "redirect_chain": safe_redirect_chain,  # Sanitized
            "num_redirects": unwrap_result.get("num_redirects", 0),
            "loop_detected": unwrap_result.get("loop_detected", False),
            "suspicious_redirects": unwrap_result.get("suspicious_redirects", False),
            "resolution_state": unwrap_result.get("resolution_state", "failed"),
            "blocked_reason": safe_blocked_reason,  # Sanitized generic message
            "status": "restricted" if blocked else "available",
            "has_meta_refresh": any(
                hop.get("note") == "meta_refresh" 
                for hop in safe_redirect_chain
            ),
            "domain_risk": risk,
            "domain_metadata": metadata,
            "errors": safe_errors,  # Safe error codes only, never raw exceptions
        }
    except Exception as e:
        raise _internal_error(e)

# Registry endpoints
@app.get('/api/registry/models/')
async def api_list_models():
    try:
        from registry.registry import list_models
        return list_models()
    except Exception as e:
        raise _internal_error(e)


@app.get('/api/registry/models/{name}/latest')
async def api_get_latest(name: str):
    try:
        from registry.registry import get_model_metadata, get_latest_model_path, get_artifact_path
        meta = get_model_metadata(name)
        path = get_latest_model_path(name)
        artifact = get_artifact_path(name)
        size = None
        if artifact and os.path.exists(artifact):
            try:
                size = os.path.getsize(artifact)
            except Exception:
                size = None
        return { 'metadata': meta, 'artifact_path': path, 'artifact_size': size }
    except Exception as e:
        raise _internal_error(e)


@app.get('/api/registry/models/{name}/versions')
async def api_list_versions(name: str):
    try:
        from registry.registry import list_models, get_model_metadata, get_artifact_path
        versions_map = list_models(name)
        versions = versions_map.get(name, [])
        out = []
        for v in versions:
            meta = get_model_metadata(name, version=v)
            artifact = get_artifact_path(name, version=v)
            size = None
            if artifact and os.path.exists(artifact):
                try:
                    size = os.path.getsize(artifact)
                except Exception:
                    size = None
            out.append({'version': v, 'metadata': meta, 'artifact': os.path.basename(artifact) if artifact else None, 'size': size})
        return {'name': name, 'versions': out}
    except Exception as e:
        raise _internal_error(e)


@app.get('/api/registry/models/{name}/versions/{version}/artifact', dependencies=[Depends(require_admin)])
async def api_get_artifact(name: str, version: str):
    """Download a model artifact file for inspection. Returns 404 if not found."""
    try:
        from registry.registry import get_artifact_path
        artifact = get_artifact_path(name, version=version)
        if not artifact or not os.path.exists(artifact):
            raise HTTPException(status_code=404, detail='Artifact not found')
        # Basic safety: ensure artifact is inside registry models directory
        registry_root = os.path.abspath(os.path.join(os.path.dirname(__file__), 'registry', 'models'))
        artifact_abs = os.path.abspath(artifact)
        if not artifact_abs.startswith(registry_root):
            raise HTTPException(status_code=400, detail='Invalid artifact path')
        return FileResponse(artifact_abs, media_type='application/octet-stream', filename=os.path.basename(artifact_abs))
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


@app.post('/api/registry/promote', dependencies=[Depends(require_admin)])
async def api_promote_model(name: str = Form(...), version: Optional[str] = Form(None)):
    """Promote a registry model version to the active meta-learner used by the ensemble.
    POST form fields: name (required), version (optional — defaults to latest)
    Returns JSON: { "promoted_to": <path> }
    """
    try:
        from registry.registry import promote_model
        dest = promote_model(name, version=version)
        if not dest:
            raise HTTPException(status_code=404, detail='Model/version not found')
        return { 'promoted_to': dest }
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


async def _auto_investigation(kind: str, target: str, result: dict,
                              filename: str = "") -> None:
    """M34 opt-in: record a unified investigation for a modality result.
    Best-effort — never breaks the analysis response."""
    try:
        from investigation_module.service import auto_record
        uid = await auto_record(kind, target, result, client="api",
                                filename=filename)
        if uid:
            result["unified_investigation_id"] = uid
    except Exception:
        pass


def _wants_investigation(flag: Optional[str]) -> bool:
    return str(flag or "").strip().lower() in ("1", "true", "yes", "on")


@app.post("/api/analyze-ensemble/", dependencies=[Depends(bounded_scan_slot)])
async def analyze_ensemble(
    url: str = Form(...),
    text: Optional[str] = Form(None),
    image: Optional[UploadFile] = File(None),
    record_investigation: Optional[str] = Form(None),
):
    if not ENSEMBLE_READY:
        raise HTTPException(status_code=503, detail="Ensemble Engine is not available yet.")
    _validate_url_syntax(url)
    if text and len(text) > MAX_TEXT_LENGTH:
        raise HTTPException(status_code=400, detail=f'Text exceeds {MAX_TEXT_LENGTH} character limit')
    vision_image_bytes = None
    vision_status = None
    thumbnail_b64 = None
    if image:
        image_bytes = await _validate_image(image)
        vision_image_bytes = image_bytes
        vision_status = {"status": "available", "applicable": True, "input_scope": "submitted_image"}
    else:
        try:
            from vision_module.screenshot_pipeline import SCREENSHOT_ENABLED, capture_screenshot

            # When screenshot capture is disabled, set vision_status immediately and skip the call.
            if not SCREENSHOT_ENABLED:
                vision_status = {
                    "status": "unavailable",
                    "reason": "Automatic screenshot acquisition is disabled (SCREENSHOT_ENABLED=False).",
                    "applicable": False,
                    "input_scope": "not_collected",
                }
            else:
                # Screenshot enabled — check for SSRF block before proceeding.
                try:
                    from domain_module.redirect_unwrapper import validate_url_for_fetch
                    validate_url_for_fetch(url)
                except ValueError as exc:
                    vision_status = {
                        "status": "restricted",
                        "reason": f"Screenshot acquisition blocked for unsafe network destination: {exc}",
                        "applicable": True,
                    }

            if vision_status is None:
                # OCI14 — screenshot capture is blocking network+CPU work;
                # keep it off the event loop.
                ss_res = await _run_inference(capture_screenshot, url)
                thumb = ss_res.get('thumb')
                thumbnail_b64 = base64.b64encode(thumb).decode('ascii') if thumb else None
                if ss_res.get('is_real_screenshot'):
                    vision_image_bytes = ss_res.get('image_bytes')
                    vision_status = {"status": "available", "applicable": True, "input_scope": "captured_screenshot"}
                elif ss_res.get('error'):
                    vision_status = {
                        "status": "error",
                        "reason": str(ss_res['error']),
                        "applicable": SCREENSHOT_ENABLED,
                        "input_scope": "captured_screenshot" if SCREENSHOT_ENABLED else "not_collected",
                    }
                else:
                    vision_status = {
                        "status": "unavailable",
                        "reason": "Automatic screenshot acquisition did not produce a real screenshot.",
                        "applicable": SCREENSHOT_ENABLED,
                        "input_scope": "not_collected",
                    }
        except Exception as exc:
            vision_status = {
                "status": "error",
                "reason": str(exc),
                "applicable": bool(os.environ.get('SCREENSHOT_ENABLED') in ('1', 'true', 'True')),
                "input_scope": "not_collected",
            }

    try:
        result = await calculate_ensemble_score(
            url,
            text=text,
            image_bytes=vision_image_bytes,
            vision_status=vision_status,
        )

        # M40 — additive visual brand-intelligence evidence over the same
        # image bytes the vision engine scored (submitted or captured).
        # Evidence-only: never mutates ensemble scores or verdicts.
        if vision_image_bytes:
            try:
                from vision_module.visual_intel import analyze_visual_intelligence
                scope = (vision_status or {}).get("input_scope", "submitted_image")
                result["visual_intel"] = await _run_inference(
                    analyze_visual_intelligence,
                    vision_image_bytes, page_url=url, input_scope=scope)
            except Exception as vi_exc:
                logger.warning("Visual intelligence failed: %s", vi_exc)
        
        # Defense-in-depth: ensure no HTML content leaks into API response
        # (Primary filtering already done in fusion_engine.py)
        if 'redirect_analysis' in result and result['redirect_analysis']:
            html_fields = ['html_content', 'html_size_bytes', 'html_content_type',
                          'html_encoding', 'html_capture_status', 'html_capture_error']
            for field in html_fields:
                result['redirect_analysis'].pop(field, None)
        
        # Attach thumbnail if we generated one server-side
        if thumbnail_b64:
            result['thumbnail_base64'] = thumbnail_b64

        # M19 — additive: central calibration view (never mutates scores)
        try:
            from intelligence_module.calibration import calibrate_ensemble
            result['calibration'] = calibrate_ensemble(result)
        except Exception as cal_exc:
            logger.warning("Calibration view failed: %s", cal_exc)

        if _wants_investigation(record_investigation):
            await _auto_investigation("url", url, result)
            
        # Update global stats safely
        try:
            db = get_db()
            if db is not None:
                stats_inc = {"total_scans": 1}
                if result.get('ensemble_risk_level') == 'phishing':
                    stats_inc["threats_blocked"] = 1
                await db.stats.update_one({"_id": "global"}, {"$inc": stats_inc})
        except Exception:
            pass
            
        return result
    except Exception as e:
        raise _internal_error(e)

# ─── Compatibility Scan Endpoint ────────────────────────────────────────────────────────

@app.get("/api/scan/")
async def scan_help_get():
    return {
        "detail": "This endpoint accepts POST (form) with field 'url'. Use POST to scan URLs. Example: curl -X POST -F 'url=https://example.com' http://127.0.0.1:8000/api/scan/"
    }

@app.post("/api/scan/", dependencies=[Depends(bounded_scan_slot)])
async def scan(
    url: str = Form(...),
    text: Optional[str] = Form(None),
    image: Optional[UploadFile] = File(None),
    record_investigation: Optional[str] = Form(None),
):
    """Legacy endpoint kept for the browser extension.
    It forwards the request to the ensemble analyzer and returns the same payload.
    """
    return await analyze_ensemble(url=url, text=text, image=image,
                                  record_investigation=record_investigation)


# ─── Human-in-the-Loop (HITL) Endpoints ─────────────────────────────────────

@app.post("/api/hitl/submit/")
async def api_hitl_submit(
    url: str = Form(...),
    user_label: str = Form(...),
    evidence_snapshot: Optional[str] = Form(None),
    analyst_user: str = Depends(require_analyst),
):
    """Submit a URL for analyst review. Requires a signed analyst token —
    anonymous submissions could poison the HITL queue with fabricated
    labels and evidence snapshots."""
    _validate_url(url)
    if user_label not in ("phishing", "safe", "suspicious"):
        raise HTTPException(status_code=400, detail="Invalid user label. Must be phishing, safe, or suspicious.")
    from detector.hitl_service import submit_url
    snapshot = None
    if evidence_snapshot:
        try:
            parsed_snapshot = json.loads(evidence_snapshot)
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid evidence snapshot JSON.")
        if not isinstance(parsed_snapshot, dict):
            raise HTTPException(status_code=400, detail="Evidence snapshot must be an object.")
        snapshot = parsed_snapshot
    return await submit_url(url, user_label, snapshot)

@app.get("/api/hitl/pending/", dependencies=[Depends(require_admin)])
async def api_hitl_pending():
    from detector.hitl_service import get_pending_urls
    return await get_pending_urls()

@app.post("/api/hitl/claim/", dependencies=[Depends(require_admin)])
async def api_hitl_claim(
    url: str = Form(...),
    reviewer: Optional[str] = Form("admin"),
):
    _validate_url(url)
    from detector.hitl_service import set_case_status
    try:
        result = await set_case_status(url, "under_review", reviewer or "admin")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if result is None:
        raise HTTPException(status_code=404, detail="HITL case not found")
    return result

@app.post("/api/hitl/resolve/", dependencies=[Depends(require_admin)])
async def api_hitl_resolve(
    url: str = Form(...),
    final_label: str = Form(...),
    reviewer: Optional[str] = Form("admin"),
    comment: Optional[str] = Form(None),
):
    _validate_url(url)
    if final_label not in ("phishing", "safe", "suspicious", "needs_investigation"):
        raise HTTPException(
            status_code=400,
            detail="Invalid label. Must be phishing, safe, suspicious, or needs_investigation.",
        )
    from detector.hitl_service import resolve_url
    try:
        res = await resolve_url(url, final_label, reviewer or "admin", comment)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not res:
        raise HTTPException(status_code=404, detail="URL not found in HITL queue")
    return res

@app.get("/api/hitl/audit-logs/", dependencies=[Depends(require_admin)])
async def api_hitl_audit_logs():
    from detector.hitl_service import get_audit_logs
    return await get_audit_logs()


# ─── Phase II — Adaptive Phishing Discovery, Intelligence & Protection ──────

async def _phase2_full_analysis(url: str) -> dict:
    """Run the shared Phase II pipeline for one URL.

    Executes: scan context (domain + redirects + Guardian) → Campaign DNA →
    Behaviour Change → Predictive Intelligence → Forensics. HTML content is
    used transiently and never persisted or returned.
    """
    from phase2_context import build_scan_context
    from campaign_module.dna import build_dna
    from campaign_module.service import record_observation, get_campaign
    from behavior_module.service import record_snapshot
    from predictive_module.service import assess_emerging_risk
    from forensic_module.service import generate_report, store_report

    ctx = await build_scan_context(url, include_html=True)

    # Module 2 — Campaign DNA Fingerprinting
    dna = build_dna(ctx)
    campaign_result = await record_observation(dna)

    # M18 — Threat Relationship Graph (additive; failures never break Phase II)
    graph_summary = None
    try:
        from graph_module.service import ingest_dna, add_similarity_edges
        await ingest_dna(dna, campaign_result.get("campaign_id"))
        sim_edges = await add_similarity_edges(
            dna, campaign_result.get("campaign_id"))
        graph_summary = {"ingested": True, "similarity_edges": len(sim_edges)}
    except Exception as exc:
        logger.warning("Graph ingest failed for %s: %s", _log_safe_url(url), exc)

    # Module 3 — Website Behaviour Change Detection
    behavior_result = await record_snapshot(ctx)

    # Module 4 — Predictive Phishing Intelligence
    prediction = assess_emerging_risk(
        ctx,
        campaign_matches=campaign_result.get("matches") or [],
        behavior_diff=behavior_result.get("diff"),
    )

    # Module 5 — AI-Powered Phishing Forensics
    report = generate_report(
        ctx,
        campaign=campaign_result,
        behavior=behavior_result,
        prediction=prediction,
    )
    await store_report(report)

    return {
        "url": url,
        "subject": report["subject"],
        "campaign_dna": {
            "campaign_id": campaign_result.get("campaign_id"),
            "dna": dna,
            "matches": campaign_result.get("matches") or [],
            "match_count": campaign_result.get("match_count", 0),
        },
        "behaviour_change": {
            "diff": behavior_result.get("diff"),
            "history_depth": behavior_result.get("history_depth"),
            "is_first_observation": behavior_result.get("is_first_observation"),
        },
        "predictive_intelligence": prediction,
        "forensics": {
            "report_id": report["report_id"],
            "overall_assessment": report["overall_assessment"],
            "risk_factors": report["risk_factors"],
            "narrative": report["narrative"],
            "timeline": report["timeline"],
            "sections": report["sections"],
        },
        "engine_evidence": {
            "domain_score": ctx.get("domain_score"),
            "domain_signals": ctx.get("domain_signals") or [],
            "ti_details": ctx.get("ti_details"),
            "guardian": {
                "analysis_status": (ctx.get("guardian") or {}).get("analysis_status"),
                "overall_risk_score": (ctx.get("guardian") or {}).get("overall_risk_score"),
                "credential_forms": (ctx.get("guardian") or {}).get("credential_forms"),
            } if ctx.get("guardian") else None,
            "errors": ctx.get("errors") or [],
        },
        # M17 — additive: unknown-threat discovery + brand impersonation.
        # Pure evidence fusion over the same ctx; never overrides verdicts.
        "discovery": _discovery_from_context(ctx, url),
        # M18 — additive: relationship-graph ingestion summary
        "graph": graph_summary,
        # M28 — additive: advanced detection evidence (DOM/JS/brand/redirect/
        # credential-behaviour). Evidence signals only — never a verdict.
        "advanced_detection": ctx.get("advanced_detection"),
        # M40 — additive: visual brand-intelligence. Requires a real captured
        # screenshot; explicit unavailable state otherwise. Evidence-only.
        "visual_intelligence": await _visual_intel_for_url(
            ctx.get("final_url") or url),
    }


async def _visual_intel_for_url(url: str) -> dict:
    """M40 — run visual brand intelligence on a captured screenshot.

    Only attempts capture when SCREENSHOT_ENABLED is set (same gate as the
    ensemble path); otherwise returns an explicit unavailable state. The
    screenshot pipeline performs its own SSRF validation before fetching.
    """
    base = {"detector_id": "visual_brand_intel",
            "detector_version": "1.0.0"}
    try:
        from vision_module.screenshot_pipeline import (
            SCREENSHOT_ENABLED, capture_screenshot)
        if not SCREENSHOT_ENABLED:
            return {**base, "status": "unavailable",
                    "reason": "screenshot_capture_disabled",
                    "brand_candidates": [], "features": {}, "metrics": {},
                    "limitations": ["Visual analysis requires a real captured "
                                    "screenshot; automatic capture is disabled."]}
        ss = await _run_inference(capture_screenshot, url)
        img = ss.get("image_bytes") if ss.get("is_real_screenshot") else None
        if not img:
            return {**base, "status": "unavailable",
                    "reason": ss.get("error") or "no_real_screenshot",
                    "brand_candidates": [], "features": {}, "metrics": {}}
        from vision_module.visual_intel import analyze_visual_intelligence
        return await _run_inference(
            analyze_visual_intelligence,
            img, page_url=url, input_scope="captured_screenshot")
    except Exception as exc:
        logger.warning("Visual intelligence unavailable for %s: %s", _log_safe_url(url), exc)
        return {**base, "status": "error",
                "reason": type(exc).__name__,
                "brand_candidates": [], "features": {}, "metrics": {}}


def _discovery_from_context(ctx: dict, url: str) -> dict | None:
    """Run discovery assessment on an existing Phase II context (additive)."""
    try:
        from discovery_module.discovery import assess_discovery
        dr = ctx.get("domain_result") or {}
        return assess_discovery({
            "url": url,
            "final_url": ctx.get("final_url") or url,
            "hostname": ctx.get("hostname") or "",
            "metadata": ctx.get("metadata") or {},
            "domain_score": ctx.get("domain_score"),
            "domain_risk_level": dr.get("domain_risk_level"),
            "domain_signals": ctx.get("domain_signals") or [],
            "redirect_analysis": ctx.get("redirect_analysis") or {},
            "guardian": ctx.get("guardian"),
            "ti_details": ctx.get("ti_details"),
        })
    except Exception as exc:
        logger.warning("Discovery assessment failed for %s: %s", _log_safe_url(url), exc)
        return None


# ─── M29 — Email Security Intelligence ──────────────────────────────────────

@app.post("/api/email/analyze/", dependencies=[Depends(bounded_scan_slot)])
async def email_analyze(
    file: UploadFile = File(...),
    do_dns: bool = Form(True),
    record_investigation: Optional[str] = Form(None),
):
    """Analyse an uploaded .eml message for phishing/BEC indicators.

    The message is treated as fully untrusted: attachments are never opened
    or executed, no remote content is loaded, and all output is sanitised.
    """
    filename = file.filename or ""
    if not filename.lower().endswith((".eml", ".msg")):
        raise HTTPException(status_code=400, detail="Only .eml (and unsupported .msg probe) files are accepted.")
    try:
        from email_module.limits import MAX_BASE64_CHARS
        # Multipart transport bound — generous for base64-free binary upload.
        max_bytes = MAX_BASE64_CHARS
        data = await file.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise HTTPException(status_code=413, detail="Message exceeds size limit.")
        from email_module.service import analyze_email, record_email_evidence
        report = await analyze_email(data, filename=filename, do_dns=do_dns)
        # Persist compact evidence summary (never bodies/attachments).
        try:
            await record_email_evidence(report)
        except Exception:
            pass
        if _wants_investigation(record_investigation):
            await _auto_investigation("email", report.get("subject") or filename,
                                      report, filename=filename)
        return report
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


# ─── M30 — Document / Image / QR Intelligence ───────────────────────────────

@app.post("/api/documents/analyze/", dependencies=[Depends(bounded_scan_slot)])
async def document_analyze(
    file: UploadFile = File(...),
    do_ocr: bool = Form(True),
    record_investigation: Optional[str] = Form(None),
):
    """Analyse an uploaded document/image for threat indicators.

    Supported (signature-verified): PNG/JPEG/GIF/BMP/WEBP images, PDF
    (text + scanned via OCR), DOCX, XLSX, HTML attachments, plain text.
    Macro-enabled formats are rejected. Nothing is executed and no
    external content is fetched; all output is sanitised.
    """
    filename = file.filename or ""
    try:
        from document_module.limits import MAX_DOC_BYTES
        data = await file.read(MAX_DOC_BYTES + 1)
        if len(data) > MAX_DOC_BYTES:
            raise HTTPException(status_code=413, detail="Document exceeds size limit.")
        from document_module.service import analyze_document, record_document_evidence
        report = await analyze_document(data, filename=filename, do_ocr=do_ocr)
        try:
            await record_document_evidence(report)
        except Exception:
            pass
        if _wants_investigation(record_investigation):
            await _auto_investigation("document", filename, report,
                                      filename=filename)
        return report
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


class Phase2Request(BaseModel):
    url: str
    record_investigation: bool = False


@app.post("/api/phase2/scan/", dependencies=[Depends(bounded_scan_slot)])
async def phase2_scan(request: Phase2Request):
    """Full Phase II analysis: campaign DNA, behaviour change, prediction, forensics."""
    _validate_url_syntax(request.url)
    try:
        result = await _phase2_full_analysis(request.url)
        if request.record_investigation:
            await _auto_investigation("url", request.url, result)
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


@app.get("/api/phase2/behavior/history/")
async def phase2_behavior_history(domain: str):
    """Return stored behaviour snapshots for a registrable domain."""
    from behavior_module.service import get_history
    try:
        return {"domain": domain, "snapshots": await get_history(domain)}
    except Exception as e:
        raise _internal_error(e)


@app.get("/api/phase2/campaigns/{campaign_id}")
async def phase2_campaign_detail(campaign_id: str):
    """Return a campaign profile and its observed member URLs."""
    from campaign_module.service import get_campaign
    try:
        campaign = await get_campaign(campaign_id)
        if campaign is None:
            raise HTTPException(status_code=404, detail="Campaign not found")
        return campaign
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


@app.get("/api/phase2/campaigns/")
async def phase2_campaigns_list(limit: int = 50):
    """List known campaigns, most recently seen first."""
    from campaign_module.service import list_campaigns
    try:
        limit = max(1, min(int(limit), 200))
        return {"campaigns": await list_campaigns(limit=limit)}
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


@app.post("/api/phase2/campaign/fingerprint/")
async def phase2_campaign_fingerprint(request: Phase2Request):
    """Generate a Campaign DNA fingerprint for a URL without recording it."""
    _validate_url_syntax(request.url)
    try:
        from phase2_context import build_scan_context
        from campaign_module.dna import build_dna
        ctx = await build_scan_context(request.url, include_html=True)
        return {"fingerprint": build_dna(ctx)}
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


class CampaignObserveRequest(BaseModel):
    url: str
    record: bool = True


@app.post("/api/phase2/campaign/observe/")
async def phase2_campaign_observe(request: CampaignObserveRequest):
    """Fingerprint a URL and correlate it against stored observations.

    ``record=true`` persists the observation and campaign membership;
    ``record=false`` performs a similarity lookup only.
    """
    _validate_url_syntax(request.url)
    try:
        from phase2_context import build_scan_context
        from campaign_module.dna import build_dna
        from campaign_module.service import record_observation, find_similar
        ctx = await build_scan_context(request.url, include_html=True)
        dna = build_dna(ctx)
        if request.record:
            result = await record_observation(dna)
            result["fingerprint"] = dna
            return result
        return {"fingerprint": dna, "similarity": await find_similar(dna)}
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


@app.post("/api/phase2/campaign/match/")
async def phase2_campaign_match(request: Phase2Request):
    """Similarity lookup only — never persists the observation."""
    _validate_url_syntax(request.url)
    try:
        from phase2_context import build_scan_context
        from campaign_module.dna import build_dna
        from campaign_module.service import find_similar
        ctx = await build_scan_context(request.url, include_html=True)
        dna = build_dna(ctx)
        return {"fingerprint": dna, "similarity": await find_similar(dna)}
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


# ── M18 — Threat Relationship Graph API ──────────────────────────────────────

class GraphEntityRequest(BaseModel):
    entity_type: str
    entity_id: str          # raw value, e.g. "evil.com" or "1.2.3.4"
    depth: int = 1


@app.post("/api/graph/neighbors/")
async def graph_neighbors(request: GraphEntityRequest):
    """Bounded BFS neighborhood around an entity (depth ≤ 2)."""
    from graph_module.service import neighbors
    from graph_module.graph import ENTITY_TYPES
    try:
        et = request.entity_type.strip().lower()
        if et not in ENTITY_TYPES:
            raise HTTPException(status_code=400,
                                detail=f"entity_type must be one of {sorted(ENTITY_TYPES)}")
        return await neighbors(et, request.entity_id, depth=request.depth)
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


@app.get("/api/graph/investigation/{domain}")
async def graph_investigation(domain: str):
    """Analyst investigation summary + ego graph for a domain."""
    from graph_module.service import investigation_summary
    try:
        return await investigation_summary(domain)
    except Exception as e:
        raise _internal_error(e)


@app.get("/api/graph/campaign/{campaign_id}")
async def graph_campaign(campaign_id: str):
    """Relationship graph for a campaign's member domains."""
    from graph_module.service import campaign_graph
    try:
        result = await campaign_graph(campaign_id)
        if result.get("error"):
            raise HTTPException(status_code=404, detail=result["error"])
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


@app.get("/api/graph/")
async def graph_filtered(entity_type: str | None = None,
                         rel_type: str | None = None,
                         confidence: str | None = None,
                         limit: int = 100):
    """Filtered graph retrieval (entities/edges with evidence)."""
    from graph_module.service import filter_graph
    try:
        return await filter_graph(entity_type=entity_type, rel_type=rel_type,
                                  confidence=confidence, limit=limit)
    except Exception as e:
        raise _internal_error(e)


# ── M19 — Intelligence management API ────────────────────────────────────────

class CalibrateRequest(BaseModel):
    ensemble_result: dict
    extra_signals: Optional[dict] = None


@app.post("/api/intel/calibrate/")
async def intel_calibrate(request: CalibrateRequest):
    """Central risk calibration view over a stored/passed ensemble result."""
    from intelligence_module.calibration import calibrate_ensemble
    try:
        return calibrate_ensemble(request.ensemble_result,
                                  request.extra_signals)
    except Exception as e:
        raise _internal_error(e)


@app.get("/api/intel/feeds/")
async def intel_feeds():
    """Threat-feed health: per-source status, freshness, entry counts."""
    from intelligence_module.feed_manager import feed_health
    try:
        return feed_health()
    except Exception as e:
        raise _internal_error(e)


@app.post("/api/intel/feeds/sync/", dependencies=[Depends(require_admin)])
async def intel_feeds_sync():
    """Trigger a feed sync and return updated health telemetry."""
    from intelligence_module.feed_manager import sync_all
    try:
        out = await _run_inference(sync_all)
        # M53 — feed sync event (global/broadcast).
        try:
            from realtime_module.bus import emit_safe
            await emit_safe("*", "feed.synced", "threat_feeds",
                            {"index_delta": out.get("index_delta")},
                            source="feed_manager", dedup_window_s=30)
        except Exception:
            pass
        return out
    except Exception as e:
        raise _internal_error(e)


@app.get("/api/intel/feeds/reliability/")
async def intel_feeds_reliability():
    """M31 — per-source reliability grading (heuristic, labelled)."""
    from infra_module.reliability import reliability_report
    try:
        return reliability_report()
    except Exception as e:
        raise _internal_error(e)


# ─── M31 — Infrastructure Intelligence ───────────────────────────────────────

class InfraAnalyzeRequest(BaseModel):
    url: str
    record: bool = True


@app.post("/api/infra/analyze/", dependencies=[Depends(bounded_scan_slot)])
async def infra_analyze(request: InfraAnalyzeRequest):
    """Collect DNS/ASN/TLS infrastructure evidence for a URL.

    SSRF-guarded, per-domain rate-limited, all fields carry provenance
    (state + source + observed_at).  Unavailable data is reported as such.
    """
    from infra_module.service import collect_and_record, collect_infrastructure
    url = (request.url or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="url is required")
    try:
        if request.record:
            result = await collect_and_record(url)
            report = result.get("report") or {}
            report["change_monitoring"] = {
                "stored": result.get("stored", False),
                "diff": result.get("diff"),
            }
            if result.get("network_analysis"):
                report["network_analysis"] = result["network_analysis"]
            return report
        return await _run_inference(collect_infrastructure, url)
    except Exception as e:
        raise _internal_error(e)


# ─── M31 — Predictive evaluation & drift ─────────────────────────────────────

class PredictiveEvaluateRequest(BaseModel):
    records: list[dict]
    model: str = "heuristic"
    threshold: float = 0.5
    temporal: bool = False


@app.post("/api/predictive/evaluate/", dependencies=[Depends(bounded_scan_slot)])
async def predictive_evaluate(request: PredictiveEvaluateRequest):
    """Evaluate predictive scores against labels with temporal splitting.

    Bounded input (≤5000 records).  Metrics undefined for degenerate inputs
    are reported as null — never fabricated.
    """
    from predictive_module.evaluate import (compare_models, evaluate,
                                            temporal_split)
    records = request.records or []
    if len(records) > 5000:
        raise HTTPException(status_code=413,
                            detail="Too many records (max 5000)")
    try:
        result = {"model": request.model}
        if request.temporal:
            split = temporal_split(records)
            result["temporal_split"] = split
            result["evaluation"] = evaluate(split["test"], name=request.model,
                                            threshold=request.threshold)
        else:
            result["evaluation"] = evaluate(records, name=request.model,
                                            threshold=request.threshold)
        return result
    except Exception as e:
        raise _internal_error(e)


@app.get("/api/predictive/drift/", dependencies=[Depends(require_analyst)])
async def predictive_drift(limit: int = 2000, windows: int = 4):
    """M31 — drift report over analyst feedback joined to scan predictions.

    Analyst-gated: feedback-derived statistics are not public.
    """
    from predictive_module.evaluate import drift_report
    from intelligence_module.evidence import (feedback_history,
                                               get_evidence)
    try:
        limit = max(1, min(int(limit or 2000), 5000))
        windows = max(2, min(int(windows or 4), 10))
        fb = await feedback_history(limit=limit)
        labels = {r.get("scan_id"): r.get("verdict")
                  for r in (fb.get("feedback") or [])}
        ev = await get_evidence(limit=limit)
        # Score proxy: max risk_contribution observed for the scan.
        scores: dict[str, float] = {}
        times: dict[str, float] = {}
        for r in (ev.get("records") or []):
            sid = r.get("scan_id")
            rc = r.get("risk_contribution")
            if sid and isinstance(rc, (int, float)):
                scores[sid] = max(scores.get(sid, 0.0), float(rc))
                ts = r.get("timestamp")
                if isinstance(ts, (int, float)):
                    times[sid] = max(times.get(sid, 0.0), float(ts))
        records = [{
            "score": scores.get(sid),
            "label": verdict,
            "timestamp": times.get(sid),
        } for sid, verdict in labels.items()]
        report = drift_report(records, windows=windows)
        report["feedback_records"] = len(records)
        report["note"] += (" Scores are max observed risk_contribution "
                           "per scan; feedback without evidence scores "
                           "are excluded, not imputed.")
        return report
    except Exception as e:
        raise _internal_error(e)


# ─── M32 — SOC & Incident Management ─────────────────────────────────────────

async def _soc_actor(analyst: str = Depends(require_analyst)) -> dict:
    """Authenticated SOC actor: username from token + tenant context derived
    server-side from org membership (never client input — M33)."""
    from enterprise_module.context import resolve_principal
    try:
        ctx = await resolve_principal(analyst)
    except Exception:
        ctx = {"username": analyst, "org_id": "default",
               "org_role": "analyst", "soc_role": "analyst"}
    return {"username": ctx["username"], "org_id": ctx["org_id"],
            "org_role": ctx.get("org_role"),
            "role": ctx.get("soc_role") or "analyst"}


def _soc_error(exc: Exception):
    if isinstance(exc, LookupError):
        raise HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, PermissionError):
        raise HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, ValueError):
        raise HTTPException(status_code=400, detail=str(exc))
    raise _internal_error(exc)


class IncidentCreateRequest(BaseModel):
    title: str
    description: str = ""
    severity: str = "medium"
    priority: str = "p3"
    url: Optional[str] = None
    campaign_id: Optional[str] = None
    client_request_id: Optional[str] = None


class TransitionRequest(BaseModel):
    to_state: str
    reason: str = ""


class AssignRequest(BaseModel):
    assignee: str


class NoteRequest(BaseModel):
    body: str
    kind: str = "note"


class NoteEditRequest(BaseModel):
    body: str


class EvidenceLinkRequest(BaseModel):
    evidence_id: Optional[str] = None
    scan_id: Optional[str] = None
    kind: str = "intel_evidence"
    note: str = ""


class AdjudicateRequest(BaseModel):
    verdict: str
    rationale: str = ""


@app.get("/api/soc/overview/")
async def soc_overview(actor: dict = Depends(_soc_actor)):
    from soc_module.service import overview
    try:
        return await overview(actor)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/incidents/")
async def soc_incident_create(req: IncidentCreateRequest,
                              actor: dict = Depends(_soc_actor)):
    from soc_module.service import create_incident
    try:
        return await create_incident(
            actor, req.title, req.description, req.severity, req.priority,
            req.url, req.campaign_id, req.client_request_id)
    except Exception as e:
        _soc_error(e)


@app.get("/api/soc/incidents/")
async def soc_incidents(state: Optional[str] = None,
                        assignee: Optional[str] = None,
                        severity: Optional[str] = None,
                        actor: dict = Depends(_soc_actor)):
    from soc_module.service import list_incidents
    try:
        return await list_incidents(actor, state, assignee, severity)
    except Exception as e:
        _soc_error(e)


@app.get("/api/soc/incidents/{incident_id}/")
async def soc_incident_detail(incident_id: str,
                              actor: dict = Depends(_soc_actor)):
    from soc_module.service import get_incident
    try:
        return await get_incident(actor, incident_id)
    except Exception as e:
        _soc_error(e)


@app.get("/api/soc/incidents/{incident_id}/audit/")
async def soc_incident_audit(incident_id: str,
                             actor: dict = Depends(_soc_actor)):
    from soc_module.service import audit_trail
    try:
        return await audit_trail(actor, incident_id)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/incidents/{incident_id}/transition/")
async def soc_incident_transition(incident_id: str, req: TransitionRequest,
                                  actor: dict = Depends(_soc_actor)):
    from soc_module.service import transition
    try:
        return await transition(actor, incident_id, req.to_state, req.reason)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/incidents/{incident_id}/assign/")
async def soc_incident_assign(incident_id: str, req: AssignRequest,
                              actor: dict = Depends(_soc_actor)):
    from soc_module.service import assign
    try:
        return await assign(actor, incident_id, req.assignee)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/incidents/{incident_id}/notes/")
async def soc_incident_note(incident_id: str, req: NoteRequest,
                            actor: dict = Depends(_soc_actor)):
    from soc_module.service import add_note
    try:
        return await add_note(actor, incident_id, req.body, req.kind)
    except Exception as e:
        _soc_error(e)


@app.put("/api/soc/notes/{note_id}/")
async def soc_note_edit(note_id: str, req: NoteEditRequest,
                        actor: dict = Depends(_soc_actor)):
    from soc_module.service import edit_note
    try:
        return await edit_note(actor, note_id, req.body)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/incidents/{incident_id}/evidence/")
async def soc_incident_evidence(incident_id: str, req: EvidenceLinkRequest,
                                actor: dict = Depends(_soc_actor)):
    from soc_module.service import add_evidence
    try:
        return await add_evidence(actor, incident_id, req.evidence_id,
                                  req.scan_id, req.kind, req.note)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/incidents/{incident_id}/adjudicate/")
async def soc_incident_adjudicate(incident_id: str, req: AdjudicateRequest,
                                  actor: dict = Depends(_soc_actor)):
    from soc_module.service import adjudicate
    try:
        return await adjudicate(actor, incident_id, req.verdict, req.rationale)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/incidents/{incident_id}/report/")
async def soc_incident_report(incident_id: str,
                              actor: dict = Depends(_soc_actor)):
    from soc_module.service import generate_report
    try:
        return await generate_report(actor, incident_id)
    except Exception as e:
        _soc_error(e)


@app.get("/api/soc/reports/{report_id}/")
async def soc_report_detail(report_id: str,
                            actor: dict = Depends(_soc_actor)):
    from soc_module.service import get_report
    try:
        return await get_report(actor, report_id)
    except Exception as e:
        _soc_error(e)


# ─── M50 — SOC AI Copilot (grounded, read-only) ─────────────────────────────

class CopilotAskRequest(BaseModel):
    question: str


class CopilotFeedbackRequest(BaseModel):
    rating: str
    comment: str = ""


@app.post("/api/soc/incidents/{incident_id}/copilot/ask/")
async def soc_copilot_ask(incident_id: str, req: CopilotAskRequest,
                          actor: dict = Depends(_soc_actor)):
    """Grounded copilot Q&A. Read-only — no containment capability."""
    from soc_module import copilot
    try:
        return await copilot.ask(actor, incident_id, req.question)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/copilot/responses/{response_id}/feedback/")
async def soc_copilot_feedback(response_id: str, req: CopilotFeedbackRequest,
                               actor: dict = Depends(_soc_actor)):
    from soc_module import copilot
    try:
        return await copilot.record_feedback(actor, response_id,
                                             req.rating, req.comment)
    except Exception as e:
        _soc_error(e)


@app.get("/api/soc/copilot/feedback/")
async def soc_copilot_feedback_summary(incident_id: Optional[str] = None,
                                       actor: dict = Depends(_soc_actor)):
    from soc_module import copilot
    try:
        return await copilot.feedback_summary(actor, incident_id)
    except Exception as e:
        _soc_error(e)


# ─── M43 — SOC investigation orchestration ───────────────────────────────────

class OrchStartRequest(BaseModel):
    workflow_id: str = "investigation_triage"
    incident_id: Optional[str] = None
    investigation_id: Optional[str] = None
    client_request_id: Optional[str] = None


class OrchWorkflowRequest(BaseModel):
    workflow_id: str
    definition: dict = {}


class OrchDecideRequest(BaseModel):
    approve: bool
    note: str = ""


@app.get("/api/soc/orchestration/workflows/")
async def orch_workflows(actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.list_workflows(actor)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/orchestration/workflows/")
async def orch_register_workflow(req: OrchWorkflowRequest,
                                 actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.register_workflow(actor, req.workflow_id,
                                            req.definition)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/orchestration/runs/")
async def orch_start_run(req: OrchStartRequest,
                         actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.start_run(actor, req.workflow_id,
                                    req.incident_id,
                                    req.investigation_id,
                                    req.client_request_id)
    except Exception as e:
        _soc_error(e)


@app.get("/api/soc/orchestration/runs/")
async def orch_list_runs(incident_id: Optional[str] = None,
                         status: Optional[str] = None,
                         actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.list_runs(actor, incident_id, status)
    except Exception as e:
        _soc_error(e)


@app.get("/api/soc/orchestration/runs/{run_id}/")
async def orch_get_run(run_id: str, actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.get_run(actor, run_id)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/orchestration/runs/{run_id}/cancel/")
async def orch_cancel_run(run_id: str, actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.cancel_run(actor, run_id)
    except Exception as e:
        _soc_error(e)


@app.get("/api/soc/orchestration/runs/{run_id}/explain/")
async def orch_explain_run(run_id: str, actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.explain_run(actor, run_id)
    except Exception as e:
        _soc_error(e)


@app.get("/api/soc/orchestration/recommendations/")
async def orch_recommendations(run_id: Optional[str] = None,
                               status: Optional[str] = None,
                               actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.list_recommendations(actor, run_id, status)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/orchestration/recommendations/{rec_id}/request-approval/")
async def orch_request_approval(rec_id: str,
                                actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.request_approval(actor, rec_id)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/orchestration/recommendations/{rec_id}/execute/")
async def orch_execute(rec_id: str, actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.execute_recommendation(actor, rec_id)
    except Exception as e:
        _soc_error(e)


@app.get("/api/soc/orchestration/approvals/")
async def orch_approvals(status: Optional[str] = None,
                         actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.list_approvals(actor, status)
    except Exception as e:
        _soc_error(e)


@app.post("/api/soc/orchestration/approvals/{approval_id}/decide/")
async def orch_decide(approval_id: str, req: OrchDecideRequest,
                      actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.decide_approval(actor, approval_id, req.approve,
                                          req.note)
    except Exception as e:
        _soc_error(e)


@app.get("/api/soc/orchestration/executions/")
async def orch_executions(actor: dict = Depends(_soc_actor)):
    from soc_module import orchestration as orch
    try:
        return await orch.execution_history(actor)
    except Exception as e:
        _soc_error(e)


# ─── M51 — Threat hunting & advanced search ─────────────────────────────────

class HuntSearchRequest(BaseModel):
    spec: dict


class HuntSaveRequest(BaseModel):
    name: str
    spec: dict


class HuntPivotRequest(BaseModel):
    entity_type: str
    value: str


@app.post("/api/hunt/search/")
async def hunt_search(req: HuntSearchRequest,
                      actor: dict = Depends(_soc_actor)):
    """Execute a validated, tenant-scoped hunt spec."""
    from hunt_module import engine
    try:
        return await engine.search(actor, req.spec)
    except Exception as e:
        _soc_error(e)


@app.post("/api/hunt/searches/")
async def hunt_save(req: HuntSaveRequest,
                    actor: dict = Depends(_soc_actor)):
    from hunt_module import engine
    try:
        return await engine.save_search(actor, req.name, req.spec)
    except Exception as e:
        _soc_error(e)


@app.get("/api/hunt/searches/")
async def hunt_list(actor: dict = Depends(_soc_actor)):
    from hunt_module import engine
    try:
        return await engine.list_searches(actor)
    except Exception as e:
        _soc_error(e)


@app.post("/api/hunt/searches/{search_id}/run/")
async def hunt_run_saved(search_id: str,
                         actor: dict = Depends(_soc_actor)):
    from hunt_module import engine
    try:
        return await engine.run_saved(actor, search_id)
    except Exception as e:
        _soc_error(e)


@app.delete("/api/hunt/searches/{search_id}/")
async def hunt_archive(search_id: str,
                       actor: dict = Depends(_soc_actor)):
    from hunt_module import engine
    try:
        return await engine.archive_search(actor, search_id)
    except Exception as e:
        _soc_error(e)


@app.post("/api/hunt/pivot/")
async def hunt_pivot(req: HuntPivotRequest,
                     actor: dict = Depends(_soc_actor)):
    from hunt_module import engine
    try:
        return await engine.pivot(actor, req.entity_type, req.value)
    except Exception as e:
        _soc_error(e)


# ─── M33 — Enterprise: orgs, RBAC, API keys, webhooks, SIEM, playbooks ───────

def _ent_error(exc: Exception):
    if isinstance(exc, LookupError):
        raise HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, PermissionError):
        raise HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, ValueError):
        raise HTTPException(status_code=400, detail=str(exc))
    raise _internal_error(exc)


async def _ent_actor(analyst: str = Depends(require_analyst)) -> dict:
    """Analyst principal + tenant context for enterprise endpoints."""
    from enterprise_module.context import resolve_principal
    try:
        return await resolve_principal(analyst)
    except Exception:
        return {"username": analyst, "org_id": "default",
                "org_role": "analyst", "soc_role": "analyst"}


async def require_api_key(x_api_key: Optional[str] = Header(None, alias="X-Api-Key")):
    """Authenticate an integration caller by API key → org-scoped context."""
    from enterprise_module.api_keys import resolve_key
    ctx = await resolve_key(x_api_key or "")
    if not ctx:
        raise HTTPException(status_code=401, detail="Valid API key required")
    return ctx


class OrgCreateRequest(BaseModel):
    name: str


class MemberRequest(BaseModel):
    username: str
    role: str = "analyst"


class RoleRequest(BaseModel):
    role: str


class ApiKeyRequest(BaseModel):
    name: str
    scopes: list[str]
    expires_days: Optional[int] = None


class WebhookRequest(BaseModel):
    url: str
    events: list[str] = []
    secret: Optional[str] = None


class SiemConfigRequest(BaseModel):
    provider: str
    endpoint: str
    token: str = ""


class PlaybookRequest(BaseModel):
    name: str
    description: str = ""
    steps: list[dict]


class PlaybookRunRequest(BaseModel):
    incident_id: str
    params: dict = {}


class PlaybookDecideRequest(BaseModel):
    approve: bool
    note: str = ""


@app.get("/api/orgs/mine/")
async def org_mine(ctx: dict = Depends(_ent_actor)):
    from enterprise_module.context import get_org, list_members
    org = await get_org(ctx["org_id"])
    members = await list_members(ctx["org_id"])
    return {"org": org, "role": ctx.get("org_role"),
            "soc_role": ctx.get("soc_role"), "members": members["members"]}


@app.post("/api/orgs/", dependencies=[Depends(require_admin)])
async def org_create(req: OrgCreateRequest,
                     analyst: str = Depends(require_analyst)):
    from enterprise_module.context import create_org
    from enterprise_module.audit import record as audit_record
    try:
        org = await create_org(req.name, analyst)
        await audit_record(analyst, "org.created", org["org_id"],
                           {"name": org["name"]})
        return {"org": org}
    except Exception as e:
        _ent_error(e)


@app.post("/api/orgs/{org_id}/members/")
async def org_add_member(org_id: str, req: MemberRequest,
                         ctx: dict = Depends(_ent_actor)):
    from enterprise_module.context import add_member
    from enterprise_module.audit import record as audit_record
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin",))
        if ctx["org_id"] != org_id:
            raise PermissionError("cannot manage members of another org")
        res = await add_member(org_id, req.username, req.role, ctx["username"])
        await audit_record(ctx["username"], "member.added",
                           res["member"].get("member_id"),
                           {"username": req.username, "role": req.role},
                           org_id=org_id)
        return res
    except Exception as e:
        _ent_error(e)


@app.get("/api/orgs/{org_id}/members/")
async def org_list_members(org_id: str, ctx: dict = Depends(_ent_actor)):
    from enterprise_module.context import list_members
    if ctx["org_id"] != org_id:
        raise HTTPException(status_code=403, detail="cross-org access denied")
    return await list_members(org_id)


@app.post("/api/orgs/{org_id}/members/{username}/role/")
async def org_member_role(org_id: str, username: str, req: RoleRequest,
                          ctx: dict = Depends(_ent_actor)):
    from enterprise_module.context import set_member_role
    from enterprise_module.audit import record as audit_record
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin",))
        if ctx["org_id"] != org_id:
            raise PermissionError("cannot manage members of another org")
        res = await set_member_role(org_id, username, req.role, ctx["username"])
        await audit_record(ctx["username"], "member.role_changed",
                           res["member_id"], {"role": req.role}, org_id=org_id)
        return res
    except Exception as e:
        _ent_error(e)


@app.delete("/api/orgs/{org_id}/members/{username}/")
async def org_member_remove(org_id: str, username: str,
                            ctx: dict = Depends(_ent_actor)):
    from enterprise_module.context import remove_member
    from enterprise_module.audit import record as audit_record
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin",))
        if ctx["org_id"] != org_id:
            raise PermissionError("cannot manage members of another org")
        res = await remove_member(org_id, username, ctx["username"])
        await audit_record(ctx["username"], "member.removed",
                           username, org_id=org_id)
        return res
    except Exception as e:
        _ent_error(e)


# ── API keys ─────────────────────────────────────────────────────────────────

@app.post("/api/keys/")
async def api_key_create(req: ApiKeyRequest, ctx: dict = Depends(_ent_actor)):
    from enterprise_module.api_keys import create_key
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin",))
        return await create_key(ctx, req.name, req.scopes, req.expires_days)
    except Exception as e:
        _ent_error(e)


@app.get("/api/keys/")
async def api_key_list(ctx: dict = Depends(_ent_actor)):
    from enterprise_module.api_keys import list_keys
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin",))
        return await list_keys(ctx)
    except Exception as e:
        _ent_error(e)


@app.post("/api/keys/{key_id}/revoke/")
async def api_key_revoke(key_id: str, ctx: dict = Depends(_ent_actor)):
    from enterprise_module.api_keys import revoke_key
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin",))
        return await revoke_key(ctx, key_id)
    except Exception as e:
        _ent_error(e)


@app.post("/api/keys/{key_id}/rotate/")
async def api_key_rotate(key_id: str, ctx: dict = Depends(_ent_actor)):
    from enterprise_module.api_keys import rotate_key
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin",))
        return await rotate_key(ctx, key_id)
    except Exception as e:
        _ent_error(e)


# ── Webhooks ─────────────────────────────────────────────────────────────────

@app.post("/api/webhooks/")
async def webhook_subscribe(req: WebhookRequest, ctx: dict = Depends(_ent_actor)):
    from enterprise_module.webhooks import subscribe
    from enterprise_module.context import require_org_role
    from enterprise_module.audit import record as audit_record
    try:
        require_org_role(ctx, ("org_admin", "analyst"))
        res = await subscribe(ctx, req.url, req.events, req.secret)
        await audit_record(ctx["username"], "webhook.created",
                           res["hook"]["hook_id"], {"url": req.url},
                           org_id=ctx["org_id"])
        return res
    except Exception as e:
        _ent_error(e)


@app.get("/api/webhooks/")
async def webhook_list(ctx: dict = Depends(_ent_actor)):
    from enterprise_module.webhooks import list_hooks
    return await list_hooks(ctx)


@app.delete("/api/webhooks/{hook_id}/")
async def webhook_delete(hook_id: str, ctx: dict = Depends(_ent_actor)):
    from enterprise_module.webhooks import delete_hook
    from enterprise_module.context import require_org_role
    from enterprise_module.audit import record as audit_record
    try:
        require_org_role(ctx, ("org_admin",))
        res = await delete_hook(ctx, hook_id)
        await audit_record(ctx["username"], "webhook.disabled", hook_id,
                           org_id=ctx["org_id"])
        return res
    except Exception as e:
        _ent_error(e)


@app.get("/api/webhooks/deliveries/")
async def webhook_deliveries(ctx: dict = Depends(_ent_actor)):
    from enterprise_module.webhooks import deliveries_for
    return await deliveries_for(ctx["org_id"])


# ── SIEM ─────────────────────────────────────────────────────────────────────

@app.post("/api/siem/configure/")
async def siem_configure(req: SiemConfigRequest, ctx: dict = Depends(_ent_actor)):
    from enterprise_module.siem import configure
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin",))
        return await configure(ctx, req.provider, req.endpoint, req.token)
    except Exception as e:
        _ent_error(e)


@app.get("/api/siem/status/")
async def siem_status(ctx: dict = Depends(_ent_actor)):
    from enterprise_module.siem import status
    return await status(ctx)


@app.post("/api/siem/export/")
async def siem_export(ctx: dict = Depends(_ent_actor)):
    from enterprise_module.siem import export_admin_audit
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin", "analyst"))
        return await export_admin_audit(ctx)
    except Exception as e:
        _ent_error(e)


@app.get("/api/siem/exports/")
async def siem_exports(ctx: dict = Depends(_ent_actor)):
    from enterprise_module.siem import export_history
    return await export_history(ctx)


# ── Playbooks ────────────────────────────────────────────────────────────────

@app.post("/api/playbooks/")
async def playbook_create(req: PlaybookRequest, ctx: dict = Depends(_ent_actor)):
    from enterprise_module.playbooks import create_playbook
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin", "analyst"))
        return await create_playbook(ctx, req.name, req.steps, req.description)
    except Exception as e:
        _ent_error(e)


@app.get("/api/playbooks/")
async def playbook_list(ctx: dict = Depends(_ent_actor)):
    from enterprise_module.playbooks import list_playbooks
    return await list_playbooks(ctx)


@app.post("/api/playbooks/{playbook_id}/status/")
async def playbook_status(playbook_id: str, req: RoleRequest,
                          ctx: dict = Depends(_ent_actor)):
    from enterprise_module.playbooks import set_status
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin",))
        return await set_status(ctx, playbook_id, req.role)  # role=status
    except Exception as e:
        _ent_error(e)


@app.post("/api/playbooks/{playbook_id}/run/")
async def playbook_run(playbook_id: str, req: PlaybookRunRequest,
                       ctx: dict = Depends(_ent_actor)):
    from enterprise_module.playbooks import run_playbook
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin", "analyst"))
        return await run_playbook(ctx, playbook_id, req.incident_id,
                                  req.params)
    except Exception as e:
        _ent_error(e)


@app.post("/api/playbooks/executions/{execution_id}/decide/")
async def playbook_decide(execution_id: str, req: PlaybookDecideRequest,
                          ctx: dict = Depends(_ent_actor)):
    from enterprise_module.playbooks import decide_execution
    try:
        return await decide_execution(ctx, execution_id, req.approve,
                                      req.note)
    except Exception as e:
        _ent_error(e)


@app.get("/api/playbooks/executions/")
async def playbook_executions(incident_id: Optional[str] = None,
                              ctx: dict = Depends(_ent_actor)):
    from enterprise_module.playbooks import list_executions
    return await list_executions(ctx, incident_id)


# ── Monitoring ───────────────────────────────────────────────────────────────

@app.post("/api/monitoring/run/", dependencies=[Depends(require_admin)])
async def monitoring_run(org_id: Optional[str] = None):
    from enterprise_module.monitoring import run_cycle
    from enterprise_module.audit import record as audit_record
    try:
        report = await run_cycle(org_id or "")
        await audit_record("admin", "monitoring.cycle", report["cycle_id"],
                           {"org_id": org_id})
        return report
    except Exception as e:
        _ent_error(e)


@app.get("/api/monitoring/latest/")
async def monitoring_latest(ctx: dict = Depends(_ent_actor)):
    from enterprise_module.monitoring import latest
    return await latest(ctx)


@app.get("/api/audit/admin/")
async def admin_audit(ctx: dict = Depends(_ent_actor), limit: int = 100):
    """Admin audit history — org_admin sees own org; platform admin (key)
    sees all via the admin endpoint below."""
    from enterprise_module.audit import history
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin",))
        return await history(org_id=ctx["org_id"], limit=limit)
    except Exception as e:
        _ent_error(e)


@app.get("/api/audit/admin/all/", dependencies=[Depends(require_admin)])
async def admin_audit_all(limit: int = 100):
    from enterprise_module.audit import history
    return await history(org_id=None, limit=limit)


# ── Integration API (API-key auth, org-scoped) ───────────────────────────────

@app.get("/api/integrations/incidents/")
async def integration_incidents(ctx: dict = Depends(require_api_key),
                                state: Optional[str] = None,
                                limit: int = 100):
    """Org-scoped incident read for integrations (API key + scope)."""
    from enterprise_module.api_keys import has_scope
    from soc_module.service import INCIDENTS as _I
    from phase2_store import find_many
    if not has_scope(ctx, "incidents:read"):
        raise HTTPException(status_code=403, detail="missing scope incidents:read")
    query: dict = {"org_id": ctx["org_id"]}
    if state:
        query["state"] = state
    docs = await find_many(_I, query, limit=max(1, min(limit, 500)),
                           sort=[("updated_at", -1)])
    docs.sort(key=lambda d: d.get("updated_at") or 0, reverse=True)
    return {"org_id": ctx["org_id"], "count": len(docs),
            "incidents": [{k: v for k, v in d.items() if not k.startswith("_")}
                          for d in docs]}


@app.get("/api/integrations/siem/events/")
async def integration_siem_events(ctx: dict = Depends(require_api_key),
                                  limit: int = 100):
    """Org-scoped admin-audit events for SIEM pollers."""
    from enterprise_module.api_keys import has_scope
    from enterprise_module.audit import AUDIT_COLLECTION
    from phase2_store import find_many
    if not has_scope(ctx, "events:export"):
        raise HTTPException(status_code=403, detail="missing scope events:export")
    docs = await find_many(AUDIT_COLLECTION, {"org_id": ctx["org_id"]},
                           limit=max(1, min(limit, 500)),
                           sort=[("ts", -1)])
    docs.sort(key=lambda d: d.get("ts") or 0, reverse=True)
    return {"org_id": ctx["org_id"], "count": len(docs), "events": docs}


# ─── M53 — Real-time threat monitoring & alert correlation ──────────────────

class RtSubscribeRequest(BaseModel):
    types: list[str] = []
    name: str = ""


@app.get("/api/realtime/events/")
async def rt_poll(since: Optional[float] = None,
                  since_id: Optional[str] = None,
                  types: Optional[str] = None,
                  limit: int = 200,
                  ctx: dict = Depends(_ent_actor)):
    """Org-scoped replay of the durable event log (missed-event recovery)."""
    from realtime_module import bus
    try:
        tlist = [t for t in (types or "").split(",") if t] or None
        return await bus.poll_events(ctx, since, since_id, tlist, limit)
    except Exception as e:
        _ent_error(e)


@app.get("/api/realtime/stream/")
async def rt_stream(request: Request,
                    since: Optional[float] = None,
                    since_id: Optional[str] = None,
                    types: Optional[str] = None,
                    sub_id: Optional[str] = None,
                    ctx: dict = Depends(_ent_actor)):
    """Server-Sent Events tail of the durable event log.

    Reconnect recovery: pass the last received event's ``ts``/``event_id``
    as ``since``/``since_id`` (or the SSE ``Last-Event-ID`` header).
    """
    from realtime_module import bus
    from fastapi.responses import StreamingResponse
    lid = request.headers.get("last-event-id")
    if lid and since_id is None:
        since_id = lid
    tlist = [t for t in (types or "").split(",") if t] or None
    return StreamingResponse(
        bus.stream_events(ctx, tlist, since, since_id, sub_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache",
                 "X-Accel-Buffering": "no",
                 "Connection": "keep-alive"})


@app.post("/api/realtime/subscriptions/")
async def rt_subscribe(req: RtSubscribeRequest,
                       ctx: dict = Depends(_ent_actor)):
    from realtime_module import bus
    try:
        return await bus.subscribe(ctx, req.types, req.name)
    except Exception as e:
        _ent_error(e)


@app.get("/api/realtime/subscriptions/")
async def rt_subscriptions(ctx: dict = Depends(_ent_actor)):
    from realtime_module import bus
    try:
        return await bus.list_subscriptions(ctx)
    except Exception as e:
        _ent_error(e)


@app.delete("/api/realtime/subscriptions/{sub_id}/")
async def rt_unsubscribe(sub_id: str, ctx: dict = Depends(_ent_actor)):
    from realtime_module import bus
    try:
        return await bus.unsubscribe(ctx, sub_id)
    except Exception as e:
        _ent_error(e)


@app.get("/api/realtime/deliveries/")
async def rt_deliveries(sub_id: Optional[str] = None, limit: int = 100,
                        ctx: dict = Depends(_ent_actor)):
    from realtime_module import bus
    try:
        return await bus.delivery_status(ctx, sub_id, limit)
    except Exception as e:
        _ent_error(e)


@app.get("/api/realtime/metrics/")
async def rt_metrics(ctx: dict = Depends(_ent_actor)):
    from realtime_module import bus
    try:
        return await bus.metrics()
    except Exception as e:
        _ent_error(e)


# ─── M54 — Phishing campaign early-warning ──────────────────────────────────

class EwFeedbackRequest(BaseModel):
    verdict: str
    note: str = ""


class EwScanRequest(BaseModel):
    window_hours: int = 72


@app.get("/api/earlywarn/dashboard/")
async def ew_dashboard(ctx: dict = Depends(_ent_actor)):
    from earlywarn_module import engine
    try:
        return await engine.dashboard(ctx)
    except Exception as e:
        _ent_error(e)


@app.get("/api/earlywarn/candidates/")
async def ew_candidates(status: Optional[str] = None,
                        min_score: float = 0.0, limit: int = 100,
                        ctx: dict = Depends(_ent_actor)):
    from earlywarn_module import engine
    try:
        return await engine.list_candidates(ctx, status, min_score, limit)
    except Exception as e:
        _ent_error(e)


@app.get("/api/earlywarn/candidates/{candidate_id}/")
async def ew_candidate(candidate_id: str,
                       ctx: dict = Depends(_ent_actor)):
    from earlywarn_module import engine
    try:
        return await engine.get_candidate(candidate_id, ctx)
    except Exception as e:
        _ent_error(e)


@app.post("/api/earlywarn/scan/", dependencies=[Depends(bounded_scan_slot)])
async def ew_scan(req: EwScanRequest, ctx: dict = Depends(_ent_actor)):
    from earlywarn_module import engine
    try:
        return await engine.detect(req.window_hours, ctx)
    except Exception as e:
        _ent_error(e)


@app.post("/api/earlywarn/candidates/{candidate_id}/feedback/")
async def ew_feedback(candidate_id: str, req: EwFeedbackRequest,
                      ctx: dict = Depends(_ent_actor)):
    from earlywarn_module import engine
    try:
        return await engine.feedback(ctx, candidate_id, req.verdict,
                                     req.note)
    except Exception as e:
        _ent_error(e)


@app.get("/api/earlywarn/evaluate/")
async def ew_evaluate(max_days: int = 30,
                      ctx: dict = Depends(_ent_actor)):
    from earlywarn_module import engine
    try:
        return await engine.evaluate(max_days)
    except Exception as e:
        _ent_error(e)


# ─── M55 — Global threat intelligence dashboard ──────────────────────────────

@app.get("/api/dashboard/overview/")
async def dashboard_overview(range: str = "7d",
                             ctx: dict = Depends(_ent_actor)):
    from dashboard_module import overview as dash
    try:
        return await dash.overview(ctx, range)
    except Exception as e:
        _ent_error(e)


@app.get("/api/dashboard/export/")
async def dashboard_export(range: str = "7d",
                           ctx: dict = Depends(_ent_actor)):
    from dashboard_module import overview as dash
    try:
        return await dash.export_report(ctx, range)
    except Exception as e:
        _ent_error(e)


# ─── M42 — Global Threat Intelligence Fusion ─────────────────────────────────

@app.get("/api/intelligence/indicators/")
async def intel_lookup(indicator_id: Optional[str] = None,
                       type: Optional[str] = None,
                       value: Optional[str] = None,
                       limit: int = 50,
                       ctx: dict = Depends(_ent_actor)):
    from intelligence_module import fusion
    try:
        return await fusion.lookup(indicator_id=indicator_id,
                                   indicator_type=type, value=value,
                                   limit=limit)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        _ent_error(e)


@app.get("/api/intelligence/indicators/{indicator_id}/relationships/")
async def intel_relationships(indicator_id: str,
                              ctx: dict = Depends(_ent_actor)):
    from intelligence_module import fusion
    try:
        return await fusion.relationships(indicator_id)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        _ent_error(e)


@app.get("/api/intelligence/indicators/{indicator_id}/provenance/")
async def intel_provenance(indicator_id: str,
                           ctx: dict = Depends(_ent_actor)):
    from intelligence_module import fusion
    try:
        return await fusion.provenance(indicator_id)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        _ent_error(e)


@app.get("/api/intelligence/sources/")
async def intel_sources(ctx: dict = Depends(_ent_actor)):
    from intelligence_module import fusion
    try:
        return await fusion.source_reliability()
    except Exception as e:
        _ent_error(e)


@app.get("/api/intelligence/ingestions/")
async def intel_ingestions(ctx: dict = Depends(_ent_actor)):
    from intelligence_module import fusion
    try:
        return await fusion.ingestion_summary()
    except Exception as e:
        _ent_error(e)


@app.get("/api/intelligence/stale/")
async def intel_stale(ctx: dict = Depends(_ent_actor)):
    from intelligence_module import fusion
    try:
        return await fusion.stale_expired()
    except Exception as e:
        _ent_error(e)


@app.post("/api/intelligence/ingest/")
async def intel_ingest(ctx: dict = Depends(_ent_actor)):
    from intelligence_module import fusion
    _comp_admin(ctx)  # ingestion mutates shared intel store — admin only
    try:
        return await fusion.run_ingestion()
    except Exception as e:
        _ent_error(e)


# ─── M44 — Attack surface & digital risk intelligence ────────────────────────

class AsWatchlistRequest(BaseModel):
    brand: str
    domains: list[str]
    tokens: Optional[list[str]] = None


class AsCandidateDecision(BaseModel):
    decision: str
    note: str = ""


class AsJobRequest(BaseModel):
    domain: str
    interval_seconds: int = 3600


@app.get("/api/attack-surface/watchlists/")
async def as_watchlists(ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.list_watchlists(ctx)
    except Exception as e:
        _ent_error(e)


@app.post("/api/attack-surface/watchlists/")
async def as_create_watchlist(req: AsWatchlistRequest,
                              ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    from enterprise_module.context import require_org_role
    try:
        require_org_role(ctx, ("org_admin", "analyst"))
        return await asvc.create_watchlist(ctx, req.brand, req.domains,
                                           req.tokens)
    except Exception as e:
        _ent_error(e)


@app.delete("/api/attack-surface/watchlists/{watchlist_id}/")
async def as_delete_watchlist(watchlist_id: str,
                              ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.delete_watchlist(ctx, watchlist_id)
    except Exception as e:
        _ent_error(e)


@app.post("/api/attack-surface/discover/")
async def as_discover(ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.discover(ctx)
    except Exception as e:
        _ent_error(e)


@app.get("/api/attack-surface/candidates/")
async def as_candidates(status: Optional[str] = None,
                        brand: Optional[str] = None,
                        ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.list_candidates(ctx, status, brand)
    except Exception as e:
        _ent_error(e)


@app.post("/api/attack-surface/candidates/{candidate_id}/decide/")
async def as_decide_candidate(candidate_id: str, req: AsCandidateDecision,
                              ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.decide_candidate(ctx, candidate_id, req.decision,
                                           req.note)
    except Exception as e:
        _ent_error(e)


@app.get("/api/attack-surface/domains/{domain}/")
async def as_domain(domain: str, ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.evaluate_domain(ctx, domain)
    except Exception as e:
        _ent_error(e)


@app.get("/api/attack-surface/domains/{domain}/timeline/")
async def as_timeline(domain: str, ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.domain_timeline(ctx, domain)
    except Exception as e:
        _ent_error(e)


@app.get("/api/attack-surface/domains/{domain}/relations/")
async def as_relations(domain: str, ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.exposure_relations(ctx, domain)
    except Exception as e:
        _ent_error(e)


@app.get("/api/attack-surface/jobs/")
async def as_jobs(ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.list_jobs(ctx)
    except Exception as e:
        _ent_error(e)


@app.post("/api/attack-surface/jobs/")
async def as_create_job(req: AsJobRequest, ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.create_job(ctx, req.domain, req.interval_seconds)
    except Exception as e:
        _ent_error(e)


@app.delete("/api/attack-surface/jobs/{job_id}/")
async def as_cancel_job(job_id: str, ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.cancel_job(ctx, job_id)
    except Exception as e:
        _ent_error(e)


@app.post("/api/attack-surface/jobs/run-due/")
async def as_run_due(ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.run_due_jobs(ctx)
    except Exception as e:
        _ent_error(e)


@app.get("/api/attack-surface/summary/")
async def as_summary(ctx: dict = Depends(_ent_actor)):
    from attack_surface_module import service as asvc
    try:
        return await asvc.summary(ctx)
    except Exception as e:
        _ent_error(e)



# ─── M46 — Forensic reconstruction & attribution ─────────────────────────────

class ForensicReportRequest(BaseModel):
    domain: Optional[str] = None
    incident_id: Optional[str] = None
    campaign_id: Optional[str] = None
    analyst_notes: str = ""


@app.get("/api/forensics/timeline/")
async def forensic_timeline(domain: Optional[str] = None,
                            incident_id: Optional[str] = None,
                            campaign_id: Optional[str] = None,
                            hash: Optional[str] = None,
                            limit: int = 500,
                            ctx: dict = Depends(_ent_actor)):
    from forensic_module import service as fsvc
    try:
        return await fsvc.build_timeline(ctx, domain=domain,
                                         incident_id=incident_id,
                                         campaign_id=campaign_id,
                                         hash_value=hash, limit=limit)
    except Exception as e:
        _ent_error(e)


@app.get("/api/forensics/reconstruct/")
async def forensic_reconstruct(domain: Optional[str] = None,
                               campaign_id: Optional[str] = None,
                               ctx: dict = Depends(_ent_actor)):
    from forensic_module import service as fsvc
    try:
        return await fsvc.reconstruct_campaign(ctx, seed_domain=domain,
                                               campaign_id=campaign_id)
    except Exception as e:
        _ent_error(e)


@app.post("/api/forensics/report/")
async def forensic_report(req: ForensicReportRequest,
                          ctx: dict = Depends(_ent_actor)):
    from forensic_module import service as fsvc
    try:
        return await fsvc.forensic_report(
            ctx, domain=req.domain, incident_id=req.incident_id,
            campaign_id=req.campaign_id, analyst_notes=req.analyst_notes)
    except Exception as e:
        _ent_error(e)


@app.get("/api/forensics/reports/{report_id}/")
async def forensic_get_report(report_id: str,
                              ctx: dict = Depends(_ent_actor)):
    from forensic_module import service as fsvc
    try:
        return await fsvc.fetch_report(ctx, report_id)
    except Exception as e:
        _ent_error(e)


@app.get("/api/forensics/reports/{report_id}/verify/")
async def forensic_verify(report_id: str,
                          ctx: dict = Depends(_ent_actor)):
    from forensic_module import service as fsvc
    try:
        return await fsvc.verify_report(ctx, report_id)
    except Exception as e:
        _ent_error(e)


# ─── M52 — Enterprise compliance & audit intelligence ────────────────────────

class RetentionPolicyRequest(BaseModel):
    collection: str
    retain_days: int
    enabled: bool = True


class ComplianceExportRequest(BaseModel):
    kind: str
    incident_id: Optional[str] = None
    state: Optional[str] = None
    category: Optional[str] = None
    days: Optional[int] = None
    limit: int = 100


def _comp_admin(ctx: dict):
    from enterprise_module.context import require_org_role
    require_org_role(ctx, ("org_admin",))


@app.get("/api/compliance/posture/")
async def compliance_posture(ctx: dict = Depends(_ent_actor)):
    from compliance_module.posture import posture
    try:
        return await posture(ctx)
    except Exception as e:
        _ent_error(e)


@app.get("/api/compliance/activity/")
async def compliance_activity(category: Optional[str] = None,
                              actor: Optional[str] = None,
                              days: int = 90, limit: int = 200,
                              ctx: dict = Depends(_ent_actor)):
    from compliance_module.history import admin_activity
    try:
        return await admin_activity(ctx, category, actor, days, limit)
    except Exception as e:
        _ent_error(e)


@app.get("/api/compliance/role-history/")
async def compliance_role_history(limit: int = 200,
                                  ctx: dict = Depends(_ent_actor)):
    from compliance_module.history import role_history
    try:
        return await role_history(ctx, limit)
    except Exception as e:
        _ent_error(e)


@app.get("/api/compliance/key-lifecycle/")
async def compliance_key_lifecycle(limit: int = 200,
                                   ctx: dict = Depends(_ent_actor)):
    from compliance_module.history import key_lifecycle
    try:
        return await key_lifecycle(ctx, limit)
    except Exception as e:
        _ent_error(e)


@app.get("/api/compliance/webhook-audit/")
async def compliance_webhook_audit(limit: int = 200,
                                   ctx: dict = Depends(_ent_actor)):
    from compliance_module.history import webhook_audit
    try:
        return await webhook_audit(ctx, limit)
    except Exception as e:
        _ent_error(e)


@app.get("/api/compliance/retention/")
async def compliance_retention_list(ctx: dict = Depends(_ent_actor)):
    from compliance_module.retention import list_policies
    try:
        return await list_policies(ctx)
    except Exception as e:
        _ent_error(e)


@app.post("/api/compliance/retention/")
async def compliance_retention_create(req: RetentionPolicyRequest,
                                      ctx: dict = Depends(_ent_actor)):
    from compliance_module.retention import create_policy
    try:
        _comp_admin(ctx)
        return await create_policy(ctx, req.collection, req.retain_days,
                                   req.enabled)
    except Exception as e:
        _ent_error(e)


@app.post("/api/compliance/retention/{policy_id}/apply/")
async def compliance_retention_apply(policy_id: str,
                                     ctx: dict = Depends(_ent_actor)):
    from compliance_module.retention import apply as retention_apply
    try:
        _comp_admin(ctx)
        return await retention_apply(ctx, policy_id)
    except Exception as e:
        _ent_error(e)


@app.delete("/api/compliance/retention/{policy_id}/")
async def compliance_retention_archive(policy_id: str,
                                       ctx: dict = Depends(_ent_actor)):
    from compliance_module.retention import archive_policy
    try:
        _comp_admin(ctx)
        return await archive_policy(ctx, policy_id)
    except Exception as e:
        _ent_error(e)


@app.get("/api/compliance/retention/evaluate/")
async def compliance_retention_evaluate(policy_id: Optional[str] = None,
                                        ctx: dict = Depends(_ent_actor)):
    from compliance_module.retention import evaluate
    try:
        return await evaluate(ctx, policy_id)
    except Exception as e:
        _ent_error(e)


@app.get("/api/compliance/controls/")
async def compliance_controls(ctx: dict = Depends(_ent_actor)):
    from compliance_module.controls import inventory
    return inventory()


@app.get("/api/compliance/exports/")
async def compliance_exports_list(limit: int = 100,
                                  ctx: dict = Depends(_ent_actor)):
    from compliance_module.exports import list_exports
    try:
        return await list_exports(ctx, limit)
    except Exception as e:
        _ent_error(e)


@app.post("/api/compliance/exports/")
async def compliance_export_create(req: ComplianceExportRequest,
                                   ctx: dict = Depends(_ent_actor)):
    from compliance_module.exports import create_export
    try:
        return await create_export(
            ctx, req.kind, incident_id=req.incident_id, state=req.state,
            category=req.category, days=req.days, limit=req.limit)
    except Exception as e:
        _ent_error(e)


@app.get("/api/compliance/exports/{export_id}/")
async def compliance_export_get(export_id: str,
                                ctx: dict = Depends(_ent_actor)):
    from compliance_module.exports import get_export
    try:
        return await get_export(ctx, export_id)
    except Exception as e:
        _ent_error(e)


@app.post("/api/compliance/exports/{export_id}/verify/")
async def compliance_export_verify(export_id: str,
                                   ctx: dict = Depends(_ent_actor)):
    from compliance_module.exports import verify_export
    try:
        return await verify_export(ctx, export_id)
    except Exception as e:
        _ent_error(e)


# ─── M34 — Unified investigations ────────────────────────────────────────────

_INVESTIGATION_KINDS = ("url", "text", "email", "document", "image", "qr")


class InvestigationIncidentRequest(BaseModel):
    title: str = ""
    severity: str = "medium"
    priority: str = "p3"


@app.post("/api/investigations/", dependencies=[Depends(bounded_scan_slot)])
async def investigation_submit(
    kind: Optional[str] = Form(None),
    url: Optional[str] = Form(None),
    text: Optional[str] = Form(None),
    client: str = Form("unknown"),
    client_request_id: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
    ctx: dict = Depends(_ent_actor),
):
    """Unified threat submission (M34).  Dispatches to the same modality
    pipelines as the dedicated endpoints, then records a normalized
    investigation with a stable ``inv-`` id.  Analyst-token gated —
    submissions persist org-scoped records."""
    from investigation_module import service as inv_svc
    from io import BytesIO
    from starlette.datastructures import UploadFile as _UF

    has_file = file is not None and bool(file.filename)
    resolved_kind = inv_svc.normalize_kind(kind, has_file=has_file,
                                           filename=(file.filename if file else ""))
    if resolved_kind not in _INVESTIGATION_KINDS:
        raise HTTPException(status_code=400, detail="unknown investigation kind")

    data = None
    filename = ""
    if has_file:
        filename = file.filename or "upload.bin"
        # Bound by the strictest applicable limit up front.
        from document_module.limits import MAX_DOC_BYTES
        from email_module.limits import MAX_BASE64_CHARS
        cap = min(MAX_DOC_BYTES, MAX_BASE64_CHARS)
        data = await file.read(cap + 1)
        if len(data) > cap:
            raise HTTPException(status_code=413, detail="File exceeds size limit.")

    result: dict
    target = ""
    try:
        if resolved_kind == "email":
            uf = _UF(filename=filename, file=BytesIO(data))
            result = await email_analyze(file=uf, do_dns=True)
            target = result.get("subject") or filename
        elif resolved_kind in ("document", "image", "qr"):
            uf = _UF(filename=filename, file=BytesIO(data))
            result = await document_analyze(file=uf, do_ocr=True)
            target = filename
        else:
            # url / text → ensemble pipeline (same as /api/analyze-ensemble/)
            if not url:
                # M45: SMS/message text may carry embedded URLs — extract
                # and analyze each through the SAME ensemble pipeline.
                if resolved_kind == "text" and text:
                    from investigation_module import intake as intake_mod
                    ext = intake_mod.extract_message_urls(text)
                    if not ext["urls"]:
                        raise HTTPException(
                            status_code=400,
                            detail="text contains no extractable URLs")
                    investigations = []
                    any_dup = False
                    for i, u in enumerate(ext["urls"]):
                        _validate_url_syntax(u)
                        res = await analyze_ensemble(url=u, text=None,
                                                     image=None)
                        rec = await inv_svc.record_investigation(
                            ctx, "url", res, target=u, client=client,
                            client_request_id=(
                                f"{client_request_id}:{i}"
                                if client_request_id else None),
                            intake=intake_mod.envelope(
                                client, "sms_message",
                                client_request_id, u, ext))
                        investigations.append(
                            {**rec["investigation"], "report": res})
                        any_dup = any_dup or rec["duplicate"]
                    return {"investigations": investigations,
                            "extraction": {k: ext[k] for k in (
                                "total_found", "obfuscation_flags",
                                "suspicious_language", "shorteners",
                                "truncated", "snippet")},
                            "duplicate": any_dup}
                raise HTTPException(status_code=400,
                                    detail="url is required for url/text submissions")
            _validate_url_syntax(url)
            if text and len(text) > MAX_TEXT_LENGTH:
                raise HTTPException(status_code=400,
                                    detail=f"Text exceeds {MAX_TEXT_LENGTH} character limit")
            result = await analyze_ensemble(url=url, text=text, image=None)
            target = url
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)

    from investigation_module import intake as intake_mod
    try:
        rec = await inv_svc.record_investigation(
            ctx, resolved_kind, result,
            target=target, filename=filename, client=client,
            client_request_id=client_request_id,
            intake=intake_mod.envelope(client, resolved_kind,
                                       client_request_id, target))
    except Exception as e:
        raise _internal_error(e)

    inv = rec["investigation"]
    return {"investigation": {**inv, "report": result},
            "duplicate": rec["duplicate"]}


@app.get("/api/investigations/")
async def investigation_list(kind: Optional[str] = None, limit: int = 50,
                             ctx: dict = Depends(_ent_actor)):
    from investigation_module import service as inv_svc
    return await inv_svc.list_investigations(ctx, kind=kind, limit=limit)


@app.get("/api/investigations/{investigation_id}/")
async def investigation_detail(investigation_id: str,
                               ctx: dict = Depends(_ent_actor)):
    from investigation_module import service as inv_svc
    try:
        return await inv_svc.get_investigation(ctx, investigation_id)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/investigations/{investigation_id}/incident/")
async def investigation_link_incident(investigation_id: str,
                                      req: InvestigationIncidentRequest,
                                      ctx: dict = Depends(_ent_actor)):
    """Create/link a SOC incident for an investigation (analyst)."""
    from investigation_module import service as inv_svc
    from soc_module import states as soc_states
    try:
        sev = soc_states.validate_severity(req.severity)
        pri = soc_states.validate_priority(req.priority)
        return await inv_svc.link_incident(ctx, investigation_id,
                                           title=req.title, severity=sev,
                                           priority=pri)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except (ValueError, PermissionError) as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise _internal_error(e)


class EvidenceRequest(BaseModel):
    scan_id: str
    source: str = "manual"
    engine: str = "analyst"
    evidence_type: str = "note"
    finding: str
    risk_contribution: Optional[float] = None
    confidence: Optional[str] = None
    provenance: Optional[dict] = None


@app.post("/api/intel/evidence/")
async def intel_evidence_add(request: EvidenceRequest,
                             analyst_user: str = Depends(require_analyst)):
    """Append an immutable evidence record (sanitized, no credentials/HTML).

    Requires a signed analyst token so the audit trail cannot be polluted by
    anonymous callers; the authenticated username is recorded in provenance.
    """
    from intelligence_module.evidence import record_evidence
    try:
        if not request.scan_id or not request.finding:
            raise HTTPException(status_code=400,
                                detail="scan_id and finding are required")
        return await record_evidence(
            scan_id=request.scan_id, source=request.source,
            engine=request.engine, evidence_type=request.evidence_type,
            finding=request.finding,
            risk_contribution=request.risk_contribution,
            confidence=request.confidence, provenance=request.provenance,
            analyst=analyst_user)
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


@app.get("/api/intel/evidence/")
async def intel_evidence_list(scan_id: Optional[str] = None,
                              engine: Optional[str] = None,
                              limit: int = 200,
                              _analyst: str = Depends(require_analyst)):
    """Read-only evidence retrieval."""
    from intelligence_module.evidence import get_evidence
    try:
        return await get_evidence(scan_id=scan_id, engine=engine, limit=limit)
    except Exception as e:
        raise _internal_error(e)


class FeedbackRequest(BaseModel):
    scan_id: str
    verdict: str
    analyst: str
    note: Optional[str] = None


@app.post("/api/intel/feedback/")
async def intel_feedback_submit(request: FeedbackRequest,
                                analyst_user: str = Depends(require_analyst)):
    """Submit an analyst verdict (false_positive | confirmed_phishing | uncertain).

    Requires a signed auth token; the recorded analyst is the authenticated
    username, not the client-supplied field. One verdict per scan/analyst;
    duplicates return the existing record. Feedback is an auditable dataset —
    it never retrains models.
    """
    from intelligence_module.evidence import submit_feedback
    try:
        result = await submit_feedback(request.scan_id, request.verdict,
                                       analyst_user, request.note)
        if result.get("error"):
            raise HTTPException(status_code=400, detail=result["error"])
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


@app.get("/api/intel/feedback/")
async def intel_feedback_history(scan_id: Optional[str] = None,
                                 limit: int = 200,
                                 _analyst: str = Depends(require_analyst)):
    """Feedback history, optionally filtered by scan."""
    from intelligence_module.evidence import feedback_history
    try:
        return await feedback_history(scan_id=scan_id, limit=limit)
    except Exception as e:
        raise _internal_error(e)


class FeedbackReviewRequest(BaseModel):
    action: str
    reviewer: str


@app.post("/api/intel/feedback/{feedback_id}/review/")
async def intel_feedback_review(feedback_id: str,
                                request: FeedbackReviewRequest,
                                _admin: bool = Depends(require_admin)):
    """Reviewer transition of review_status only — verdict is immutable."""
    from intelligence_module.evidence import review_feedback
    try:
        result = await review_feedback(feedback_id, request.action,
                                       request.reviewer)
        if result.get("error"):
            raise HTTPException(status_code=400, detail=result["error"])
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


@app.get("/api/phase2/forensics/{report_id}")
async def phase2_forensics_report(report_id: str):
    """Retrieve a previously generated forensic report."""
    from forensic_module.service import get_report
    try:
        report = await get_report(report_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Forensic report not found")
        return report
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


@app.post("/api/phase2/forensics/", dependencies=[Depends(bounded_scan_slot)])
async def phase2_forensics(request: Phase2Request):
    """Generate and store a forensic report for a URL."""
    _validate_url_syntax(request.url)
    try:
        result = await _phase2_full_analysis(request.url)
        return {"report_id": result["forensics"]["report_id"],
                "forensics": result["forensics"]}
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)


# ─── M17 — Unknown Threat Discovery & Brand Impersonation ────────────────────

@app.post("/api/discovery/analyze/", dependencies=[Depends(bounded_scan_slot)])
async def discovery_analyze(request: DomainRequest):
    """Unknown-threat discovery + brand impersonation for a single URL.

    Reuses the Phase II scan context (domain intelligence, redirect chain,
    Credential Guardian, TI details) and fuses weak signals into an
    evidence-based verdict. No threat-feed hit is required — that is the
    point of the module — but no single heuristic can produce
    ``confirmed_phishing`` either.
    """
    _validate_url_syntax(request.url)
    try:
        from phase2_context import build_scan_context
        ctx = await build_scan_context(request.url, include_html=True)
        result = _discovery_from_context(ctx, request.url)
        if result is None:
            raise HTTPException(status_code=503, detail="Discovery engine unavailable.")
        return {
            "url": request.url,
            "final_url": ctx.get("final_url") or request.url,
            "discovery": result,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e)
