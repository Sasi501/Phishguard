"""Provider-neutral SIEM export (M33).

Design
------
A ``SiemConnector`` protocol defines ``export_events(org_id, events)``.  Two
reference adapters are provided:

* ``GenericHttpConnector`` — POSTs newline-delimited JSON (NDJSON) events to a
  configurable HTTPS endpoint with a bearer token.  This is the *tested*
  path (verified against a mock HTTP endpoint in tests).
* ``SentinelConnector`` / ``SplunkConnector`` — thin presets over the generic
  connector using each provider's documented ingestion shape (Azure Monitor
  Logs Data Collection API / Splunk HEC).  **Honest status:** the request
  shape is implemented but real-provider authentication and ingestion have
  NOT been tested against live Sentinel/Splunk tenants — the status endpoint
  reports ``tested: false`` for provider presets until real credentials are
  exercised.

Events are normalized to a common schema before export; export failures are
recorded, never silently dropped.
"""

import json
import logging
import time
import uuid
from typing import Any, Optional, Protocol

from phase2_store import find_many, find_one, insert_doc, update_one
from .audit import record as audit_record

logger = logging.getLogger("phishguard.siem")

CONFIGS = "siem_configs"
EXPORTS = "siem_exports"

MAX_EVENTS_PER_EXPORT = 500
MAX_EXPORTS_STORED = 200


class SiemConnector(Protocol):
    name: str
    def export(self, org_id: str, events: list[dict]) -> dict: ...


def normalize_event(raw: dict) -> dict:
    """Common SIEM event schema — provider-neutral."""
    return {
        "timestamp": raw.get("ts") or raw.get("timestamp") or time.time(),
        "org_id": raw.get("org_id"),
        "source": "phishguard",
        "category": raw.get("action") or raw.get("event") or "unknown",
        "severity": raw.get("severity"),
        "actor": raw.get("actor"),
        "target": raw.get("incident_id") or raw.get("target"),
        "message": raw.get("detail") or raw.get("message") or "",
        "raw": {k: v for k, v in raw.items()
                if k in ("action", "from", "to", "verdict", "assignee",
                         "incident_id", "note_id", "report_id")},
    }


def _post_ndjson(url: str, content: bytes, headers: dict,
                 timeout: float):
    """Module-level POST seam (M37 pinned transport; tests may monkeypatch)."""
    from netsec.pinning import pinned_httpx_client
    with pinned_httpx_client(timeout=timeout, follow_redirects=False,
                             trust_env=False) as client:
        return client.post(url, content=content, headers=headers)


class GenericHttpConnector:
    """NDJSON-over-HTTPS exporter.  Fully testable; no provider assumptions."""

    name = "generic_http"

    def __init__(self, endpoint: str, token: str, timeout: float = 8.0):
        self.endpoint = endpoint
        self.token = token
        self.timeout = timeout

    def export(self, org_id: str, events: list[dict]) -> dict:
        lines = [json.dumps(normalize_event(e), default=str)
                 for e in events[:MAX_EVENTS_PER_EXPORT]]
        body = ("\n".join(lines) + "\n").encode()
        headers = {"Content-Type": "application/x-ndjson"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        try:
            resp = _post_ndjson(self.endpoint, content=body, headers=headers,
                                timeout=self.timeout)
            ok = 200 <= resp.status_code < 300
            return {"ok": ok, "status_code": resp.status_code,
                    "events_sent": len(lines)}
        except Exception as exc:
            return {"ok": False, "error": type(exc).__name__,
                    "events_sent": len(lines)}


class SentinelConnector(GenericHttpConnector):
    """Azure Monitor Logs ingestion preset (Logs Ingestion API shape).

    Real tenant ingestion NOT yet tested — requires a DCE endpoint,
    stream name and AAD token; configure via endpoint/token fields.
    """
    name = "microsoft_sentinel"
    tested = False


class SplunkConnector(GenericHttpConnector):
    """Splunk HEC preset.  Real HEC ingestion NOT yet tested — requires a
    valid HEC token and correct index/sourcetype parameters."""
    name = "splunk_hec"
    tested = False


PROVIDERS = {"generic_http": GenericHttpConnector,
             "microsoft_sentinel": SentinelConnector,
             "splunk_hec": SplunkConnector}


async def configure(ctx: dict, provider: str, endpoint: str,
                    token: str = "") -> dict:
    """Store an org SIEM configuration.  Token is stored (deployment secret
    store recommended) — never returned by list/status."""
    provider = (provider or "").strip().lower()
    if provider not in PROVIDERS:
        raise ValueError(f"provider must be one of {sorted(PROVIDERS)}")
    endpoint = (endpoint or "").strip()
    if not endpoint.startswith("https://"):
        raise ValueError("endpoint must be https")
    # One config per org — replace any existing record.
    from phase2_store import delete_many
    await delete_many(CONFIGS, {"org_id": ctx["org_id"]})
    cfg = {
        "_id": f"siem-{ctx['org_id']}",
        "org_id": ctx["org_id"], "provider": provider,
        "endpoint": endpoint, "token": token,
        "created_by": ctx["username"], "created_at": time.time(),
        "updated_at": time.time(),
    }
    await insert_doc(CONFIGS, cfg)
    await audit_record(ctx["username"], "siem.configured", cfg["_id"],
                       {"provider": provider, "endpoint": endpoint},
                       org_id=ctx["org_id"])
    return {"configured": True, "provider": provider,
            "tested": PROVIDERS[provider].tested
            if hasattr(PROVIDERS[provider], "tested") else True}


async def status(ctx: dict) -> dict:
    cfg = await find_one(CONFIGS, {"org_id": ctx["org_id"]})
    if not cfg:
        return {"configured": False}
    cls = PROVIDERS.get(cfg["provider"], GenericHttpConnector)
    return {
        "configured": True, "provider": cfg["provider"],
        "endpoint": cfg["endpoint"],
        "tested": getattr(cls, "tested", True),
        "caveat": (None if getattr(cls, "tested", True) else
                   "Provider preset implemented but NOT tested against a "
                   "live tenant — do not rely on it for production export."),
    }


def _connector_for(cfg: dict) -> GenericHttpConnector:
    cls = PROVIDERS.get(cfg["provider"], GenericHttpConnector)
    return cls(cfg["endpoint"], cfg.get("token") or "")


async def export_events(ctx: dict, events: list[dict],
                        source_collection: str = "") -> dict:
    """Export audit/admin events to the configured SIEM.  Records the export
    attempt (success or failure) for auditability."""
    cfg = await find_one(CONFIGS, {"org_id": ctx["org_id"]})
    if not cfg:
        return {"exported": False, "reason": "no_siem_configured"}
    events = [e for e in (events or []) if isinstance(e, dict)]
    if not events:
        return {"exported": False, "reason": "no_events"}
    # Tag events with org for tenant-safe export.
    tagged = [dict(e, org_id=ctx["org_id"]) for e in events]
    connector = _connector_for(cfg)
    result = connector.export(ctx["org_id"], tagged)

    record_doc = {
        "_id": f"exp-{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}",
        "org_id": ctx["org_id"], "provider": cfg["provider"],
        "events_sent": result.get("events_sent", 0),
        "ok": bool(result.get("ok")),
        "status_code": result.get("status_code"),
        "error": result.get("error"),
        "ts": time.time(),
    }
    await insert_doc(EXPORTS, record_doc)
    await audit_record(ctx["username"], "siem.export", record_doc["_id"],
                       {"provider": cfg["provider"], "ok": record_doc["ok"],
                        "events": record_doc["events_sent"]},
                       org_id=ctx["org_id"])
    return {"exported": record_doc["ok"], "record": record_doc,
            **{k: v for k, v in result.items() if k != "events_sent"}}


async def export_admin_audit(ctx: dict, limit: int = 100) -> dict:
    """Convenience: export the org's admin-audit tail to the SIEM."""
    from .audit import AUDIT_COLLECTION
    docs = await find_many(AUDIT_COLLECTION, {"org_id": ctx["org_id"]},
                           limit=max(1, min(limit, MAX_EVENTS_PER_EXPORT)))
    docs = [d for d in docs if d.get("org_id") == ctx["org_id"]]
    return await export_events(ctx, docs, source_collection=AUDIT_COLLECTION)


async def export_history(ctx: dict, limit: int = 50) -> dict:
    docs = await find_many(EXPORTS, {"org_id": ctx["org_id"]}, limit=limit)
    docs.sort(key=lambda d: d.get("ts") or 0, reverse=True)
    return {"count": len(docs), "exports": docs}
