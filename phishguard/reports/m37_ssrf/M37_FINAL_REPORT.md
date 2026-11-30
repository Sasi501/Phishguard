# M37 FINAL REPORT — SSRF Connect-Time Security & DNS-Rebinding Remediation

## Verdict: **PASS** (with documented residuals)

The DNS-rebinding TOCTOU identified in the M36 Audit 3 is closed at the
socket layer for every protected outbound HTTP path. Validation and
connection now use the same resolved, validated destination.

## What was delivered

1. **`backend/netsec/pinning.py`** — new transport-security module:
   - `_is_unsafe_ip_strict`: fail-closed classifier (private, loopback,
     link-local, multicast, reserved, unspecified, CGNAT, NAT64, IPv4-mapped
     IPv6, `is_global==False` catch-all).
   - `_resolve_host`: validates **every** DNS answer; mixed public/private
     answers rejected outright.
   - `PinnedHTTPAdapter`: requests transport that resolves once, dials a
     validated literal IP per request, preserves SNI/cert-host/Host header,
     no cross-request pooling.
   - `pinned_httpx_transport`/`pinned_httpx_client`: httpx transport via a
     custom `httpcore` `SyncBackend.connect_tcp`; `trust_env=False` so env
     proxies cannot bypass pinning.
2. **Wiring** — 7 call sites migrated (unwrap, webhooks, SIEM, JS analyzer,
   TI feeds ×3, screenshot API, domain-intelligence TLS probe). Two
   additional gaps found during inventory and fixed: TI feeds had **no**
   SSRF validation and followed redirects; the TLS probe was a raw unvalidated
   `create_connection`.
3. **Tests** — `tests/test_ssrf_pinning.py`: 59 deterministic adversarial
   tests (fake DNS + local HTTP/TLS servers). Two existing tests updated for
   new injection seams only.
4. **Reports** — this directory (7 files).

## Evidence summary

- Adversarial: 59/59 pass — rebinding flips, mixed answers, IPv6/mapped/
  NAT64, metadata, redirect-to-private, TLS mismatch, SNI preservation,
  webhook re-validation, Host header, no pool reuse.
- Regression: **1011 passed / 3 skipped / 0 failed** (baseline 952+3 → +59
  new tests, zero regressions).
- Targeted suites: 235/235 pass.

## Acceptance criteria check

| Criterion | Status |
|---|---|
| No unpinned outbound HTTP in protected fetch paths | PASS — all runtime paths pinned; exceptions documented below |
| DNS validation and connection use same validated destination | PASS — single resolution feeds both check and dial |
| TLS hostname verification remains enabled | PASS — `assert_hostname`/httpcore origin-host verification; mismatch test proves rejection |
| Redirects revalidated hop-by-hop | PASS — unwrapper per-hop validate + connect-time pin; feeds now pinned per hop |
| Existing public fetching works | PASS — verified via loopback-relaxed harness; all pre-existing fetch tests green |
| All adversarial tests pass | PASS — 59/59 |
| No regression | PASS — 1011/3skip identical-plus-new |

## Honestly NOT covered (marked, not claimed)

- **Selenium/Chrome unwrap** (`use_browser=True`): browser resolves DNS
  itself — **NOT ACCEPTED** for hostile input; opt-in only.
- **Async httpx**: no call sites exist; an `AsyncNetworkBackend` variant is
  required if one is added.
- **Dev dataset downloaders** (`ml/data/`): fixed public hosts, dev-only.
- **Outbound proxies**: unsupported by design; deployments needing proxies
  must terminate egress upstream.

## Files changed

- `backend/netsec/__init__.py`, `backend/netsec/pinning.py` (new)
- `backend/domain_module/redirect_unwrapper.py`
- `backend/domain_module/ti_integration.py`
- `backend/domain_module/domain_intelligence.py`
- `backend/enterprise_module/webhooks.py`
- `backend/enterprise_module/siem.py`
- `backend/advanced_module/js_analyzer.py`
- `backend/vision_module/screenshot_pipeline.py`
- `backend/tests/test_ssrf_pinning.py` (new, 59 tests)
- `backend/tests/test_enterprise_module.py`, `backend/tests/test_screenshot_pipeline.py` (seam updates)

Nothing staged or committed.
