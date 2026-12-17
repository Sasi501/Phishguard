#!/usr/bin/env python3
"""OCI17 — executable container acceptance checks (stdlib only).

Runs against a live compose stack via the frontend nginx proxy
(default http://127.0.0.1:8080). Emits JSON evidence + PASS/FAIL per check.
Usage: python3 oci17_checks.py [base_url] [out_json]
"""
import json
import sys
import time
import urllib.request
import urllib.error

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
OUT = sys.argv[2] if len(sys.argv) > 2 else "oci17_checks.json"

RESULTS = []


def record(name, ok, detail="", ms=None):
    RESULTS.append({"check": name, "pass": bool(ok), "ms": ms,
                    "detail": str(detail)[:500]})
    print(f"[{'PASS' if ok else 'FAIL'}] {name}"
          + (f" ({ms}ms)" if ms is not None else "")
          + (f" — {str(detail)[:160]}" if detail else ""))


def req(method, path, body=None, headers=None, timeout=300, raw=None):
    url = BASE + path
    data = raw if raw is not None else (
        json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(url, data=data, method=method)
    r.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    t0 = time.time()
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            payload = resp.read()
            try:
                parsed = json.loads(payload)
            except Exception:
                parsed = payload[:200].decode("utf-8", "replace")
            return resp.status, parsed, int((time.time() - t0) * 1000)
    except urllib.error.HTTPError as e:
        try:
            parsed = json.loads(e.read())
        except Exception:
            parsed = {}
        return e.code, parsed, int((time.time() - t0) * 1000)


def req_form(path, fields, timeout=300):
    import uuid
    boundary = uuid.uuid4().hex
    parts = []
    for k, v in fields.items():
        parts.append(f"--{boundary}\r\nContent-Disposition: form-data; "
                     f'name="{k}"\r\n\r\n{v}\r\n'.encode())
    body = b"".join(parts) + f"--{boundary}--\r\n".encode()
    r = urllib.request.Request(BASE + path, data=body, method="POST")
    r.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    t0 = time.time()
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read()), \
                int((time.time() - t0) * 1000)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read()), \
                int((time.time() - t0) * 1000)
        except Exception:
            return e.code, {}, int((time.time() - t0) * 1000)


def main():
    # ── Frontend / proxy ──────────────────────────────────────────────
    st, body, ms = req("GET", "/", timeout=15)
    record("frontend_spa", st == 200 and "<" in str(body)[:2000],
           f"status={st}", ms)

    # ── Health + engines ──────────────────────────────────────────────
    st, h, ms = req("GET", "/api/health/", timeout=30)
    engines = (h or {}).get("engines", {}) if isinstance(h, dict) else {}
    not_ready = [e for e, v in engines.items()
                 if isinstance(v, dict) and v.get("ready") is False]
    record("backend_health", st == 200 and (h or {}).get("status") == "ok",
           f"status={(h or {}).get('status') if isinstance(h,dict) else st}", ms)
    record("mandatory_engines", not not_ready and len(engines) >= 4,
           f"engines={sorted(engines)} not_ready={not_ready}")
    record("persistence_reported",
           isinstance(h, dict) and "persist" in json.dumps(h).lower(),
           json.dumps(h)[:200] if isinstance(h, dict) else "")

    # ── Auth (proves mongo write path) ────────────────────────────────
    import secrets as _s
    user, pw = "oci17_" + _s.token_hex(4), _s.token_hex(12)
    st, r, ms = req("POST", "/api/register/",
                    {"username": user, "password": pw}, timeout=30)
    record("register_user", st in (200, 201) and "token" in (r or {}),
           f"status={st}", ms)
    st, r, ms = req("POST", "/api/login/",
                    {"username": user, "password": pw}, timeout=30)
    token = (r or {}).get("token", "")
    record("login_user", st == 200 and bool(token), f"status={st}", ms)
    st, r, ms = req("POST", "/api/login/",
                    {"username": user, "password": "wrong"}, timeout=30)
    record("login_rejects_bad_password", st == 401, f"status={st}", ms)

    # ── Inference endpoints ───────────────────────────────────────────
    phishing = ("Congratulations! Your account has been compromised. "
                "Verify your password immediately at http://evil.example.com/login")
    benign = ("Hi team, the quarterly report is attached. "
              "Lunch at noon? — see you there.")
    st, r, ms = req("POST", "/api/analyze-text/", {"text": phishing},
                    timeout=300)
    score = None
    if isinstance(r, dict):
        for k in ("phishing_probability", "score", "risk_score",
                  "nlp_score", "probability"):
            if isinstance(r.get(k), (int, float)):
                score = r[k]
                break
    record("analyze_text_phishing", st == 200 and score is not None,
           f"status={st} score={score}", ms)

    st, r2, ms = req("POST", "/api/analyze-text/", {"text": benign},
                     timeout=300)
    score2 = None
    if isinstance(r2, dict):
        for k in ("phishing_probability", "score", "risk_score",
                  "nlp_score", "probability"):
            if isinstance(r2.get(k), (int, float)):
                score2 = r2[k]
                break
    record("analyze_text_benign", st == 200 and score2 is not None,
           f"status={st} score={score2}", ms)
    if score is not None and score2 is not None:
        record("text_discrimination",
               score > score2,
               f"phishing={score} benign={score2}")

    st, r, ms = req("POST", "/api/analyze-domain/",
                    {"url": "https://example.com"}, timeout=300)
    record("analyze_domain", st == 200, f"status={st}", ms)

    st, r, ms = req_form("/api/analyze-ensemble/",
                         {"url": "https://example.com"}, timeout=600)
    record("analyze_ensemble_url", st == 200, f"status={st}", ms)

    st, r, ms = req_form("/api/scan/", {"url": "https://example.com"},
                         timeout=600)
    record("scan_url_form", st == 200, f"status={st}", ms)

    # ── Other engines (best-effort, report status) ────────────────────
    st, r, ms = req("GET", "/api/ti/status/", timeout=30)
    record("threat_intel_status", st == 200, f"status={st}", ms)
    st, r, ms = req("GET", "/api/stats/", timeout=30)
    record("stats_endpoint", st in (200, 401, 403), f"status={st}", ms)
    st, r, ms = req("POST", "/api/documents/analyze/",
                    timeout=60)  # no file → expect 4xx not 5xx
    record("documents_endpoint_alive", st in (200, 400, 401, 403, 422),
           f"status={st}", ms)

    # ── Security: unauthorized access ─────────────────────────────────
    st, r, ms = req("GET", "/api/hitl/pending/", timeout=30)
    record("hitl_pending_requires_admin", st in (401, 403), f"status={st}")
    st, r, ms = req("POST", "/api/registry/promote",
                    {"name": "x", "version": "1"}, timeout=30)
    record("registry_promote_requires_admin", st in (401, 403),
           f"status={st}")
    st, r, ms = req("GET", "/api/registry/models/x/versions/1/artifact",
                    timeout=30)
    record("registry_artifact_requires_admin", st in (401, 403),
           f"status={st}")
    # Error sanitization: malformed JSON must not leak traceback
    r_ = urllib.request.Request(BASE + "/api/login/",
                                data=b"{not json", method="POST")
    r_.add_header("Content-Type", "application/json")
    try:
        urllib.request.urlopen(r_, timeout=15)
        st = 200
    except urllib.error.HTTPError as e:
        st, body_txt = e.code, e.read().decode("utf-8", "replace")
    else:
        body_txt = ""
    record("error_sanitized", "Traceback" not in body_txt
           and "File \"" not in body_txt, f"status={st}")
    # SSRF guard: screenshot endpoint must be disabled by default
    st, r, ms = req("POST", "/api/screenshot/",
                    {"url": "http://169.254.169.254/latest/meta-data"},
                    timeout=30)
    record("screenshot_ssrf_guarded",
           st in (400, 401, 403, 404, 503) or
           (isinstance(r, dict) and r.get("detail")),
           f"status={st}")

    # ── Warm-cache latency sample ─────────────────────────────────────
    # OCI17.2 — the previous version reused the `phishing` fixture, which
    # contains "password" and is therefore deliberately UNCACHEABLE
    # (_SENSITIVE_RE / SCAN_CACHE_SENSITIVE=0 privacy guard), so the check
    # could never pass. Use a credential-free text and make the check
    # self-contained: two identical requests, second must be a cache hit.
    warm_text = ("Your shipment could not be delivered. "
                 "Update your details at http://parcel-track.example.com now")
    st1, r1, ms1 = req("POST", "/api/analyze-text/", {"text": warm_text},
                       timeout=300)
    st2, r2, ms2 = req("POST", "/api/analyze-text/", {"text": warm_text},
                       timeout=300)
    warm_hit = isinstance(r2, dict) and r2.get("cache_hit") is True
    record("warm_cache_hit", st1 == 200 and st2 == 200 and warm_hit,
           f"cold_status={st1} warm_status={st2} cache_hit={warm_hit} "
           f"cold_ms={ms1} warm_ms={ms2}")

    failed = [r for r in RESULTS if not r["pass"]]
    summary = {"base": BASE, "total": len(RESULTS),
               "passed": len(RESULTS) - len(failed),
               "failed": len(failed), "checks": RESULTS}
    with open(OUT, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"\n{summary['passed']}/{summary['total']} checks passed "
          f"({len(failed)} failed) → {OUT}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
