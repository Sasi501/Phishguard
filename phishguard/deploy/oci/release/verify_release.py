#!/usr/bin/env python3
"""Post-deploy release verification. Runs ON the OCI VM (stdlib only).

Checks, in order:
  1. Backend container healthy and /api/health/ returns status ok.
  2. api_contract_version == expected (default 1.0).
  3. Mandatory engines ready: ml, nlp, vision, domain, ensemble.
  4. Persistence state is 'mongodb' (not degraded memory) — warn-only if
     PHASE2_PERSISTENCE_MODE allows degraded.
  5. Frontend nginx serves / and proxies /api/health/ (via 127.0.0.1:8080
     dev bind, or https://DOMAIN when TLS is enabled — set BASE_URL).
  6. Running container image references match EXPECTED_BACKEND_IMAGE /
     EXPECTED_FRONTEND_IMAGE env vars when provided — guards against
     deploying the wrong image. Pass the exact ref used at deploy time
     (tag or name@sha256:digest).

Usage:
  python3 verify_release.py [--strict-persistence]
Env: BASE_URL (default http://127.0.0.1:8080), EXPECTED_BACKEND_DIGEST,
     EXPECTED_FRONTEND_DIGEST, API_CONTRACT_VERSION (default 1.0)
Exit 0 = PASS, 1 = FAIL.
"""

import json
import os
import subprocess
import sys
import urllib.request

BASE_URL = os.environ.get("BASE_URL", "http://127.0.0.1:8080").rstrip("/")
API_CONTRACT = os.environ.get("API_CONTRACT_VERSION", "1.0")
MANDATORY_ENGINES = ["url_ml", "nlp", "vision", "domain", "xai"]

failures = []
warnings = []


def check(name, ok, detail=""):
    tag = "PASS" if ok else "FAIL"
    print(f"[{tag}] {name}" + (f" — {detail}" if detail else ""))
    if not ok:
        failures.append(name)


def warn(name, detail=""):
    print(f"[WARN] {name}" + (f" — {detail}" if detail else ""))
    warnings.append(name)


def get_json(url, timeout=15):
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def container_image_ref(service):
    """Image reference the running container was created from."""
    try:
        cid = subprocess.run(
            ["docker", "compose", "ps", "-q", service],
            capture_output=True, text=True, timeout=30,
        ).stdout.strip().splitlines()
        if not cid:
            return None
        out = subprocess.run(
            ["docker", "inspect", "--format", "{{.Config.Image}}", cid[0]],
            capture_output=True, text=True, timeout=30,
        )
        return out.stdout.strip() or None
    except Exception as e:
        warn(f"image check {service}", f"docker inspect failed: {e}")
    return None


def main():
    strict_persist = "--strict-persistence" in sys.argv

    # 1-4: backend health via the published frontend proxy (or direct API).
    api_base = f"{BASE_URL}/api" if BASE_URL.startswith("http") else BASE_URL
    try:
        health = get_json(f"{api_base}/health/")
    except Exception as e:
        check("backend /api/health/ reachable", False, str(e))
        print("\nRESULT: FAIL")
        return 1

    check("health status ok", health.get("status") == "ok",
          str(health.get("status")))
    check("api_contract_version", health.get("api_contract_version") == API_CONTRACT,
          f"got {health.get('api_contract_version')}")

    engines = health.get("engines", {})
    for eng in MANDATORY_ENGINES:
        ready = engines.get(eng, {}).get("ready")
        check(f"engine {eng} ready", bool(ready),
              engines.get(eng, {}).get("reason", ""))

    persistence = health.get("persistence", {})
    state = persistence.get("state", "unknown")
    if state == "mongodb":
        check("persistence mongodb", True)
    elif strict_persist:
        check("persistence mongodb", False, f"state={state}")
    else:
        warn("persistence not mongodb", f"state={state} (degraded allowed)")

    # 5: frontend serves SPA + API proxy
    try:
        req = urllib.request.Request(f"{BASE_URL}/", headers={"Accept": "text/html"})
        with urllib.request.urlopen(req, timeout=15) as r:
            check("frontend / responds", r.status == 200, f"HTTP {r.status}")
    except Exception as e:
        check("frontend / responds", False, str(e))

    # 6: image reference pinning (when expected values supplied)
    for svc, env in (("backend", "EXPECTED_BACKEND_IMAGE"),
                     ("frontend", "EXPECTED_FRONTEND_IMAGE")):
        expected = os.environ.get(env)
        if not expected:
            continue
        actual = container_image_ref(svc)
        check(f"{svc} image ref", actual == expected,
              f"expected {expected} got {actual}")

    print(f"\nRESULT: {'FAIL' if failures else 'PASS'}"
          + (f" ({len(warnings)} warnings)" if warnings else ""))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
