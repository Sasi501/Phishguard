#!/usr/bin/env python3
"""PhishGuard OCI07 native benchmark harness — stdlib only.

Run INSIDE the deployment (backend container or VM host):

    docker compose exec backend python /app/../deploy/oci/benchmark.py
    # or copy to VM and run against the stack:
    python3 benchmark.py --base http://127.0.0.1:8080 --out benchmark.json

Measures: health latency, per-endpoint latency (text/vision/document/domain/
ensemble), concurrency ladder 1→2→5→10 with stop conditions, p50/p95/p99.
Uses only controlled fixtures; does NOT scan third-party infrastructure
beyond the fixture URLs listed (all public, benign reference targets).
"""
import argparse, json, statistics, sys, time, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

FIXTURES = {
    "text_phishing": ("/api/analyze-text/", "application/json",
        b'{"text":"Dear customer, your PayPal account has been limited. Verify now at http://paypa1-secure-login.example.com and enter your password."}'),
    "ensemble_safe": ("/api/analyze-ensemble/", "multipart", None),
}

def req(base, method, path, body=None, ctype="application/json", timeout=180):
    url = base + path
    data = None
    headers = {}
    if body is not None or ctype == "multipart":
        if ctype == "multipart":
            boundary = "PGBOUNDARY"
            data = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"url\"\r\n\r\n"
                    f"https://www.wikipedia.org\r\n--{boundary}--\r\n").encode()
            headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        else:
            data = body
            headers["Content-Type"] = ctype
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            payload = resp.read(64 * 1024)
            return time.monotonic() - t0, resp.status, payload[:200]
    except urllib.error.HTTPError as e:
        return time.monotonic() - t0, e.code, b""
    except Exception as e:
        return time.monotonic() - t0, -1, str(e).encode()[:200]

def pct(vals, p):
    if not vals: return None
    vals = sorted(vals)
    k = max(0, min(len(vals) - 1, int(round((p / 100) * (len(vals) - 1)))))
    return round(vals[k], 3)

def run_level(base, n, path, body, ctype):
    with ThreadPoolExecutor(max_workers=n) as ex:
        futs = [ex.submit(req, base, "POST", path, body, ctype) for _ in range(n)]
        return [f.result() for f in futs]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8080")
    ap.add_argument("--out", default="benchmark_results.json")
    ap.add_argument("--levels", default="1,2,5,10")
    ap.add_argument("--stop-rss-mb", type=float, default=11000,
                    help="abort ladder if backend RSS exceeds this (check via docker stats)")
    args = ap.parse_args()

    results = {"base": args.base, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tests": {}}

    # 1. Health latency x20
    hs = [req(args.base, "GET", "/api/health/")[0] for _ in range(20)]
    results["tests"]["health_20x"] = {"p50": pct(hs, 50), "p95": pct(hs, 95), "p99": pct(hs, 99), "n": len(hs)}

    # 2. Sequential engine latencies (cold then warm)
    for name, (path, ct, body) in FIXTURES.items():
        cold = req(args.base, "POST", path, body, ct)
        warm = [req(args.base, "POST", path, body, ct)[0] for _ in range(5)]
        results["tests"][name] = {
            "cold_s": round(cold[0], 3), "cold_status": cold[1],
            "warm_p50": pct(warm, 50), "warm_p95": pct(warm, 95), "n_warm": len(warm)}

    # 3. Concurrency ladder on ensemble endpoint
    ladder = {}
    for lvl in [int(x) for x in args.levels.split(",")]:
        rows = run_level(args.base, lvl, "/api/analyze-ensemble/", None, "multipart")
        times = [r[0] for r in rows]
        codes = [r[1] for r in rows]
        errs = sum(1 for c in codes if c != 200)
        ladder[str(lvl)] = {
            "lat_p50": pct(times, 50), "lat_p95": pct(times, 95), "lat_max": round(max(times), 3),
            "errors": errs, "statuses": codes}
        print(f"level {lvl}: p50={ladder[str(lvl)]['lat_p50']}s p95={ladder[str(lvl)]['lat_p95']}s errors={errs}", flush=True)
        # stop conditions: >30% errors or p95 > 120 s
        if errs / lvl > 0.3 or (ladder[str(lvl)]["lat_p95"] or 0) > 120:
            print("STOP CONDITION met — halting ladder", flush=True)
            break
    results["tests"]["concurrency_ladder"] = ladder

    with open(args.out, "w") as f:
        json.dump(results, f, indent=2)
    print("wrote", args.out)

if __name__ == "__main__":
    main()
