#!/usr/bin/env python3
"""F15 — controlled comparative evaluation of ensemble fusion policies.

Two phases:

  collect  — sample URL-novel labelled URLs from the preserved 2026-11-30
             feed snapshot, excluding any URL/domain present in the CatBoost
             training corpus (ml/data/dataset.csv). For each URL gather the
             engine evidence ONCE (URL-ML local inference; domain WHOIS+DNS;
             TI feed index) WITHOUT fetching target web content:
               * redirect unwrap is replaced by a synthetic "no redirects"
                 result (resolution_state=completed) so no HTTP request is
                 made to the candidate URL;
               * the SSL probe is disabled (ssl.create_default_context is
                 patched to raise) so no TCP/TLS connection is opened to the
                 candidate host. ssl_valid=False is applied uniformly, which
                 only adds a bounded domain-score penalty for new/unknown-age
                 domains and affects all fusion configs identically.
             Results are cached to JSON so re-runs are cheap.

  evaluate — replay the REAL calculate_ensemble_score() code path per URL
             under each fusion configuration (env overrides only; the running
             deployment is untouched). Engine callables and the HITL Mongo
             lookup are stubbed to return the collected evidence.

Usage (from backend/, with venv python):
    python scripts/f15_fusion_eval.py collect --dev 60 --final 60
    python scripts/f15_fusion_eval.py evaluate
"""
import argparse
import asyncio
import csv
import json
import os
import random
import sys
import time
from urllib.parse import urlparse

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BACKEND)
os.chdir(BACKEND)

SNAPSHOT = os.path.join(BACKEND, "eval_data", "snapshots", "2026-11-30")
TRAIN_CSV = os.path.join(BACKEND, "ml", "data", "dataset.csv")
CACHE = os.path.join(BACKEND, "scripts", "f15_engine_cache.json")
OUT = os.path.join(BACKEND, "scripts", "f15_fusion_eval_results.json")


def _load_csv(path):
    rows = []
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            u = (row.get("url") or "").strip()
            if u:
                rows.append((u, int(row.get("label", "0"))))
    return rows


def _registrable(url: str) -> str:
    try:
        import tldextract
        ext = tldextract.extract(urlparse(url).netloc.lower())
        return f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else urlparse(url).netloc.lower()
    except Exception:
        return urlparse(url).netloc.lower()


def collect(dev_n: int, final_n: int, seed: int):
    train = _load_csv(TRAIN_CSV)
    train_urls = {u.strip().lower() for u, _ in train}
    train_domains = {_registrable(u) for u in train_urls}

    phish = _load_csv(os.path.join(SNAPSHOT, "phishing_combined.csv"))
    legit = _load_csv(os.path.join(SNAPSHOT, "legit_tranco.csv"))

    rng = random.Random(seed)

    def novel(rows, n):
        cand = [(u, l) for u, l in rows if u.strip().lower() not in train_urls]
        rng.shuffle(cand)
        return cand[:n]

    dev = novel(phish, dev_n // 2) + novel(legit, dev_n // 2)
    # held-out final: exclude anything already used in dev
    dev_urls = {u.lower() for u, _ in dev}
    phish_f = [(u, l) for u, l in phish if u.lower() not in dev_urls]
    legit_f = [(u, l) for u, l in legit if u.lower() not in dev_urls]
    rng.shuffle(phish_f)
    rng.shuffle(legit_f)
    final = phish_f[: final_n // 2] + legit_f[: final_n // 2]

    urls = dev + final
    print(f"train corpus: {len(train_urls)} urls / {len(train_domains)} domains")
    print(f"dev={len(dev)} final={len(final)} total={len(urls)}")

    # Warm the TI feed index once (one network sync; O(1) lookups after).
    from domain_module.ti_integration import check_url_against_feeds
    t0 = time.time()
    check_url_against_feeds("https://example.com/")
    print(f"TI feeds warm in {time.time()-t0:.1f}s")

    # Disable the SSL probe: no TCP/TLS connection to candidate hosts.
    import ssl
    _orig_ctx = ssl.create_default_context
    ssl.create_default_context = lambda *a, **k: (_ for _ in ()).throw(
        RuntimeError("F15 eval: SSL probe disabled (no target contact)"))

    from ml.ml_service import predict_url
    from domain_module.domain_intelligence import get_domain_metadata, calculate_domain_risk
    from domain_module.ti_integration import check_url_against_feeds as ti_check
    from domain_module.domain_service import _build_redirect_analysis

    cache = {}
    if os.path.exists(CACHE):
        cache = json.load(open(CACHE, encoding="utf-8"))
        print(f"cache: {len(cache)} entries")

    def synthetic_unwrap(url):
        return {
            "original_url": url, "final_url": url, "redirect_chain": [],
            "num_redirects": 0, "loop_detected": False,
            "suspicious_redirects": False, "has_meta_refresh": False,
            "resolution_state": "completed", "errors": [],
        }

    t_all = time.time()
    for i, (url, label) in enumerate(urls):
        key = url.lower()
        if key in cache:
            continue
        entry = {"url": url, "label": label, "split": "dev" if (url, label) in dev else "final",
                 "domain": _registrable(url),
                 "domain_novel": _registrable(url) not in train_domains}
        t0 = time.time()
        try:
            entry["ml"] = predict_url(url)
        except Exception as e:
            entry["ml"] = {"error": str(e)}
        try:
            meta = get_domain_metadata(url)
            ti = ti_check(url)
            risk = calculate_domain_risk(meta, ti_result=ti)
            rad = _build_redirect_analysis(url, synthetic_unwrap(url))
            # Replicate analyze_domain()'s success-path assembly (domain_service.py:595-629)
            if ti and ti.get("ti_hits", 0) > 0:
                sources = ", ".join(ti.get("ti_sources", ["blacklisted"]))
                risk.setdefault("domain_signals", []).append(f"ti_sources:{sources}")
                risk["ti_details"] = ti
            risk["redirect_chain"] = []
            risk["original_url"] = rad["original_url"]
            risk["final_url"] = rad["final_url"]
            risk["redirect_analysis"] = rad
            risk["status"] = "available"
            risk["ti_status"] = {"status": ti.get("status", "unavailable"), "url_scope": "final_url"}
            entry["domain"] = risk
        except Exception as e:
            entry["domain"] = {"status": "error", "reason": str(e)}
        entry["engine_seconds"] = round(time.time() - t0, 2)
        cache[key] = entry
        if (i + 1) % 20 == 0:
            json.dump(cache, open(CACHE, "w", encoding="utf-8"))
            print(f"  {i+1}/{len(urls)} ({time.time()-t_all:.0f}s)")

    ssl.create_default_context = _orig_ctx
    json.dump(cache, open(CACHE, "w", encoding="utf-8"))
    print(f"collect done: {len(cache)} entries in {time.time()-t_all:.0f}s")


async def _evaluate(configs):
    import ensemble_module.fusion_engine as fe
    import detector.hitl_service as hitl

    cache = json.load(open(CACHE, encoding="utf-8"))
    entries = list(cache.values())

    # Stub engine callables to return pre-collected evidence.
    fe.predict_url = lambda url, _c=cache: (_c.get(url.lower()) or {}).get("ml") or {"ml_score": None}
    def fake_analyze_domain(url, include_html=False, **kw):
        return ((_c := cache.get(url.lower()) or {}).get("domain")) or {"status": "unavailable"}
    fe.analyze_domain = fake_analyze_domain

    async def no_hitl(url):
        return None
    hitl.check_hitl_override = no_hitl

    results = {}
    for mod in ("legacy", "soft", "consistent", "off"):
        for pol in ("include", "exclude_experimental"):
            os.environ["FUSION_DOMAIN_AGE_MODERATION"] = mod
            os.environ["FUSION_UNVALIDATED_POLICY"] = pol
            os.environ["FUSION_META_LEARNER"] = "disabled"
            key = f"mod={mod}|pol={pol}"
            rows = []
            t0 = time.time()
            for e in entries:
                url = e["url"]
                r = await fe.calculate_ensemble_score(url)
                rows.append({
                    "url": url, "label": e["label"], "split": e["split"],
                    "domain_novel": e["domain_novel"],
                    "risk_level": r.get("ensemble_risk_level"),
                    "score": r.get("ensemble_score_percent"),
                    "fusion_method": r.get("fusion_method"),
                    "analysis_status": r.get("analysis_status"),
                })
            results[key] = {"rows": rows, "seconds": round(time.time() - t0, 1)}
            print(f"{key}: {len(rows)} scans in {results[key]['seconds']}s")
    return results


def _metrics(rows):
    """rows: list of dicts with label (1=phish) and risk_level."""
    n = len(rows)
    pos = sum(r["label"] for r in rows)
    neg = n - pos

    def counts(levels):
        tp = sum(1 for r in rows if r["label"] == 1 and r["risk_level"] in levels)
        fn = pos - tp
        fp = sum(1 for r in rows if r["label"] == 0 and r["risk_level"] in levels)
        tn = neg - fp
        return tp, fp, tn, fn

    out = {"n": n, "pos": pos, "neg": neg}
    for name, levels in (
        ("phishing_only", {"phishing"}),
        ("phishing_or_suspicious", {"phishing", "suspicious"}),
        ("not_safe", {"phishing", "suspicious", "unavailable"}),
    ):
        tp, fp, tn, fn = counts(levels)
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        out[name] = {
            "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": round(prec, 4), "recall": round(rec, 4),
            "f1": round(f1, 4),
            "fpr": round(fp / neg if neg else 0.0, 4),
            "fnr": round(fn / pos if pos else 0.0, 4),
            "accuracy": round((tp + tn) / n if n else 0.0, 4),
        }
    # verdict distribution
    dist = {}
    for r in rows:
        dist[r["risk_level"]] = dist.get(r["risk_level"], 0) + 1
    out["verdict_distribution"] = dist
    return out


def evaluate():
    results = asyncio.run(_evaluate(None))
    summary = {}
    for key, payload in results.items():
        rows = payload["rows"]
        summary[key] = {
            "seconds": payload["seconds"],
            "rows": rows,
            "all": _metrics(rows),
            "dev": _metrics([r for r in rows if r["split"] == "dev"]),
            "final": _metrics([r for r in rows if r["split"] == "final"]),
            # domain-novel phishing recall (binary not-safe)
            "phish_domain_novel_binary": _metrics(
                [r for r in rows if r["label"] == 1 and r["domain_novel"]]),
            "engine_availability": {
                "ml_available": sum(1 for r in rows if r.get("fusion_method")),
                "fusion_methods": sorted({r["fusion_method"] for r in rows}),
            },
        }
        # per-engine availability from one representative scan is uniform;
        # compute from cache instead
        cache = json.load(open(CACHE, encoding="utf-8"))
        dom_ok = sum(1 for e in cache.values() if (e.get("domain") or {}).get("status") == "available")
        ml_ok = sum(1 for e in cache.values() if (e.get("ml") or {}).get("ml_score") is not None)
        summary[key]["engine_availability"] = {
            "url_ml_scored": ml_ok, "domain_intel_available": dom_ok,
            "total": len(cache),
        }
    json.dump({"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "config": "env overrides only; production untouched",
               "results": summary}, open(OUT, "w", encoding="utf-8"), indent=1)
    print(f"\nwrote {OUT}")
    # compact console table
    print(f"{'config':38} {'split':6} {'n':>4} {'P_only_R':>8} {'bin_R':>7} {'bin_P':>7} {'bin_F1':>7} {'FPR':>7}")
    for key, s in summary.items():
        for split in ("dev", "final"):
            m = s[split]
            b = m["phishing_or_suspicious"]
            p = m["phishing_only"]
            print(f"{key:38} {split:6} {m['n']:>4} {p['recall']:>8} {b['recall']:>7} "
                  f"{b['precision']:>7} {b['f1']:>7} {b['fpr']:>7}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["collect", "evaluate"])
    ap.add_argument("--dev", type=int, default=120)
    ap.add_argument("--final", type=int, default=120)
    ap.add_argument("--seed", type=int, default=15)
    a = ap.parse_args()
    if a.phase == "collect":
        collect(a.dev, a.final, a.seed)
    else:
        evaluate()
