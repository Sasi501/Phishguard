"""M41 Task 2 — Reproducible dataset preparation pipeline.

Fetches point-in-time snapshots from authoritative feeds, applies dedup
(exact + near-duplicate), records label provenance, and writes a versioned,
self-describing dataset directory::

    eval_data/snapshots/<YYYY-MM-DD>/
        phishing_openphish.csv
        phishing_phishtank.csv
        legit_tranco.csv
        manifest.json          <- provenance, counts, hashes, fetch times

Feeds
-----
* OpenPhish community feed — ``https://openphish.com/feed.txt``
  Label provenance: community-curated phishing URL list. Reliability:
  high-volume, moderate precision; treated as "feed-asserted phishing",
  NOT ground truth.
* PhishTank online-valid — ``http://data.phishtank.com/data/online-valid.csv``
  Label provenance: PhishTank verified phishing submissions.
  Reliability: volunteer-verified; still feed-asserted, not ground truth.
* Tranco Top-1M — ``https://tranco-list.eu/top-1m.csv.zip``
  Label provenance: research-grade popularity ranking.
  Reliability: popularity != legitimacy; a small fraction of listed
  domains may host phishing. Treated as "presumed-legitimate".

No private user data is collected. No timestamps are fabricated: feeds do
not expose per-URL observation times, so the snapshot *fetch date* is the
only temporal anchor and is recorded as such.

Usage (from backend/):
    python -m eval_module.dataset_prep [--out eval_data] [--max-phish 20000]
"""

import argparse
import csv
import hashlib
import io
import json
import os
import sys
import time
import zipfile
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

USER_AGENT = {"User-Agent": "phishguard-m41-eval/1.0 (research; contact: local)"}
TIMEOUT = 120

FEEDS = {
    "openphish": "https://openphish.com/feed.txt",
    "phishtank": "http://data.phishtank.com/data/online-valid.csv",
    "tranco": "https://tranco-list.eu/top-1m.csv.zip",
}


def _norm_url(url: str) -> str:
    """Normalise for exact dedup: lowercase scheme/host, strip default port,
    drop fragment, keep path+query."""
    try:
        p = urlparse(url.strip())
        scheme = (p.scheme or "http").lower()
        host = (p.hostname or "").lower()
        port = p.port
        netloc = host if port in (None, 80, 443) else f"{host}:{port}"
        path = p.path or "/"
        return f"{scheme}://{netloc}{path}" + (f"?{p.query}" if p.query else "")
    except Exception:
        return url.strip().lower()


def _near_key(url: str) -> str:
    """Near-duplicate key: registrable-ish host + first path segment.
    Catches feed re-listing of the same campaign page under cosmetic
    variations (tracking params, case, trailing slash)."""
    n = _norm_url(url)
    p = urlparse(n)
    host = (p.hostname or "").lower()
    # crude eTLD+1: last two labels (adequate for dedup heuristics; documented)
    parts = host.split(".")
    core = ".".join(parts[-2:]) if len(parts) >= 2 else host
    seg = (p.path or "/").strip("/").split("/")[0][:40]
    return f"{core}|{seg}"


def fetch_openphish() -> list[str]:
    r = requests.get(FEEDS["openphish"], headers=USER_AGENT, timeout=TIMEOUT)
    r.raise_for_status()
    return [l.strip() for l in r.text.splitlines()
            if l.strip().startswith("http")]


def fetch_phishtank() -> list[str]:
    r = requests.get(FEEDS["phishtank"], headers=USER_AGENT, timeout=TIMEOUT)
    r.raise_for_status()
    urls = []
    for row in csv.DictReader(io.StringIO(r.text)):
        u = (row.get("url") or "").strip()
        if u.startswith("http"):
            urls.append(u)
    return urls


def fetch_tranco(max_domains: int = 100000) -> list[str]:
    r = requests.get(FEEDS["tranco"], headers=USER_AGENT, timeout=TIMEOUT)
    r.raise_for_status()
    domains = []
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        name = z.namelist()[0]
        with z.open(name) as f:
            for raw in io.TextIOWrapper(f, encoding="utf-8", errors="replace"):
                parts = raw.strip().split(",")
                if len(parts) >= 2 and parts[1]:
                    # Canonical form with explicit "/" path — matches how the
                    # production training corpus represented legit URLs and
                    # avoids the path_length=0 OOD artifact.
                    domains.append("https://" + parts[1].strip() + "/")
                    if len(domains) >= max_domains:
                        break
    return domains


def dedup(urls: list[str]) -> dict:
    """Return (kept, stats). Removes exact duplicates then near-duplicates
    by (core-domain, first-path-segment) key, preserving first-seen order."""
    seen_exact, seen_near, kept = set(), set(), []
    n_exact = n_near = 0
    for u in urls:
        nk = _norm_url(u)
        if nk in seen_exact:
            n_exact += 1
            continue
        seen_exact.add(nk)
        pk = _near_key(u)
        if pk in seen_near:
            n_near += 1
            continue
        seen_near.add(pk)
        kept.append(u)
    return kept, {"input": len(urls), "exact_dupes": n_exact,
                  "near_dupes": n_near, "kept": len(kept)}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="eval_data")
    ap.add_argument("--max-phish", type=int, default=20000,
                    help="cap per phishing feed after dedup")
    ap.add_argument("--max-legit", type=int, default=20000,
                    help="cap legit sample after dedup")
    ap.add_argument("--skip", nargs="*", default=[],
                    help="feed names to skip")
    args = ap.parse_args()

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    snap_dir = os.path.join(args.out, "snapshots", stamp)
    os.makedirs(snap_dir, exist_ok=True)
    manifest = {
        "snapshot_date_utc": stamp,
        "fetched_at_utc": datetime.now(timezone.utc).isoformat(),
        "feeds": {}, "files": {}, "notes": [
            "Feed labels are feed-asserted, not ground truth.",
            "Tranco = presumed-legitimate by popularity, not verified benign.",
            "No per-URL timestamps exist in these feeds; snapshot date is "
            "the only temporal anchor.",
        ],
    }

    collectors = {
        "openphish": (fetch_openphish, "phishing_openphish.csv", 1,
                      "OpenPhish community feed — feed-asserted phishing"),
        "phishtank": (fetch_phishtank, "phishing_phishtank.csv", 1,
                      "PhishTank online-valid — volunteer-verified phishing"),
        "tranco": (fetch_tranco, "legit_tranco.csv", 0,
                   "Tranco Top-1M — presumed-legitimate by popularity"),
    }

    all_phish = []
    for name, (fn, fname, label, prov) in collectors.items():
        if name in args.skip:
            continue
        t0 = time.time()
        try:
            urls = fn()
        except Exception as e:
            manifest["feeds"][name] = {"status": "FAILED", "error": str(e)}
            print(f"[dataset_prep] {name}: FAILED {e}", file=sys.stderr)
            continue
        kept, stats = dedup(urls)
        if name == "tranco":
            kept = kept[:args.max_legit]
        else:
            kept = kept[:args.max_phish]
        path = os.path.join(snap_dir, fname)
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["url", "label"])
            for u in kept:
                w.writerow([u, label])
        manifest["feeds"][name] = {
            "status": "ok", "url": FEEDS[name], "label": label,
            "label_provenance": prov, "raw_count": len(urls), **stats,
            "elapsed_s": round(time.time() - t0, 1),
        }
        manifest["files"][fname] = sha256_file(path)
        if label == 1:
            all_phish.extend(kept)
        print(f"[dataset_prep] {name}: {len(urls)} raw -> {len(kept)} kept")

    # Combined phishing file (both feeds, cross-feed dedup applied).
    if all_phish:
        kept, stats = dedup(all_phish)
        cpath = os.path.join(snap_dir, "phishing_combined.csv")
        with open(cpath, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["url", "label"])
            for u in kept[:args.max_phish * 2]:
                w.writerow([u, 1])
        manifest["files"]["phishing_combined.csv"] = sha256_file(cpath)
        manifest["combined_phishing"] = stats

    mpath = os.path.join(snap_dir, "manifest.json")
    with open(mpath, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    print(f"[dataset_prep] snapshot written to {snap_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
