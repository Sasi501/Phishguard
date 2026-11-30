"""
M28 — Advanced Detection Benchmark.

Runs the M28 detector suite over the labelled fixture corpus in
``tests/fixtures/advanced/`` and reports per-detector and combined
classification metrics: precision, recall, F1, false-positive rate and
mean latency, plus a baseline comparison.

Metric definition
-----------------
A detector (or the combined "any medium+ signal" rule) *flags* a fixture
when it emits at least one signal with severity >= ``--threshold``
(default ``medium``). ``phishing`` and ``suspicious`` labels count as
positives for recall; ``benign`` as negatives for FPR. This measures
*detection behaviour on synthetic fixtures* — it is NOT a production
accuracy claim and must not be reported as one.

Baseline comparison
-------------------
* ``naive_password`` — flags any page containing a password input
  (represents the crudest existing signal).
* ``m28_combined``   — flags when any M28 detector emits severity >= threshold.

Usage (from backend/):
    python -m benchmarks.run_advanced_benchmark [--threshold medium]
                                                 [--json out.json]
"""

import argparse
import json
import sys
import time
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

FIXTURE_DIR = BACKEND_ROOT / "tests" / "fixtures" / "advanced"
MANIFEST = FIXTURE_DIR / "manifest.json"

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
POSITIVE_LABELS = {"phishing", "suspicious"}


def _load_manifest() -> list[dict]:
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    return data["fixtures"]


def _severity_at_least(sev: str, threshold: str) -> bool:
    return SEVERITY_RANK.get(sev, 0) >= SEVERITY_RANK[threshold]


def _detector_flagged(result: dict, threshold: str) -> bool:
    return any(
        _severity_at_least(s.get("severity", "info"), threshold)
        for s in result.get("signals") or []
    )


def _combined_flagged(detection: dict, threshold: str) -> bool:
    for det in (detection.get("detectors") or {}).values():
        if _detector_flagged(det, threshold):
            return True
    return False


def _metrics(flags: list[bool], labels: list[str]) -> dict:
    tp = sum(1 for f, l in zip(flags, labels) if f and l in POSITIVE_LABELS)
    fp = sum(1 for f, l in zip(flags, labels) if f and l not in POSITIVE_LABELS)
    fn = sum(1 for f, l in zip(flags, labels) if not f and l in POSITIVE_LABELS)
    tn = sum(1 for f, l in zip(flags, labels) if not f and l not in POSITIVE_LABELS)
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(prec, 4), "recall": round(rec, 4),
            "f1": round(f1, 4), "fpr": round(fpr, 4)}


def run(threshold: str = "medium") -> dict:
    from advanced_module.service import run_advanced_detection

    fixtures = _load_manifest()
    rows = []
    per_detector_flags: dict[str, list[bool]] = {}
    combined_flags: list[bool] = []
    naive_flags: list[bool] = []
    labels: list[str] = []
    latencies: list[float] = []

    for fx in fixtures:
        html = (FIXTURE_DIR / fx["file"]).read_text(encoding="utf-8")
        t0 = time.perf_counter()
        det = run_advanced_detection(
            html=html,
            page_url=fx["url"],
            original_url=(fx.get("redirect_analysis") or {}).get("original_url") or fx["url"],
            redirect_analysis=fx.get("redirect_analysis"),
            guardian=fx.get("guardian"),
            metadata={},
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latencies.append(elapsed_ms)

        label = fx["label"]
        labels.append(label)
        combined_flags.append(_combined_flagged(det, threshold))
        naive_flags.append('type="password"' in html.lower())

        for det_id, dres in (det.get("detectors") or {}).items():
            per_detector_flags.setdefault(det_id, []).append(
                _detector_flagged(dres, threshold))

        rows.append({
            "file": fx["file"], "label": label, "url": fx["url"],
            "elapsed_ms": round(elapsed_ms, 2),
            "flagged": combined_flags[-1],
            "detectors": {
                k: {"status": v.get("status"),
                    "signals": [(s["id"], s["severity"]) for s in (v.get("signals") or [])]}
                for k, v in (det.get("detectors") or {}).items()
            },
        })

    report = {
        "benchmark": "m28_advanced_detection",
        "threshold": threshold,
        "fixture_count": len(fixtures),
        "dataset_provenance": "synthetic hand-authored fixtures "
                              "(tests/fixtures/advanced/manifest.json)",
        "caveat": "Metrics describe behaviour on a small synthetic corpus "
                  "only; they are not production accuracy estimates.",
        "latency_ms": {
            "mean": round(sum(latencies) / len(latencies), 2),
            "max": round(max(latencies), 2),
        },
        "per_detector": {
            det_id: _metrics(flags, labels)
            for det_id, flags in sorted(per_detector_flags.items())
        },
        "combined": _metrics(combined_flags, labels),
        "baselines": {
            "naive_password_field": _metrics(naive_flags, labels),
        },
        "rows": rows,
    }
    return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--threshold", default="medium",
                    choices=["info", "low", "medium", "high", "critical"])
    ap.add_argument("--json", default=None, help="Write full JSON report here")
    args = ap.parse_args()

    report = run(args.threshold)

    print(f"M28 advanced-detection benchmark — threshold={args.threshold} "
          f"fixtures={report['fixture_count']}")
    print(f"latency mean={report['latency_ms']['mean']}ms max={report['latency_ms']['max']}ms")
    print(f"{'detector':<24}{'P':>7}{'R':>7}{'F1':>7}{'FPR':>7}")
    for name, m in [("m28_combined", report["combined"]),
                    ("naive_password", report["baselines"]["naive_password_field"])]:
        print(f"{name:<24}{m['precision']:>7}{m['recall']:>7}{m['f1']:>7}{m['fpr']:>7}")
    for det_id, m in report["per_detector"].items():
        print(f"{det_id:<24}{m['precision']:>7}{m['recall']:>7}{m['f1']:>7}{m['fpr']:>7}")

    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"report written to {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
