"""OCI28 — run the feasible local fusion audit end-to-end.

1. Controlled-fixture fusion probe (deterministic, all policy combos).
2. Labelled URL-only ensemble eval on the real CatBoost corpus (real
   ``predict_url``; other engines stubbed per URL-only semantics).

Multimodal labelled eval is gated: it needs real NLP/Vision/Domain scores,
which require torch (>=3GB RAM) and network — see the OCI28 report for the
blocked status.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

from ensemble_module.oci28 import common  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="OCI28 local eval runner")
    ap.add_argument("--probe-only", action="store_true")
    ap.add_argument("--label-only", action="store_true")
    ap.add_argument("--per-class", type=int, default=250)
    ap.add_argument("--seed", type=int, default=28)
    ap.add_argument("--repeats", type=int, default=3)
    args = ap.parse_args()

    common.ensure_dirs()
    summary = {"utc": common.utcnow(),
               "resource_start": common.resource_snapshot()}

    if not args.label_only:
        from ensemble_module.oci28 import probe
        probe_out = probe.run_probe(repeats=args.repeats)
        summary["probe"] = {
            "policies": {k: {"fixture_expectation_accuracy":
                             v["fixture_expectation_accuracy"], "n": v["n"]}
                         for k, v in probe_out["policies"].items()},
            "random_vector_divergence": probe_out["random_vector_divergence"],
        }
        print("[oci28] probe complete")

    if not args.probe_only:
        from ensemble_module.oci28 import labelled_eval
        lab = labelled_eval.run(n_per_class=args.per_class, seed=args.seed)
        summary["labelled_url_eval"] = {
            "n_scored": lab["n_scored"],
            "ensemble_metrics_at_0.5": lab["ensemble_metrics_at_0.5"],
            "passthrough": lab["passthrough"],
            "ece_15bin": lab["ensemble_metrics_at_0.5"].get("ece_15bin"),
        }
        print("[oci28] labelled eval complete")

    summary["resource_end"] = common.resource_snapshot()
    dest = os.path.join(common.RESULTS_DIR, "oci28_run_summary.json")
    common.write_json(dest, summary)
    print(f"[oci28] wrote {dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
