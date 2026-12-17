"""OCI27 — fixture dataset materialization, grouped splits, leakage audit.

Leakage policy
--------------
The leakage unit is ``group = brand:template`` (brand-template campaign
family). All fixtures sharing a group are assigned to exactly ONE split, so
no brand-template combination — and therefore no template/style lineage —
crosses train/val/test. Exact image duplicates are also checked by sha256.

Only hashes + metadata are committed; rendered PNGs stay git-ignored.
"""
from __future__ import annotations

import json
import os
import random

from . import common
from .fixtures import enumerate_specs, render_fixture, font_provenance


def _assign_splits(groups: list[str], seed: int,
                   fractions=(0.70, 0.15, 0.15)) -> dict[str, str]:
    """Assign each group wholly to train/val/test (seeded, min 2/split)."""
    rng = random.Random(seed)
    ordered = sorted(groups, key=lambda g: rng.random())
    n = len(ordered)
    n_train = max(2, round(n * fractions[0]))
    n_val = max(1, round(n * fractions[1]))
    # keep test non-empty
    if n - n_train - n_val < 1:
        n_val = max(1, n - n_train - 1)
    out = {}
    for i, g in enumerate(ordered):
        if i < n_train:
            out[g] = "train"
        elif i < n_train + n_val:
            out[g] = "val"
        else:
            out[g] = "test"
    return out


def build_dataset(seed: int = common.SEED,
                  data_dir: str = common.FIXTURES_DIR,
                  limit: int = 0) -> dict:
    """Render all fixtures, write manifest + splits, run leakage audit."""
    common.ensure_dirs()
    specs = enumerate_specs()
    if limit:
        specs = specs[:limit]
    groups = sorted({s.group for s in specs})
    group_split = _assign_splits(groups, seed)

    files_dir = os.path.join(data_dir, "files")
    os.makedirs(files_dir, exist_ok=True)

    records = []
    for s in specs:
        png = render_fixture(s)
        sha = common.sha256_bytes(png)
        fname = f"{s.fixture_id}.png"
        fpath = os.path.join(files_dir, fname)
        with open(fpath, "wb") as f:
            f.write(png)
        records.append({
            "fixture_id": s.fixture_id,
            "file": os.path.relpath(fpath, data_dir),
            "sha256": sha,
            "bytes": len(png),
            "label": s.label,
            "label_name": common.LABEL_NAMES[s.label],
            "scenario": s.scenario,
            "brand": s.brand,
            "template": s.template,
            "theme": s.theme,
            "viewport": s.viewport,
            "width": s.width,
            "height": s.height,
            "url_bar": s.url_bar,
            "group": s.group,
            "split": group_split[s.group],
        })

    # ---- leakage audit ----
    audit = leakage_report(records)

    manifest = {
        "manifest": "oci27-vision-fixtures",
        "version": "1.0.0",
        "milestone": "OCI27",
        "generated_utc": common.utcnow(),
        "seed": seed,
        "provenance": {
            "generator": "vision_module/oci27/fixtures.py",
            "renderer": "PIL (synthetic browser-window fixtures)",
            "font": font_provenance(),
            "licensing": ("Self-generated synthetic fixtures — no real "
                          "phishing screenshots, no scraped content, no "
                          "network access. Phishing fixtures use inert "
                          "RFC-2606/6761 domains (.example/.test/.invalid)."),
            "safety": ("No credential collection, no live phishing "
                       "interaction, no sensitive screenshots retained."),
        },
        "n_fixtures": len(records),
        "class_counts": {
            "benign": sum(1 for r in records if r["label"] == 0),
            "phishing": sum(1 for r in records if r["label"] == 1),
        },
        "splits": {sp: sum(1 for r in records if r["split"] == sp)
                   for sp in ("train", "val", "test")},
        "groups": {sp: sorted({r["group"] for r in records
                               if r["split"] == sp})
                   for sp in ("train", "val", "test")},
        "leakage_audit": audit,
        "fixtures": records,
    }
    common.write_json(os.path.join(data_dir, "manifest.json"), manifest)
    common.write_json(os.path.join(data_dir, "splits.json"), {
        "seed": seed,
        "group_to_split": group_split,
        "note": "Groups (brand:template) are indivisible across splits.",
    })
    return {"manifest": manifest, "records": records, "audit": audit}


def leakage_report(records: list[dict]) -> dict:
    """Verify no group/image leakage across splits."""
    by_split: dict[str, list[dict]] = {}
    for r in records:
        by_split.setdefault(r["split"], []).append(r)

    # group -> set of splits it appears in
    group_splits: dict[str, set] = {}
    sha_split: dict[str, set] = {}
    for r in records:
        group_splits.setdefault(r["group"], set()).add(r["split"])
        sha_split.setdefault(r["sha256"], set()).add(r["split"])

    multi_split_groups = sorted(g for g, s in group_splits.items() if len(s) > 1)
    cross_split_dupes = sorted(h for h, s in sha_split.items() if len(s) > 1)
    intra_dupes = len(records) - len({r["sha256"] for r in records})

    # per-split class presence
    class_presence = {
        sp: {0: sum(1 for r in rs if r["label"] == 0),
             1: sum(1 for r in rs if r["label"] == 1)}
        for sp, rs in by_split.items()
    }

    return {
        "group_unit": "brand:template",
        "n_groups": len(group_splits),
        "groups_in_multiple_splits": multi_split_groups,
        "cross_split_duplicate_sha256": cross_split_dupes,
        "intra_dataset_duplicate_sha256": intra_dupes,
        "class_presence_by_split": {k: {str(kk): vv for kk, vv in v.items()}
                                    for k, v in class_presence.items()},
        "passed": (not multi_split_groups and not cross_split_dupes
                   and intra_dupes == 0
                   and {"train", "val", "test"} <= set(class_presence)
                   and all(v[0] > 0 and v[1] > 0
                           for v in class_presence.values())),
    }


def load_manifest(data_dir: str = common.FIXTURES_DIR) -> dict:
    with open(os.path.join(data_dir, "manifest.json"), encoding="utf-8") as f:
        return json.load(f)


def records_for_split(manifest: dict, split: str) -> list[dict]:
    return [r for r in manifest["fixtures"] if r["split"] == split]


def image_path(data_dir: str, record: dict) -> str:
    return os.path.join(data_dir, record["file"])
