"""OCI27 — vision fixture pipeline tests (no torch required)."""
import io
import json
import os
import sys
import tempfile
import types
import unittest

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vision_module.oci27 import common, dataset  # noqa: E402
from vision_module.oci27 import fixtures  # noqa: E402
from vision_module import train_vision  # noqa: E402


class TestFixtureSpecs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.specs = fixtures.enumerate_specs()

    def test_both_labels_present(self):
        labels = {s.label for s in self.specs}
        self.assertEqual(labels, {0, 1})

    def test_every_group_has_both_labels(self):
        by_group = {}
        for s in self.specs:
            by_group.setdefault(s.group, set()).add(s.label)
        for g, labs in by_group.items():
            self.assertEqual(labs, {0, 1}, f"group {g} missing a class")

    def test_phishing_urls_use_inert_tlds(self):
        for s in self.specs:
            if s.label == 1:
                self.assertTrue(
                    any(t in s.url_bar for t in (".example", ".test", ".invalid")),
                    f"phishing fixture {s.fixture_id} url {s.url_bar}")

    def test_spec_count_reasonable(self):
        # 6 brands x 3 templates x 8 scenarios x 2 themes x 2 viewports
        self.assertEqual(len(self.specs), 6 * 3 * 8 * 2 * 2)


class TestRendering(unittest.TestCase):
    def test_render_deterministic(self):
        spec = fixtures.enumerate_specs()[0]
        a = fixtures.render_fixture(spec)
        b = fixtures.render_fixture(spec)
        self.assertEqual(a, b)
        self.assertEqual(common.sha256_bytes(a), common.sha256_bytes(b))

    def test_render_is_png(self):
        spec = fixtures.enumerate_specs()[0]
        data = fixtures.render_fixture(spec)
        self.assertTrue(data.startswith(b"\x89PNG"))

    def test_mobile_viewport_dims(self):
        spec = next(s for s in fixtures.enumerate_specs()
                    if s.viewport == "mobile")
        from PIL import Image
        img = Image.open(io.BytesIO(fixtures.render_fixture(spec)))
        self.assertEqual(img.size, (390, 844))


class TestDatasetBuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.built = dataset.build_dataset(data_dir=cls.tmp.name, limit=192)
        cls.manifest = cls.built["manifest"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_leakage_audit_passes(self):
        self.assertTrue(self.manifest["leakage_audit"]["passed"])
        self.assertEqual(
            self.manifest["leakage_audit"]["groups_in_multiple_splits"], [])
        self.assertEqual(
            self.manifest["leakage_audit"]["cross_split_duplicate_sha256"], [])

    def test_group_disjoint_across_splits(self):
        gs = self.manifest["leakage_audit"]
        self.assertTrue(gs["passed"])

    def test_manifest_records_complete(self):
        for r in self.manifest["fixtures"]:
            for k in ("fixture_id", "file", "sha256", "label", "scenario",
                      "brand", "template", "theme", "viewport", "group",
                      "split", "url_bar"):
                self.assertIn(k, r)

    def test_files_written_and_hash_match(self):
        r = self.manifest["fixtures"][0]
        path = dataset.image_path(self.tmp.name, r)
        with open(path, "rb") as f:
            self.assertEqual(common.sha256_bytes(f.read()), r["sha256"])

    def test_splits_json_written(self):
        with open(os.path.join(self.tmp.name, "splits.json")) as f:
            sp = json.load(f)
        self.assertIn("group_to_split", sp)
        # each group maps to exactly one split
        self.assertTrue(all(v in ("train", "val", "test")
                            for v in sp["group_to_split"].values()))


class TestLeakageReportSynthetic(unittest.TestCase):
    def test_detects_cross_split_group(self):
        recs = [
            {"group": "a:1", "split": "train", "sha256": "x", "label": 0},
            {"group": "a:1", "split": "test", "sha256": "y", "label": 1},
        ]
        rep = dataset.leakage_report(recs)
        self.assertFalse(rep["passed"])
        self.assertIn("a:1", rep["groups_in_multiple_splits"])

    def test_detects_cross_split_duplicate(self):
        recs = [
            {"group": "a:1", "split": "train", "sha256": "dup", "label": 0},
            {"group": "b:2", "split": "test", "sha256": "dup", "label": 1},
        ]
        rep = dataset.leakage_report(recs)
        self.assertFalse(rep["passed"])
        self.assertIn("dup", rep["cross_split_duplicate_sha256"])


class TestMetrics(unittest.TestCase):
    def test_perfect(self):
        m = common.metrics_at_threshold([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9], 0.5)
        self.assertEqual((m["tp"], m["tn"], m["fp"], m["fn"]), (2, 2, 0, 0))
        self.assertAlmostEqual(m["f1"], 1.0)

    def test_single_class_slice_counts_fp(self):
        rows = [{"label": 0, "score": 0.1, "scenario": "s"},
                {"label": 0, "score": 0.9, "scenario": "s"}]
        out = common.slice_metrics(rows, "scenario", 0.5)
        self.assertEqual(out["s"]["fp"], 1)
        self.assertEqual(out["s"]["tn"], 1)


class TestTrainVisionGuards(unittest.TestCase):
    """The hardened trainer must refuse placeholder/unapproved/insufficient
    data BEFORE importing torch (torch import is deferred past the gates)."""

    def _ns(self, **kw):
        return types.SimpleNamespace(**kw)

    def test_refuses_missing_train_dir(self):
        with tempfile.TemporaryDirectory() as d:
            rc = train_vision.train_model(self._ns(
                data_dir=d, approved_data=True, min_ram_gb=0.0, force=True,
                epochs=1, batch_size=4, lr=0.001))
            self.assertEqual(rc, 2)

    def test_refuses_without_approved_data(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "train", "benign"))
            os.makedirs(os.path.join(d, "train", "phishing"))
            for cls in ("benign", "phishing"):
                for i in range(60):
                    # tiny valid PNGs
                    from PIL import Image
                    Image.new("RGB", (8, 8), "white").save(
                        os.path.join(d, "train", cls, f"{i}.png"))
            rc = train_vision.train_model(self._ns(
                data_dir=d, approved_data=False, min_ram_gb=0.0, force=True,
                epochs=1, batch_size=4, lr=0.001))
            self.assertEqual(rc, 2)

    def test_refuses_wrong_class_names(self):
        with tempfile.TemporaryDirectory() as d:
            for cls in ("safe", "phishing"):
                os.makedirs(os.path.join(d, "train", cls))
                for i in range(60):
                    from PIL import Image
                    Image.new("RGB", (8, 8), "white").save(
                        os.path.join(d, "train", cls, f"{i}.png"))
            rc = train_vision.train_model(self._ns(
                data_dir=d, approved_data=True, min_ram_gb=0.0, force=True,
                epochs=1, batch_size=4, lr=0.001))
            self.assertEqual(rc, 2)


class TestVisualIntelOnFixtures(unittest.TestCase):
    """Evidence pipeline (vision disabled) must complete on fixtures and
    report OCR status honestly when the engine is unavailable."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.built = dataset.build_dataset(data_dir=cls.tmp.name, limit=192)
        cls.manifest = cls.built["manifest"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_run_eval_completes(self):
        from vision_module.oci27 import visual_intel_eval
        res = visual_intel_eval.run_eval(
            split="test", data_dir=self.tmp.name, max_cases=12, do_ocr=False)
        self.assertEqual(res["eval"], "oci27_visual_intel_evidence_only")
        self.assertIn("overall", res)
        self.assertTrue(all(r["status"] == "completed" for r in res["rows"]))
        self.assertTrue(all(r["vision_status"] == "unavailable"
                            for r in res["rows"]))


if __name__ == "__main__":
    unittest.main()
