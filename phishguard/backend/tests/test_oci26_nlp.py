"""OCI26 — NLP experiment utilities and service-compatibility tests."""
import os
import sys
import unittest
from unittest.mock import patch

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nlp.oci26 import common  # noqa: E402


class TestMetrics(unittest.TestCase):
    def test_metrics_perfect(self):
        y = np.array([0, 0, 1, 1])
        p = np.array([0.1, 0.2, 0.8, 0.9])
        m = common.metrics_at_threshold(y, p, 0.5)
        self.assertEqual(m["tp"], 2)
        self.assertEqual(m["tn"], 2)
        self.assertEqual(m["fp"], 0)
        self.assertEqual(m["fn"], 0)
        self.assertAlmostEqual(m["f1"], 1.0)
        self.assertAlmostEqual(m["roc_auc"], 1.0)
        self.assertGreaterEqual(m["pr_auc"], 0.99)

    def test_metrics_single_class_safe(self):
        y = np.array([0, 0, 0])
        p = np.array([0.1, 0.4, 0.9])
        m = common.metrics_at_threshold(y, p, 0.5)
        self.assertIsNone(m["roc_auc"])
        self.assertEqual(m["positives"], 0)
        self.assertGreater(m["fpr"], 0)

    def test_choose_threshold_improves_f1(self):
        # Imbalanced toy: default 0.5 misses positives; val selection should
        # pick a lower threshold with better F1.
        y = np.array([0] * 90 + [1] * 10)
        p = np.concatenate([np.linspace(0.05, 0.45, 90), np.linspace(0.4, 0.7, 10)])
        sel = common.choose_threshold(y, p)
        self.assertIn("threshold", sel)
        self.assertGreaterEqual(sel["val_metrics_at_selected"]["f1"],
                                common.metrics_at_threshold(y, p, 0.5)["f1"])

    def test_group_metrics_keys(self):
        df = __import__("pandas").DataFrame({
            "label": [0, 0, 1, 1],
            "source": ["a", "a", "b", "b"],
            "text": ["x"] * 4,
        })
        out = common.group_metrics(df, np.array([0.1, 0.2, 0.8, 0.9]), 0.5, ["source"])
        self.assertIn("source", out)
        self.assertEqual(out["source"]["a"]["n"], 2)
        self.assertEqual(out["source"]["b"]["positives"], 2)


class TestLanguageRouting(unittest.TestCase):
    def test_detect_language_detailed_shape(self):
        from nlp.nlp_service import detect_language_detailed
        info = detect_language_detailed("Your account has been suspended. Please verify your password.")
        self.assertIn(info["code"], {"en", "unknown"})
        self.assertIn("confidence", info)
        self.assertIsInstance(info["reliable"], bool)

    def test_empty_text_unreliable(self):
        from nlp.nlp_service import detect_language_detailed
        info = detect_language_detailed("   ")
        self.assertFalse(info["reliable"])
        self.assertEqual(info["code"], "unknown")

    def test_detect_language_backward_compatible(self):
        from nlp.nlp_service import detect_language
        self.assertIsInstance(detect_language("hello world"), str)


class TestXLMRPolarityFix(unittest.TestCase):
    def test_phishing_prob_uses_label_lookup_not_scores0(self):
        from nlp.nlp_service import MultilingualNLPService

        class FakePipe:
            def __call__(self, text, candidate_labels, hypothesis_template):
                # HF returns labels sorted by score; legitimate scores higher.
                return {"labels": ["legitimate message", "phishing scam"],
                        "scores": [0.9, 0.1]}

        svc = MultilingualNLPService()
        svc._pipeline = FakePipe()
        res = svc.analyze(" benign hello ", "en")
        # Old buggy code would have returned 0.9 (scores[0]); fixed returns 0.1.
        self.assertAlmostEqual(res["nlp_score"], 0.1, places=3)
        self.assertEqual(res["nlp_risk_level"], "safe")


class TestRoutingMetadata(unittest.TestCase):
    def test_analyze_adds_language_route_fields(self):
        import nlp.nlp_service as ns
        fake_ml = {"nlp_score": 0.2, "nlp_risk_level": "safe",
                   "detected_language": "en", "suspicious_keywords": [], "model": "fake"}
        with patch.object(ns._en_service, "is_available", return_value=False), \
             patch.object(ns._ml_service, "analyze", return_value=dict(fake_ml)):
            res = ns.analyze_text_with_nlp("hello world, this is a test")
        for key in ("language", "language_confidence", "language_reliable", "language_route"):
            self.assertIn(key, res)
        self.assertTrue(res["language_route"].startswith("xlmr"))


if __name__ == "__main__":
    unittest.main()
