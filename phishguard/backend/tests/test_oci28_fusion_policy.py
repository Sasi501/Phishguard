"""OCI28 regression tests for the fusion-policy knobs.

Covers:
* env-gated policy resolution and backward-compatible defaults
* domain-age moderation consistency across fusion methods
* unvalidated-engine exclusion semantics
* validation_status / fusion_config transparency fields
* determinism of repeated scans under each policy
"""
import os
import unittest
from contextlib import ExitStack
from unittest.mock import AsyncMock, Mock, patch

from ensemble_module import fusion_engine


def _redirect(age_state="completed") -> dict:
    return {
        "original_url": "https://submitted.test/",
        "final_url": "https://final.test/",
        "redirect_chain": [{"url": "https://final.test/", "status_code": 200}],
        "num_redirects": 1, "loop_detected": False,
        "suspicious_redirects": False, "has_meta_refresh": False,
        "resolution_state": age_state, "errors": [],
    }


def _domain_result(domain_score=0.6, *, age_days=None, status="available"):
    res = {
        "status": status,
        "domain_score": domain_score,
        "domain_risk_level": "safe",
        "domain_signals": [],
        "metadata": {"age_days": age_days, "ssl_valid": True},
        "ti_status": {"status": "available", "url_scope": "final_url"},
        "ti_details": {"status": "available", "ti_hits": 0, "ti_sources": []},
        "redirect_analysis": _redirect(),
    }
    if status != "available":
        res["domain_score"] = None
        res["reason"] = "fixture"
    return res


def _restore_env(saved):
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


async def _scan(url="https://submitted.test/", *, text="verify account",
                image_bytes=b"png", ml_score=0.4, nlp_score=0.3,
                vision_score=0.3, domain_result=None, meta="REAL",
                env=None):
    if domain_result is None:
        domain_result = _domain_result(0.6)
    stack = ExitStack()
    # Isolate from ambient FUSION_* env vars, then apply test overrides.
    _saved = {v: os.environ.get(v) for v in
              ("FUSION_DOMAIN_AGE_MODERATION", "FUSION_META_LEARNER",
               "FUSION_UNVALIDATED_POLICY")}
    for v in _saved:
        os.environ.pop(v, None)
    stack.callback(_restore_env, _saved)
    if env:
        stack.enter_context(patch.dict(os.environ, env))
    stack.enter_context(patch.multiple(
        fusion_engine, ML_READY=True, NLP_READY=True,
        VISION_READY=True, DOMAIN_READY=True))
    stack.enter_context(patch(
        "detector.hitl_service.check_hitl_override",
        new=AsyncMock(return_value=None)))
    stack.enter_context(patch.object(
        fusion_engine, "predict_url",
        return_value={"ml_score": ml_score, "ml_risk_level": "safe"}))
    stack.enter_context(patch.object(
        fusion_engine, "analyze_domain", return_value=domain_result))
    stack.enter_context(patch.object(
        fusion_engine, "analyze_text_with_nlp",
        return_value={"nlp_score": nlp_score, "suspicious_keywords": []}))
    stack.enter_context(patch.object(
        fusion_engine, "analyze_image_with_vision",
        return_value={"vision_score": vision_score}))
    if meta != "REAL":
        stack.enter_context(patch.object(
            fusion_engine, "get_meta_learner", return_value=meta))
    try:
        return await fusion_engine.calculate_ensemble_score(
            url, text=text, image_bytes=image_bytes)
    finally:
        stack.close()


class FusionConfigTests(unittest.TestCase):
    def test_defaults(self):
        cfg = fusion_engine._fusion_config()
        self.assertEqual(cfg["domain_age_moderation"], "legacy")
        # DEP-01: synthetic-trained meta-learner is disabled by default.
        self.assertEqual(cfg["meta_learner"], "disabled")
        self.assertEqual(cfg["unvalidated_policy"], "include")

    def test_invalid_mode_falls_back_to_legacy(self):
        with patch.dict(os.environ, {"FUSION_DOMAIN_AGE_MODERATION": "bogus"}):
            self.assertEqual(
                fusion_engine._fusion_config()["domain_age_moderation"],
                "legacy")

    def test_response_exposes_fusion_config_and_validation_status(self):
        import asyncio
        res = asyncio.run(_scan(env={}))
        self.assertIn("fusion_config", res)
        self.assertEqual(res["fusion_config"]["domain_age_moderation"], "legacy")
        for key in ("url_ml", "nlp", "vision", "domain_intelligence"):
            self.assertIn("validation_status", res["engine_status"][key])


class DomainAgeModerationTests(unittest.IsolatedAsyncioTestCase):
    async def test_legacy_weighted_only_moderation_unchanged(self):
        """Default: old-domain ml suppression applies on weighted path."""
        res = await _scan(
            meta=None,
            ml_score=0.8,
            domain_result=_domain_result(0.6, age_days=2000))
        # ml moderated 0.8*0.05=0.04; weighted over all four engines.
        self.assertEqual(res["fusion_method"], "weighted_available_engines")
        self.assertLess(res["ensemble_score_percent"], 40.0)

    async def test_consistent_moderation_applies_before_meta(self):
        """consistent: meta-learner sees the moderated ml score too."""
        spy = Mock()
        spy.predict_proba.return_value = [[0.1, 0.9]]
        res = await _scan(
            meta=spy, ml_score=0.8,
            domain_result=_domain_result(0.6, age_days=2000),
            env={"FUSION_DOMAIN_AGE_MODERATION": "consistent",
                 "FUSION_META_LEARNER": "enabled"})
        vector = spy.predict_proba.call_args[0][0][0]
        # ml was moderated: 0.8 * 0.05 = 0.04
        self.assertAlmostEqual(vector[0], 0.04, places=6)
        self.assertEqual(res["fusion_method"], "meta_learner")

    async def test_off_disables_moderation(self):
        res = await _scan(
            meta=None, ml_score=0.8,
            domain_result=_domain_result(0.6, age_days=2000),
            env={"FUSION_DOMAIN_AGE_MODERATION": "off"})
        # unmoderated weighted: .8*.35+.3*.15+.3*.2+.6*.3 = .565
        self.assertAlmostEqual(res["ensemble_score_percent"], 56.5, places=1)

    async def test_legacy_meta_path_skips_moderation(self):
        """Documents the legacy inconsistency the 'consistent' mode fixes."""
        spy = Mock()
        spy.predict_proba.return_value = [[0.1, 0.9]]
        await _scan(meta=spy, ml_score=0.8,
                    domain_result=_domain_result(0.6, age_days=2000),
                    env={"FUSION_META_LEARNER": "enabled"})
        vector = spy.predict_proba.call_args[0][0][0]
        self.assertAlmostEqual(vector[0], 0.8, places=6)  # unmoderated


class UnvalidatedPolicyTests(unittest.IsolatedAsyncioTestCase):
    async def test_exclude_removes_nlp_vision_from_weighted(self):
        res = await _scan(
            meta=None, ml_score=0.4, nlp_score=0.9, vision_score=0.9,
            domain_result=_domain_result(0.6),
            env={"FUSION_UNVALIDATED_POLICY": "exclude_experimental"})
        # weighted over {ml, domain} only: (.4*.35+.6*.3)/.65 = .4923
        self.assertAlmostEqual(res["ensemble_score_percent"], 49.23, places=1)
        self.assertTrue(res["engine_status"]["nlp"]["excluded_from_fusion"])
        self.assertTrue(res["engine_status"]["vision"]["excluded_from_fusion"])
        self.assertNotIn("nlp", res["individual_scores_percent"])

    async def test_exclude_blocks_meta_zero_fill(self):
        """Excluded engines must not satisfy the >=3-measured gate."""
        spy = Mock()
        spy.predict_proba.return_value = [[0.1, 0.9]]
        res = await _scan(
            meta=spy, ml_score=0.4, nlp_score=0.9, vision_score=0.9,
            domain_result=_domain_result(0.6),
            env={"FUSION_UNVALIDATED_POLICY": "exclude_experimental"})
        spy.predict_proba.assert_not_called()
        self.assertEqual(res["fusion_method"], "weighted_available_engines")

    async def test_include_default_keeps_all_engines(self):
        res = await _scan(meta=None, ml_score=0.4, nlp_score=0.3,
                          vision_score=0.3, domain_result=_domain_result(0.6))
        for key in ("nlp", "vision"):
            self.assertNotIn("excluded_from_fusion",
                             res["engine_status"][key])


class DeterminismTests(unittest.IsolatedAsyncioTestCase):
    async def test_repeated_scans_identical_under_each_policy(self):
        for env in ({},
                    {"FUSION_DOMAIN_AGE_MODERATION": "consistent"},
                    {"FUSION_META_LEARNER": "disabled",
                     "FUSION_UNVALIDATED_POLICY": "exclude_experimental"}):
            a = await _scan(meta=None, ml_score=0.7,
                            domain_result=_domain_result(0.6, age_days=900),
                            env=env)
            b = await _scan(meta=None, ml_score=0.7,
                            domain_result=_domain_result(0.6, age_days=900),
                            env=env)
            self.assertEqual(a["ensemble_score_percent"],
                             b["ensemble_score_percent"])
            self.assertEqual(a["ensemble_risk_level"],
                             b["ensemble_risk_level"])


if __name__ == "__main__":
    unittest.main()
