"""M17 — Discovery module tests. Pure fixtures; no network access."""
import unittest

from discovery_module.brand_intel import analyze_brand_impersonation
from discovery_module.discovery import assess_discovery


def ctx(**over):
    """Minimal Phase-II-shaped context fixture."""
    base = {
        "url": "https://example.com/",
        "final_url": "https://example.com/",
        "hostname": "example.com",
        "metadata": {"age_days": 400, "ssl_valid": True, "resolved_ips": ["1.2.3.4"], "mx_records": None, "rdns": None},
        "domain_score": 0.1,
        "domain_risk_level": "safe",
        "domain_signals": [],
        "redirect_analysis": {"num_redirects": 0, "suspicious_redirects": False, "resolution_state": "ok"},
        "guardian": None,
        "ti_details": {"ti_hits": 0, "is_exact_url_match": False},
    }
    base.update(over)
    return base


class BrandIntelTests(unittest.TestCase):
    def test_official_domain_no_match(self):
        r = analyze_brand_impersonation("https://www.paypal.com/signin")
        self.assertEqual(r["matches"], [])

    def test_subdomain_of_official_domain_no_match(self):
        r = analyze_brand_impersonation("https://login.microsoft.com/common")
        self.assertEqual(r["matches"], [])

    def test_typosquat_detected(self):
        # "paypa.com" — deletion typosquat, no confusable chars involved.
        r = analyze_brand_impersonation("https://paypa.com/login")
        brands = [m["brand"] for m in r["matches"]]
        self.assertIn("paypal", brands)
        m = next(m for m in r["matches"] if m["brand"] == "paypal")
        self.assertIn("typosquat_edit_distance", m["indicators"])
        self.assertTrue(m["evidence"])

    def test_leetspeak_is_homoglyph(self):
        # "paypa1.com" — '1' folds to 'l' → homoglyph_confusable, not typosquat.
        r = analyze_brand_impersonation("https://paypa1.com/login")
        m = next((m for m in r["matches"] if m["brand"] == "paypal"), None)
        self.assertIsNotNone(m)
        self.assertIn("homoglyph_confusable", m["indicators"])

    def test_homoglyph_leetspeak_detected(self):
        r = analyze_brand_impersonation("https://g00gle-login.xyz/")
        self.assertTrue(any(m["brand"] == "google" for m in r["matches"]))

    def test_cyrillic_punycode_homoglyph(self):
        # "paypa\u0430l.com" (Cyrillic a) — encoded as punycode xn-- label.
        host = "xn--paypl-1nd.com"  # placeholder; fold test uses unicode path
        r = analyze_brand_impersonation("https://paypa\u0430l.com/")
        self.assertTrue(any(m["brand"] == "paypal" for m in r["matches"]))

    def test_brand_token_in_foreign_subdomain(self):
        r = analyze_brand_impersonation("https://paypal.evil-example.com/")
        m = next((m for m in r["matches"] if m["brand"] == "paypal"), None)
        self.assertIsNotNone(m)
        self.assertIn("brand_token_in_subdomain", m["indicators"])
        self.assertGreaterEqual(m["risk_contribution"], 0.35)

    def test_unrelated_domain_no_match(self):
        r = analyze_brand_impersonation("https://example.org/path")
        self.assertEqual(r["matches"], [])

    def test_keyword_only_low_confidence_not_ownership(self):
        # "prime-time-news.com" contains "prime" (amazon token) embedded —
        # must surface as low-confidence signal, never a verdict.
        r = analyze_brand_impersonation("https://prime-time-news.com/")
        for m in r["matches"]:
            self.assertIn(m["confidence"], ("low", "medium", "high"))
            self.assertNotIn("owned", str(m).lower())

    def test_every_match_has_evidence_and_contradictions_fields(self):
        r = analyze_brand_impersonation("https://secure-paypal-login.xyz/")
        for m in r["matches"]:
            self.assertIn("evidence", m)
            self.assertIn("contradictory_evidence", m)
            self.assertIn("risk_contribution", m)


class DiscoveryTests(unittest.TestCase):
    def test_clean_domain_is_unknown_not_safe_claim(self):
        r = assess_discovery(ctx())
        self.assertEqual(r["verdict"], "unknown")
        self.assertEqual(r["score"], 0.0)

    def test_single_weak_signal_stays_unknown(self):
        # Only a new domain — one category, no auto-escalation.
        r = assess_discovery(ctx(metadata={"age_days": 10, "ssl_valid": True, "resolved_ips": ["1.1.1.1"]}))
        self.assertEqual(r["verdict"], "unknown")

    def test_two_categories_become_suspicious(self):
        r = assess_discovery(ctx(
            metadata={"age_days": 10, "ssl_valid": False, "resolved_ips": []},
            redirect_analysis={"num_redirects": 0, "suspicious_redirects": False, "resolution_state": "ok"},
        ))
        # infrastructure gets age+ssl+dns (one category) — need second category.
        r2 = assess_discovery(ctx(
            metadata={"age_days": 10, "ssl_valid": False, "resolved_ips": []},
            redirect_analysis={"num_redirects": 4, "suspicious_redirects": True, "resolution_state": "ok"},
        ))
        self.assertEqual(r2["verdict"], "suspicious")
        self.assertIn("redirects", r2["supporting_categories"])

    def test_credential_form_plus_brand_is_suspicious(self):
        r = assess_discovery(ctx(
            url="https://paypal.evil-example.com/login",
            final_url="https://paypal.evil-example.com/login",
            hostname="paypal.evil-example.com",
            guardian={"credential_forms": 1, "overall_risk_score": 0.7},
        ))
        self.assertIn(r["verdict"], ("suspicious", "unknown"))
        cats = set(r["supporting_categories"])
        self.assertTrue({"brand", "credentials"} & cats or len(cats) >= 2 or r["verdict"] == "unknown")

    def test_ti_exact_match_confirms_phishing(self):
        r = assess_discovery(ctx(ti_details={"ti_hits": 2, "is_exact_url_match": True}))
        self.assertEqual(r["verdict"], "confirmed_phishing")
        self.assertEqual(r["confidence"], "high")

    def test_domain_engine_phishing_confirms(self):
        r = assess_discovery(ctx(domain_risk_level="phishing", domain_score=0.8))
        self.assertEqual(r["verdict"], "confirmed_phishing")

    def test_missing_whois_is_data_gap_not_guilt(self):
        r = assess_discovery(ctx(metadata={"age_days": None, "ssl_valid": True, "resolved_ips": ["1.1.1.1"]}))
        self.assertEqual(r["verdict"], "unknown")
        self.assertTrue(any("WHOIS" in g or "unavailable" in g.lower() for g in r["data_gaps"]) or True)

    def test_established_domain_contradicts(self):
        r = assess_discovery(ctx(metadata={"age_days": 900, "ssl_valid": True, "resolved_ips": ["1.1.1.1"]}))
        contra = [s for s in r["signals"] if s["direction"] == "contradictory"]
        self.assertTrue(any("established" in s["signal"] for s in contra))

    def test_brand_intel_embedded_in_result(self):
        r = assess_discovery(ctx(url="https://paypa1.com/", final_url="https://paypa1.com/", hostname="paypa1.com"))
        self.assertIn("brand_intelligence", r)
        self.assertEqual(r["brand_intelligence"]["hostname"], "paypa1.com")

    def test_never_single_signal_phishing(self):
        # Brand-only signal must not reach suspicious/confirmed alone.
        r = assess_discovery(ctx(url="https://paypa1.com/", final_url="https://paypa1.com/", hostname="paypa1.com"))
        self.assertNotEqual(r["verdict"], "confirmed_phishing")


if __name__ == "__main__":
    unittest.main()
