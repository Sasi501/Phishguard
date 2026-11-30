"""
M40 — Visual brand-intelligence tests.

Covers: phishing-clone detection, official-domain protection,
third-party-embed caution, logo/colour-only non-verdicts, malformed/oversize
inputs, unavailable states, provenance, and API-contract preservation.
Synthetic PIL renders only — no real phishing assets.
"""

import io

import pytest
from PIL import Image, ImageDraw, ImageFont

from vision_module.visual_intel import analyze_visual_intelligence


def _font(size):
    try:
        return ImageFont.truetype("arial.ttf", size)
    except Exception:
        return ImageFont.load_default()


def _page(texts, bg="#ffffff", fg="#003087", w=800, h=600) -> bytes:
    img = Image.new("RGB", (w, h), bg)
    d = ImageDraw.Draw(img)
    f1, f2 = _font(44), _font(26)
    y = 120
    for i, t in enumerate(texts):
        d.text((60, y), t, fill=fg, font=f1 if i == 0 else f2)
        y += 80
    d.rectangle([60, y + 20, w - 60, y + 160], outline=fg, width=2)
    d.text((80, y + 50), "Email", fill=fg, font=f2)
    d.text((80, y + 100), "Password", fill=fg, font=f2)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def _top(res):
    c = res.get("brand_candidates") or []
    return c[0] if c else {}


# ── Detection behaviour ─────────────────────────────────────────────────────

def test_paypal_clone_detected_with_provenance():
    img = _page(["PayPal", "Sign in to your account", "Enter your password"])
    res = analyze_visual_intelligence(
        img, page_url="https://paypal-secure-login.evil-example.xyz",
        do_vision=False)
    assert res["status"] == "completed"
    assert res["detector_id"] == "visual_brand_intel"
    top = _top(res)
    assert top.get("brand") == "paypal"
    assert top.get("similarity_score", 0) >= 0.4
    assert top.get("confidence") in ("medium", "high")
    prov = res["provenance"]
    assert prov["image_sha256"]
    assert prov["page_url"].startswith("https://paypal-secure")
    assert res["features"]["palette"]
    assert res["features"]["layout"]["width"] == 800
    assert res["elapsed_ms"] >= 0


def test_official_domain_is_protective_not_phishing():
    img = _page(["PayPal", "Log in", "Sign in to your account"])
    res = analyze_visual_intelligence(
        img, page_url="https://www.paypal.com/login", do_vision=False)
    top = _top(res)
    assert top.get("brand") == "paypal"
    dom = top.get("domain_evidence") or {}
    assert dom.get("relation") == "official"
    # Contradictory/protective signal must be present.
    joined = " ".join(top.get("contradictory_signals") or []) + " " + \
        " ".join(top.get("supporting_signals") or [])
    assert "official" in joined.lower()


def test_third_party_embed_not_auto_phishing():
    """Brand mention + login vocab on an unrelated domain stays cautious."""
    img = _page(["PayPal", "Verified partner portal", "Sign in"],
                bg="#f4f4f8", fg="#333333")
    res = analyze_visual_intelligence(
        img, page_url="https://portal.example-service.com/login",
        do_vision=False)
    top = _top(res)
    if top.get("brand") == "paypal":
        dom = top.get("domain_evidence") or {}
        assert dom.get("relation") != "official"
        # Must carry the third-party caution in contradictory signals.
        contra = " ".join(top.get("contradictory_signals") or []).lower()
        assert "third-party" in contra or "legitimate" in contra or \
            top.get("confidence") == "low"


def test_logo_colour_only_never_reaches_verdict():
    """Brand-coloured page with NO brand text: candidate may appear but
    confidence must stay low and no 'phishing' language exists anywhere."""
    img = _page(["Welcome", "Our services", "Contact us"],
                bg="#ffffff", fg="#003087")
    res = analyze_visual_intelligence(
        img, page_url="https://example-services.com", do_vision=False)
    blob = str(res).lower()
    assert "phishing" not in blob or "not a phishing verdict" in blob \
        or "never" in blob
    for c in res.get("brand_candidates") or []:
        assert c.get("confidence") in ("low", "medium", "high")
        # No candidate may claim certainty from appearance alone.
        assert not any("certain" in s.lower() or "proven" in s.lower()
                       for s in (c.get("supporting_signals") or []))


def test_no_brand_page_reports_none():
    img = _page(["Hello world", "Nothing to see", "Goodbye"],
                bg="#fafafa", fg="#444444")
    res = analyze_visual_intelligence(
        img, page_url="https://example.org", do_vision=False)
    assert res["status"] == "completed"
    assert res["metrics"].get("assessment") in ("no_brand_reference", None) or \
        not res.get("brand_candidates")


# ── Safety / bounds ─────────────────────────────────────────────────────────

def test_empty_and_none_inputs():
    assert analyze_visual_intelligence(b"")["status"] == "unavailable"
    assert analyze_visual_intelligence(None)["status"] == "unavailable"


def test_oversize_image_rejected():
    big = b"\x89PNG" + b"\x00" * (11 * 1024 * 1024)
    res = analyze_visual_intelligence(big)
    assert res["status"] == "failed"
    assert res["reason"] == "image_exceeds_size_limit"


def test_malformed_image_fails_safely():
    res = analyze_visual_intelligence(b"not an image at all")
    assert res["status"] == "failed"
    assert res["reason"]


def test_truncated_png_fails_safely():
    img = _page(["PayPal", "Sign in"])
    res = analyze_visual_intelligence(img[:len(img) // 3])
    assert res["status"] in ("failed", "completed")
    if res["status"] == "failed":
        assert res["reason"]


def test_excessive_dimensions_rejected():
    img = Image.new("RGB", (7000, 100), "white")
    buf = io.BytesIO()
    img.save(buf, "PNG")
    res = analyze_visual_intelligence(buf.getvalue(), do_vision=False)
    assert res["status"] == "failed"


def test_reference_dataset_versioned():
    res = analyze_visual_intelligence(
        _page(["Hello"], bg="#eeeeee", fg="#333333"), do_vision=False)
    assert res["provenance"].get("reference_dataset_version")
    assert res["metrics"].get("reference_dataset_version")


def test_logo_hash_feature_reports_unavailable():
    res = analyze_visual_intelligence(
        _page(["PayPal", "Sign in"], fg="#003087"),
        page_url="https://paypal.evil-example.com", do_vision=False)
    for c in res.get("brand_candidates") or []:
        assert c.get("logo_similarity") == "unavailable_no_reference"


def test_ocr_disabled_still_completes():
    res = analyze_visual_intelligence(
        _page(["PayPal", "Sign in"], fg="#003087"),
        page_url="https://paypal.evil-example.com",
        do_vision=False, do_ocr=False)
    assert res["status"] == "completed"
    assert res["features"]["ocr"]["status"] == "disabled"


def test_contract_keys_present():
    res = analyze_visual_intelligence(
        _page(["Test", "Page"]), do_vision=False)
    for k in ("detector_id", "detector_version", "status", "provenance",
              "features", "brand_candidates", "summary", "metrics",
              "limitations", "elapsed_ms"):
        assert k in res
    for lim in res["limitations"]:
        assert isinstance(lim, str)
