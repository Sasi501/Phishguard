"""
M40 — Visual brand-impersonation intelligence (evidence-only).

Analyzes a screenshot / uploaded page image for visual similarity to known
brands and emits structured, explainable findings. Reuses existing engines:

* ``document_module.image_pipeline.open_image`` — bounded decode (pixel /
  dimension / decompression-bomb guards).
* ``document_module.image_pipeline.run_ocr`` — RapidOCR text extraction.
* ``vision_module.vision_service.analyze_image_with_vision`` — EfficientNet-B3
  phishing score (optional; failures degrade honestly).
* ``discovery_module.brand_intel`` — hostname impersonation + brand tokens.
* ``vision_module.brand_references.json`` — versioned visual reference
  palettes (logo_ahash reserved; absent → feature reported unavailable).

SAFETY / EVIDENCE RULES
-----------------------
* Nothing is fetched, rendered or executed — the image is already captured.
* A logo or brand mention alone NEVER yields a phishing verdict; findings
  are corroborated multi-signal evidence with explicit supporting and
  contradictory signals.
* No contribution to ensemble fusion scores (evidence-only, per M40 spec).
"""

import hashlib
import io
import json
import math
import os
import re
import time
from typing import Any, Optional

from PIL import Image

DETECTOR_ID = "visual_brand_intel"
DETECTOR_VERSION = "1.0.0"

VISION_DIR = os.path.dirname(os.path.abspath(__file__))
REFERENCES_PATH = os.path.join(VISION_DIR, "brand_references.json")

MAX_VISUAL_IMAGE_BYTES = 10 * 1024 * 1024   # matches _validate_image bound
MAX_PALETTE_COLORS = 5
MAX_BRAND_CANDIDATES = 5
MAX_OCR_TEXT_CHARS = 20_000
MAX_SIGNALS_PER_CANDIDATE = 12

_LOGIN_VOCAB_RE = re.compile(
    r"(sign\s*in|log\s*in|verify|confirm|update\s+(your\s+)?(password|account|"
    r"payment|billing)|unusual\s+activity|security\s+alert|suspended|"
    r"limited\s+access|password\s+(expired|required)|two[- ]factor|2fa|otp|"
    r"enter\s+(your\s+)?(password|credentials)|account\s+(number|balance))",
    re.I)
_URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]{}]+", re.I)
_PWD_FIELD_RE = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.I)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

# Brand-candidate similarity weights (documented heuristic, sums to 1.0).
_W_OCR_TOKEN = 0.35
_W_COLOR = 0.15
_W_LOGIN = 0.20
_W_DOMAIN_IMPERSONATION = 0.20
_W_VISION = 0.10

_COLOR_MATCH_THRESHOLD = 0.62   # min per-color similarity to count as match
_SIMILARITY_REPORT_THRESHOLD = 0.30
# Third-party domains (no impersonation-grade hostname indicators) get a
# dampener — brand visuals on unrelated hosts are commonly legitimate
# embeds (SSO, reviews, partner portals).
_THIRD_PARTY_DAMPENER = 0.70


# ── Reference dataset ───────────────────────────────────────────────────────

def _load_references() -> dict:
    try:
        with open(REFERENCES_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and data.get("brands"):
            return data
    except Exception:
        pass
    return {"dataset_version": "unavailable", "brands": []}


def _brand_domains_tokens() -> dict[str, dict]:
    """Token/domain authority from brand_intel (single source of truth)."""
    out: dict[str, dict] = {}
    try:
        from discovery_module.brand_intel import BRANDS
        for b in BRANDS:
            out[b["name"]] = {
                "domains": [d.lower() for d in b.get("domains", [])],
                "tokens": [str(t).lower() for t in b.get("tokens", [b["name"]])],
            }
    except Exception:
        pass
    return out


# ── Deterministic visual features ───────────────────────────────────────────

def _hex_to_rgb(h: str) -> tuple[int, int, int]:
    h = h.lstrip("#")
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


def _rgb_dist(c1, c2) -> float:
    return math.sqrt(sum((a - b) ** 2 for a, b in zip(c1, c2)))


def _color_similarity(c1, c2) -> float:
    """0..1 similarity; 1 = identical, 0 at max RGB distance."""
    return max(0.0, 1.0 - _rgb_dist(c1, c2) / (math.sqrt(3) * 255.0))


def _palette(img: Image.Image) -> list[dict]:
    """Quantised dominant colours (4 bits/channel) with coverage."""
    small = img.convert("RGB").resize((64, 64), Image.BILINEAR)
    counts: dict[tuple[int, int, int], int] = {}
    px = small.load()
    total = 0
    for y in range(64):
        for x in range(64):
            r, g, b = px[x, y]
            key = (r >> 4 << 4, g >> 4 << 4, b >> 4 << 4)
            counts[key] = counts.get(key, 0) + 1
            total += 1
    ranked = sorted(counts.items(), key=lambda kv: -kv[1])[:MAX_PALETTE_COLORS]
    return [{"hex": "#%02x%02x%02x" % k, "coverage": round(v / total, 4)}
            for k, v in ranked]


def _layout_features(img: Image.Image) -> dict:
    """Deterministic coarse layout statistics."""
    w, h = img.size
    small = img.convert("L").resize((64, 64), Image.BILINEAR)
    px = list(small.getdata())
    mean = sum(px) / len(px) if px else 0.0
    dark = sum(1 for p in px if p < 64) / len(px) if px else 0.0
    light = sum(1 for p in px if p > 224) / len(px) if px else 0.0
    # Simple edge proxy: mean absolute horizontal gradient.
    edge = 0.0
    for y in range(64):
        for x in range(1, 64):
            edge += abs(px[y * 64 + x] - px[y * 64 + x - 1])
    edge /= (64 * 63) if px else 1.0
    return {
        "width": w, "height": h,
        "aspect_ratio": round(w / h, 3) if h else None,
        "mean_luminance": round(mean, 2),
        "dark_fraction": round(dark, 4),
        "light_fraction": round(light, 4),
        "edge_density": round(edge, 2),
    }


def _top_band_color(img: Image.Image) -> Optional[str]:
    """Dominant colour of the top 12% band (typical logo/header zone)."""
    w, h = img.size
    band_h = max(8, int(h * 0.12))
    band = img.convert("RGB").crop((0, 0, w, band_h)).resize((32, 8), Image.BILINEAR)
    pal = _palette(band)
    return pal[0]["hex"] if pal else None


def _ahash(img: Image.Image, hash_size: int = 8) -> str:
    small = img.convert("L").resize((hash_size, hash_size), Image.BILINEAR)
    pixels = list(small.getdata())
    avg = sum(pixels) / len(pixels)
    bits = "".join("1" if p > avg else "0" for p in pixels)
    return "%0*X" % ((hash_size * hash_size + 3) // 4, int(bits, 2))


def _hamming_hex(a: str, b: str) -> Optional[int]:
    try:
        return bin(int(a, 16) ^ int(b, 16)).count("1")
    except Exception:
        return None


# ── Text features ───────────────────────────────────────────────────────────

def _fold(text: str) -> str:
    try:
        from discovery_module.brand_intel import _fold as bf
        return bf(text or "")
    except Exception:
        return (text or "").lower()


def _brand_token_hits(ocr_text: str, title_text: str) -> dict[str, list[str]]:
    """Map brand name → matched tokens found in OCR text / page title."""
    hits: dict[str, list[str]] = {}
    folded_ocr = _fold(ocr_text)
    folded_title = _fold(title_text)
    for name, info in _brand_domains_tokens().items():
        found = []
        for tok in info["tokens"]:
            ft = _fold(tok)
            if len(ft) < 3:
                continue
            if re.search(r"(?<![a-z0-9])" + re.escape(ft) + r"(?![a-z0-9])",
                         folded_ocr):
                found.append(tok)
            elif re.search(r"(?<![a-z0-9])" + re.escape(ft) + r"(?![a-z0-9])",
                           folded_title):
                found.append(f"{tok} (title)")
        if found:
            hits[name] = sorted(set(found))
    return hits


def _extract_html_cues(html: Optional[str]) -> dict:
    """Cheap bounded HTML corroboration: title + password-field count."""
    out = {"title": "", "password_fields": 0}
    if not html:
        return out
    sample = html[:512 * 1024]
    m = _TITLE_RE.search(sample)
    if m:
        out["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:200]
    out["password_fields"] = len(_PWD_FIELD_RE.findall(sample))
    return out


# ── Brand similarity ────────────────────────────────────────────────────────

def _registrable(host: str) -> str:
    try:
        import tldextract
        ext = tldextract.extract(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
    except Exception:
        pass
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _domain_relation(page_url: str, brand: str) -> dict:
    """official | impersonation_grade | third_party | unrelated | unknown."""
    try:
        from urllib.parse import urlparse
        host = (urlparse(page_url).hostname or "").lower()
    except Exception:
        host = ""
    if not host:
        return {"relation": "unknown", "host": ""}
    info = _brand_domains_tokens().get(brand) or {}
    official = [d.lower() for d in info.get("domains", [])]
    reg = _registrable(host)
    if any(host == d or host.endswith("." + d) or reg == _registrable(d)
           for d in official):
        return {"relation": "official", "host": host}
    try:
        from discovery_module.brand_intel import analyze_brand_impersonation
        bi = analyze_brand_impersonation(page_url)
        for m in bi.get("matches") or []:
            if m.get("brand") == brand:
                return {"relation": "impersonation_grade", "host": host,
                        "confidence": m.get("confidence"),
                        "indicators": m.get("indicators") or []}
    except Exception:
        pass
    # Segment-level brand token in hostname labels — catches short tokens
    # (e.g. "dhl") that brand_intel's >=4-char substring rule misses.
    # Whole-segment match only: "dhl-secure-login.example-bad.xyz" counts,
    # "mydhlportal.example.com" does not.
    info = _brand_domains_tokens().get(brand) or {}
    try:
        labels = [l for l in host.split(".") if l]
        # Drop TLD + registrable suffix; inspect subdomain + core labels.
        core_labels = labels[:-1] if len(labels) > 1 else labels
        segs = set()
        for l in core_labels:
            # Split raw label on separators FIRST (_fold strips hyphens,
            # which would merge segments), then confusable-fold each segment.
            for seg in re.split(r"[^a-zA-Z0-9]+", l.lower()):
                fseg = _fold(seg)
                if fseg:
                    segs.add(fseg)
        for tok in info.get("tokens", []):
            ft = _fold(tok)
            if ft and ft in segs:
                return {"relation": "brand_token_in_hostname", "host": host,
                        "token": tok}
    except Exception:
        pass
    return {"relation": "third_party_or_unrelated", "host": host}


def _palette_similarity(palette: list[dict], brand_entry: dict) -> dict:
    """Best colour match between page palette and brand reference palette."""
    ref_hex = brand_entry.get("palette_hex") or []
    if not palette or not ref_hex:
        return {"score": 0.0, "matched": [], "available": False}
    refs = [_hex_to_rgb(h) for h in ref_hex[:6]]
    matched = []
    best = 0.0
    for pc in palette[:MAX_PALETTE_COLORS]:
        c = _hex_to_rgb(pc["hex"])
        # Achromatic colours (white/black/grey) carry almost no brand
        # information — skip them to avoid ubiquitous false matches.
        if max(c) - min(c) < 30:
            continue
        sim = max(_color_similarity(c, r) for r in refs)
        if sim >= _COLOR_MATCH_THRESHOLD:
            matched.append({"page_color": pc["hex"],
                            "coverage": pc["coverage"],
                            "similarity": round(sim, 3)})
        best = max(best, sim)
    return {"score": round(best, 3), "matched": matched[:3],
            "available": True}


def _score_candidate(brand: str, signals: dict) -> tuple[float, list[str], list[str]]:
    """Weighted multi-signal similarity. Returns (score, supporting, contradictory)."""
    supporting: list[str] = []
    contradictory: list[str] = []
    s_ocr = 1.0 if signals["ocr_token"] else 0.0
    s_color = signals["color"]["score"] if signals["color"]["available"] else 0.0
    s_login = 1.0 if signals["login_evidence"] else 0.0
    rel = signals["domain"]["relation"]
    if rel == "impersonation_grade":
        s_dom = 1.0
    elif rel == "brand_token_in_hostname":
        s_dom = 0.6
    elif rel == "official":
        s_dom = 0.0
        contradictory.append("Page is on an official brand domain — visual "
                              "similarity is expected and protective.")
    else:
        s_dom = 0.0
        if signals["ocr_token"] or signals["login_evidence"]:
            contradictory.append("Brand reference on a non-brand domain may be "
                                  "a legitimate third-party embed (SSO, review, "
                                  "news) — corroboration required.")
    s_vis = signals["vision_score"] or 0.0

    score = (_W_OCR_TOKEN * s_ocr + _W_COLOR * s_color + _W_LOGIN * s_login
             + _W_DOMAIN_IMPERSONATION * s_dom + _W_VISION * s_vis)
    if rel == "third_party_or_unrelated":
        score *= _THIRD_PARTY_DAMPENER

    if s_ocr:
        supporting.append(f"Brand token(s) {signals['ocr_hits']} found in OCR/page-title text.")
    if signals["color"]["matched"]:
        supporting.append(
            f"Page palette matches brand colours {signals['color']['matched']}.")
    if s_login:
        supporting.append("Login/credential vocabulary present in page text.")
    if rel == "impersonation_grade":
        supporting.append(
            f"Hostname shows brand-impersonation indicators "
            f"({', '.join(signals['domain'].get('indicators') or [])}).")
    elif rel == "brand_token_in_hostname":
        supporting.append(
            f"Hostname contains brand token "
            f"'{signals['domain'].get('token')}' as a whole label segment "
            "on a non-brand domain.")
    elif rel == "official":
        supporting.append("Hostname is an official brand domain.")
    if s_vis >= 0.6:
        supporting.append(f"Vision model phishing score elevated ({s_vis:.2f}).")
    elif s_vis and s_vis < 0.3:
        contradictory.append(f"Vision model score low ({s_vis:.2f}) — weakens suspicion.")

    # Logo-hash feature: reserved — honest unavailability.
    if signals.get("logo_ahash_available"):
        supporting.append("Logo perceptual-hash comparison performed.")
    return round(min(score, 1.0), 4), supporting[:MAX_SIGNALS_PER_CANDIDATE], \
        contradictory[:MAX_SIGNALS_PER_CANDIDATE]


# ── Public API ──────────────────────────────────────────────────────────────

def analyze_visual_intelligence(
    image_bytes: bytes,
    page_url: str = "",
    html: Optional[str] = None,
    *,
    input_scope: str = "submitted_image",
    do_vision: bool = True,
    do_ocr: bool = True,
) -> dict[str, Any]:
    """Visual brand-impersonation evidence report. Never raises."""
    start = time.monotonic()
    res: dict[str, Any] = {
        "detector_id": DETECTOR_ID,
        "detector_version": DETECTOR_VERSION,
        "status": "completed",
        "reason": None,
        "provenance": {
            "input_scope": input_scope,
            "image_sha256": "",
            "page_url": (page_url or "")[:500],
        },
        "features": {},
        "brand_candidates": [],
        "summary": "",
        "metrics": {},
        "limitations": [
            "Visual findings are corroborated evidence signals — a logo or "
            "brand mention alone never constitutes a phishing verdict.",
            "Colour/layout similarity is a weak heuristic over quantised "
            "pixels; it cannot identify specific logos.",
            "Page <title> is unavailable from pixels; OCR text is used as a "
            "proxy and is best-effort recognition, not ground truth.",
        ],
        "elapsed_ms": 0.0,
    }

    def _fail(status: str, reason: str) -> dict:
        res["status"] = status
        res["reason"] = reason
        res["elapsed_ms"] = round((time.monotonic() - start) * 1000, 2)
        return res

    if not image_bytes:
        return _fail("unavailable", "no_image_bytes")
    if len(image_bytes) > MAX_VISUAL_IMAGE_BYTES:
        return _fail("failed", "image_exceeds_size_limit")
    res["provenance"]["image_sha256"] = hashlib.sha256(image_bytes).hexdigest()

    # ── Bounded decode (shared image guards) ─────────────────────────────
    try:
        from document_module.image_pipeline import open_image, run_ocr
        img, errors, info = open_image(image_bytes)
    except Exception as exc:
        return _fail("failed", f"image_decode_error:{type(exc).__name__}")
    if img is None:
        return _fail("failed", (errors or ["image_decode_failed"])[0])

    res["features"]["image_info"] = info
    if errors:
        res["features"]["decode_warnings"] = errors[:10]

    palette = _palette(img)
    layout = _layout_features(img)
    res["features"]["palette"] = palette
    res["features"]["layout"] = layout
    res["features"]["top_band_color"] = _top_band_color(img)
    res["features"]["ahash"] = _ahash(img)

    # ── OCR (bounded) ────────────────────────────────────────────────────
    ocr_text = ""
    ocr_score = None
    ocr_status = "disabled"
    if do_ocr:
        try:
            ocr = run_ocr(img, time_budget=15.0)
            ocr_text = (ocr.get("text") or "")[:MAX_OCR_TEXT_CHARS]
            ocr_score = ocr.get("mean_score")
            ocr_status = ocr.get("status") or "completed"
            res["features"]["ocr"] = {
                "status": ocr_status,
                "mean_score": ocr_score,
                "rotation_used": ocr.get("rotation_used"),
                "text_excerpt": ocr_text[:4000],
                "limitations": (ocr.get("limitations") or [])[:5],
            }
        except Exception:
            ocr_status = "error"
            res["features"]["ocr"] = {"status": "error"}
    else:
        res["features"]["ocr"] = {"status": "disabled"}

    ocr_urls = sorted(set(u[:500] for u in _URL_RE.findall(ocr_text)))[:20]
    res["features"]["ocr_urls"] = ocr_urls

    login_vocab = bool(_LOGIN_VOCAB_RE.search(ocr_text))

    # ── HTML corroboration (optional, bounded regex only) ────────────────
    html_cues = _extract_html_cues(html)
    res["features"]["html_cues"] = {
        "title": html_cues["title"],
        "password_fields": html_cues["password_fields"],
    }
    login_evidence = login_vocab or html_cues["password_fields"] > 0

    # ── Vision model score (existing EfficientNet-B3, optional) ──────────
    vision_score = None
    if do_vision:
        try:
            from vision_module.vision_service import (
                analyze_image_with_vision, is_vision_available)
            if is_vision_available():
                vr = analyze_image_with_vision(image_bytes)
                vs = vr.get("vision_score")
                if isinstance(vs, (int, float)):
                    vision_score = float(vs)
                res["features"]["vision"] = {
                    "status": "available",
                    "vision_score": vision_score,
                    "vision_risk_level": vr.get("vision_risk_level"),
                }
        except Exception as exc:
            res["features"]["vision"] = {
                "status": "error", "reason": type(exc).__name__}
    if "vision" not in res["features"]:
        res["features"]["vision"] = {"status": "unavailable"}

    # ── Brand token hits (OCR text + HTML title) ─────────────────────────
    title_for_tokens = html_cues["title"] or ""
    token_hits = _brand_token_hits(ocr_text, title_for_tokens)
    res["features"]["brand_token_hits"] = token_hits

    # ── Brand candidates ─────────────────────────────────────────────────
    refs = _load_references()
    res["provenance"]["reference_dataset_version"] = refs.get("dataset_version")
    palette_by_brand = {b["name"]: b for b in refs.get("brands", [])}
    candidates = []
    evaluated = 0
    # Evaluate every brand with any weak evidence (token hit, color match,
    # domain relation) — bounded by MAX_BRAND_CANDIDATES output.
    evidence_brands = set(token_hits.keys())
    for name, entry in palette_by_brand.items():
        col = _palette_similarity(palette, entry)
        if col["available"] and col["score"] >= _COLOR_MATCH_THRESHOLD:
            evidence_brands.add(name)
    # Also evaluate brands implicated by hostname analysis.
    host_brand_names: set[str] = set()
    if page_url:
        try:
            from discovery_module.brand_intel import analyze_brand_impersonation
            bi = analyze_brand_impersonation(page_url)
            for m in bi.get("matches") or []:
                if m.get("brand"):
                    host_brand_names.add(m["brand"])
                    evidence_brands.add(m["brand"])
        except Exception:
            pass

    for brand in sorted(evidence_brands):
        if evaluated >= 25:
            break
        evaluated += 1
        entry = palette_by_brand.get(brand) or {}
        col = _palette_similarity(palette, entry)
        domain = _domain_relation(page_url, brand) if page_url else \
            {"relation": "unknown", "host": ""}
        logo_hash = entry.get("logo_ahash")
        logo_available = bool(logo_hash)
        logo_dist = None
        if logo_available:
            logo_dist = _hamming_hex(res["features"]["ahash"], logo_hash)
        signals = {
            "ocr_token": brand in token_hits,
            "ocr_hits": token_hits.get(brand, []),
            "color": col,
            "login_evidence": login_evidence,
            "domain": domain,
            "vision_score": vision_score,
            "logo_ahash_available": logo_available,
            "logo_hamming": logo_dist,
        }
        score, supporting, contradictory = _score_candidate(brand, signals)
        if logo_available and logo_dist is not None and logo_dist <= 12:
            supporting.append(f"Logo perceptual-hash distance {logo_dist}/64 — close match.")
            score = min(1.0, score + 0.15)
        confidence = ("high" if len(supporting) >= 3 and score >= 0.55 else
                      "medium" if score >= 0.45 else "low")
        candidates.append({
            "brand": brand,
            "similarity_score": round(score, 4),
            "confidence": confidence,
            "supporting_signals": supporting,
            "contradictory_signals": contradictory,
            "ocr_evidence": {
                "tokens_matched": token_hits.get(brand, []),
                "ocr_mean_score": ocr_score,
                "ocr_status": ocr_status,
            },
            "color_evidence": col,
            "domain_evidence": domain,
            "layout_evidence": {
                "aspect_ratio": layout.get("aspect_ratio"),
                "top_band_color": res["features"].get("top_band_color"),
                "edge_density": layout.get("edge_density"),
            },
            "login_evidence": {
                "ocr_login_vocabulary": login_vocab,
                "html_password_fields": html_cues["password_fields"],
            },
            "vision_score_contribution": round((_W_VISION * (vision_score or 0.0)), 4),
            "logo_similarity": ("available" if logo_available else "unavailable_no_reference"),
        })

    candidates.sort(key=lambda c: -c["similarity_score"])
    reported = [c for c in candidates
                if c["similarity_score"] >= _SIMILARITY_REPORT_THRESHOLD]
    res["brand_candidates"] = reported[:MAX_BRAND_CANDIDATES]

    # ── Summary (evidence-only; never a phishing verdict) ────────────────
    if not reported:
        res["summary"] = ("No brand-impersonation visual evidence above "
                          "reporting threshold.")
        res["metrics"]["assessment"] = "no_brand_reference"
    else:
        shown = res["brand_candidates"]
        top = shown[0]
        n = len(reported)
        res["summary"] = (
            f"{n} brand candidate(s) with visual similarity evidence"
            + (f" (top {len(shown)} shown)" if n > len(shown) else "")
            + f"; strongest: {top['brand']} (score {top['similarity_score']:.2f}, "
            f"{top['confidence']} confidence). Findings are corroborated "
            f"signals — not a phishing verdict.")
        res["metrics"]["assessment"] = "brand_reference_detected"
        res["metrics"]["top_brand"] = top["brand"]

    res["metrics"].update({
        "brands_evaluated": evaluated,
        "candidates_reported": len(res["brand_candidates"]),
        "ocr_status": ocr_status,
        "vision_status": res["features"]["vision"].get("status"),
        "reference_dataset_version": refs.get("dataset_version"),
    })
    res["elapsed_ms"] = round((time.monotonic() - start) * 1000, 2)
    return res
