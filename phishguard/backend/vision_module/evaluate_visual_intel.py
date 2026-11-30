"""
M40 — Visual brand-intelligence benchmark (EXPLORATORY).

Generates a synthetic screenshot dataset with PIL — brand-styled login
pages, phishing clones, third-party embeds, lookalikes and generic pages —
then scores them with ``visual_intel.analyze_visual_intelligence``
(vision model disabled for determinism; OCR + colour + domain signals only).

IMPORTANT: these are synthetic renders, NOT real phishing screenshots.
Results measure pipeline behaviour on controlled inputs and MUST NOT be
generalised to production accuracy.

Grouping: each (brand, scenario) pair is a "campaign"; metrics are also
reported per scenario class. Deterministic via fixed seed.
"""

import io
import json
import math
import random
import sys
import time
from collections import defaultdict

from PIL import Image, ImageDraw, ImageFont

from vision_module.visual_intel import analyze_visual_intelligence

SEED = 40
BRANDS_EVAL = ["paypal", "microsoft", "netflix", "dhl"]
SCENARIOS = ["phishing_clone", "official_legit", "third_party_embed",
             "lookalike", "generic"]
VARIANTS = 4

# Approximate page templates (bg, fg, accent) per scenario class.
def _font(size):
    try:
        return ImageFont.truetype("arial.ttf", size)
    except Exception:
        return ImageFont.load_default()


def _render(texts, bg="#ffffff", fg="#111111", w=800, h=600,
            seed=0) -> bytes:
    rnd = random.Random(seed)
    img = Image.new("RGB", (w, h), bg)
    d = ImageDraw.Draw(img)
    f_big = _font(44)
    f_small = _font(26)
    # Header band
    d.rectangle([0, 0, w, 90], fill=fg if rnd.random() < 0.5 else bg)
    y = 140
    for i, t in enumerate(texts):
        d.text((60, y), t, fill=fg, font=f_big if i == 0 else f_small)
        y += 80
    # Fake login box
    d.rectangle([60, y + 20, w - 60, y + 160], outline=fg, width=2)
    d.text((80, y + 50), "Email", fill=fg, font=f_small)
    d.text((80, y + 100), "Password", fill=fg, font=f_small)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def _brand_visual(brand: str, seed: int) -> tuple[str, str, str]:
    """Return (bg, fg, headline) approximating the brand's look."""
    table = {
        "paypal": ("#ffffff", "#003087", "PayPal"),
        "microsoft": ("#ffffff", "#0078d4", "Microsoft"),
        "netflix": ("#141414", "#e50914", "Netflix"),
        "dhl": ("#ffcc00", "#d40511", "DHL"),
    }
    return table[brand]


def _scenario_page(brand: str, scenario: str, seed: int) -> tuple[bytes, str]:
    bg, fg, name = _brand_visual(brand, seed)
    if scenario == "phishing_clone":
        texts = [name, "Sign in to your account", "Verify your identity",
                 "Enter your password to continue"]
        url = f"https://{brand}-secure-login.example-bad.xyz/signin"
        # Render on brand colours.
        return _render(texts, bg="#ffffff", fg=fg, seed=seed), url
    if scenario == "official_legit":
        texts = [name, "Log in", "Sign in to your account"]
        dom = {"paypal": "paypal.com", "microsoft": "microsoft.com",
               "netflix": "netflix.com", "dhl": "dhl.com"}[brand]
        return _render(texts, bg="#ffffff", fg=fg, seed=seed), f"https://www.{dom}/login"
    if scenario == "third_party_embed":
        texts = ["Customer Portal", "Sign in with your account",
                 f"{name} verified partner"]
        return _render(texts, bg="#f4f4f8", fg="#333333", seed=seed), \
            "https://portal.example-service.com/login"
    if scenario == "lookalike":
        texts = ["Acme Payments", "Sign in", "Update your payment details"]
        return _render(texts, bg="#eef1f6", fg="#224466", seed=seed), \
            "https://acme-payments.example.net"
    # generic
    texts = ["Welcome", "Our blog", "Latest updates"]
    return _render(texts, bg="#fafafa", fg="#444444", seed=seed), \
        "https://blog.example.org"


def _label_positive(scenario: str) -> bool:
    return scenario == "phishing_clone"


def _predicted_positive(result: dict) -> bool:
    """Positive = a brand candidate reaches medium+ confidence with a
    non-official domain relation (i.e. impersonation-grade evidence)."""
    for c in result.get("brand_candidates") or []:
        if c.get("confidence") in ("medium", "high"):
            rel = (c.get("domain_evidence") or {}).get("relation")
            if rel != "official":
                return True
    return False


def run_benchmark(verbose: bool = False) -> dict:
    rnd = random.Random(SEED)
    cases = []
    for brand in BRANDS_EVAL:
        for scenario in SCENARIOS:
            for v in range(VARIANTS):
                seed = rnd.randrange(1 << 30)
                img, url = _scenario_page(brand, scenario, seed)
                cases.append({"brand": brand, "scenario": scenario,
                              "campaign": f"{brand}:{scenario}",
                              "image": img, "url": url,
                              "positive": _label_positive(scenario)})

    rows = []
    t0 = time.time()
    for i, case in enumerate(cases):
        res = analyze_visual_intelligence(
            case["image"], page_url=case["url"], do_vision=False, do_ocr=True)
        pred = _predicted_positive(res)
        top = (res.get("brand_candidates") or [{}])[0]
        rows.append({
            "brand": case["brand"], "scenario": case["scenario"],
            "campaign": case["campaign"], "positive": case["positive"],
            "predicted": pred,
            "top_brand": top.get("brand"),
            "top_score": top.get("similarity_score"),
            "top_confidence": top.get("confidence"),
            "status": res.get("status"),
        })
        if verbose:
            print(f"[{i+1}/{len(cases)}] {case['campaign']} v -> "
                  f"pred={pred} top={top.get('brand')}:{top.get('similarity_score')}")

    # ── Metrics ──────────────────────────────────────────────────────────
    def _prf(tp, fp, fn):
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * p * r / (p + r) if p + r else 0.0
        return round(p, 4), round(r, 4), round(f1, 4)

    tp = sum(1 for r in rows if r["positive"] and r["predicted"])
    fp = sum(1 for r in rows if not r["positive"] and r["predicted"])
    fn = sum(1 for r in rows if r["positive"] and not r["predicted"])
    tn = sum(1 for r in rows if not r["positive"] and not r["predicted"])
    prec, rec, f1 = _prf(tp, fp, fn)
    fpr = fp / (fp + tn) if fp + tn else 0.0

    per_scenario = {}
    for sc in SCENARIOS:
        sub = [r for r in rows if r["scenario"] == sc]
        s_tp = sum(1 for r in sub if r["positive"] and r["predicted"])
        s_fp = sum(1 for r in sub if not r["positive"] and r["predicted"])
        s_fn = sum(1 for r in sub if r["positive"] and not r["predicted"])
        s_tn = sum(1 for r in sub if not r["positive"] and not r["predicted"])
        p, rr, f = _prf(s_tp, s_fp, s_fn)
        per_scenario[sc] = {
            "n": len(sub), "tp": s_tp, "fp": s_fp, "fn": s_fn, "tn": s_tn,
            "precision": p, "recall": rr, "f1": f,
            "false_positive_rate": round(s_fp / (s_fp + s_tn), 4) if s_fp + s_tn else 0.0,
        }

    per_brand = {}
    for b in BRANDS_EVAL:
        sub = [r for r in rows if r["brand"] == b]
        b_tp = sum(1 for r in sub if r["positive"] and r["predicted"])
        b_fp = sum(1 for r in sub if not r["positive"] and r["predicted"])
        b_fn = sum(1 for r in sub if r["positive"] and not r["predicted"])
        p, rr, f = _prf(b_tp, b_fp, b_fn)
        per_brand[b] = {"n": len(sub), "tp": b_tp, "fp": b_fp, "fn": b_fn,
                        "precision": p, "recall": rr, "f1": f}

    # Confusion matrix
    confusion = {"tp": tp, "fp": fp, "fn": fn, "tn": tn}

    return {
        "benchmark": "m40_visual_intel_synthetic",
        "label": "EXPLORATORY — synthetic PIL renders, not real screenshots",
        "seed": SEED,
        "config": {"brands": BRANDS_EVAL, "scenarios": SCENARIOS,
                   "variants_per_cell": VARIANTS,
                   "vision_model": "disabled (deterministic)",
                   "signals_used": ["ocr_tokens", "color_palette",
                                    "login_vocab", "domain_relation"]},
        "n_cases": len(rows),
        "elapsed_s": round(time.time() - t0, 1),
        "overall": {"precision": prec, "recall": rec, "f1": f1,
                    "false_positive_rate": round(fpr, 4),
                    "confusion_matrix": confusion},
        "per_scenario": per_scenario,
        "per_brand": per_brand,
        "campaigns": sorted({r["campaign"] for r in rows}),
        "rows": rows,
    }


if __name__ == "__main__":
    out = run_benchmark(verbose="-v" in sys.argv)
    dest = "reports/m40_visual_intelligence/benchmark_results.json"
    try:
        import os
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=2)
        print(f"wrote {dest}")
    except Exception as exc:
        print(f"could not write {dest}: {exc}")
    o = out["overall"]
    print(json.dumps({"overall": o, "per_scenario": out["per_scenario"]},
                     indent=2))
