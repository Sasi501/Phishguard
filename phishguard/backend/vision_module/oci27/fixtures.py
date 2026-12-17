"""OCI27 — deterministic synthetic screenshot fixture generator.

Renders PIL "browser window" fixtures that mimic login pages, brand-styled
pages, phishing clones, generic forms, mobile viewports and dark themes.

SAFETY / LICENSING
------------------
* Fully synthetic — no real phishing screenshots, no scraped pages, no
  credential collection, no network access of any kind.
* Domains drawn into the fake URL bar use real brand domains only for the
  *legitimate* look; phishing fixtures use RFC-2606/6761 inert TLDs
  (.example / .test / .invalid) that can never resolve.
* Output is git-ignored training/eval data; only hashes + metadata are
  committed.

Determinism: every pixel derives from ``random.Random(seed)`` where
seed = hash(fixture_id) — regenerating the dataset is byte-identical.
"""
from __future__ import annotations

import hashlib
import io
import random
from dataclasses import dataclass, field

from PIL import Image, ImageDraw, ImageFont

SEED = 27

# ---------------------------------------------------------------------------
# Brand / scenario tables
# ---------------------------------------------------------------------------

BRANDS = {
    "paypal": {
        "display": "PayPal", "primary": "#003087", "accent": "#009cde",
        "official_domain": "www.paypal.com",
        "phish_domains": ["paypal-secure-login.example.test",
                          "paypal-verify.example.invalid",
                          "paypal-login-secure.example.test"],
        "lookalike": "PayPaI",
        "tagline": "Send and receive money",
    },
    "microsoft": {
        "display": "Microsoft", "primary": "#0078d4", "accent": "#f25022",
        "official_domain": "login.microsoftonline.com",
        "phish_domains": ["microsoft-secure-verify.example.test",
                          "ms-account-confirm.example.invalid"],
        "lookalike": "Micros0ft",
        "tagline": "Sign in to your Microsoft account",
    },
    "netflix": {
        "display": "Netflix", "primary": "#e50914", "accent": "#b20710",
        "official_domain": "www.netflix.com",
        "phish_domains": ["netflix-update-billing.example.test",
                          "netflix-account-verify.example.invalid"],
        "lookalike": "NetfIix",
        "tagline": "Unlimited movies and TV shows",
    },
    "dhl": {
        "display": "DHL", "primary": "#d40511", "accent": "#ffcc00",
        "official_domain": "www.dhl.com",
        "phish_domains": ["dhl-track-parcel.example.test",
                          "dhl-customs-fee.example.invalid"],
        "lookalike": "DH1",
        "tagline": "Shipping made easy",
    },
    "google": {
        "display": "Google", "primary": "#4285f4", "accent": "#34a853",
        "official_domain": "accounts.google.com",
        "phish_domains": ["google-account-verify.example.test",
                          "gmail-security-alert.example.invalid"],
        "lookalike": "G00gle",
        "tagline": "One account. All of Google.",
    },
    "generic": {
        "display": "", "primary": "#33415c", "accent": "#64748b",
        "official_domain": "portal.example-services.com",
        "phish_domains": ["account-verify-portal.example.test",
                          "secure-login-hub.example.invalid"],
        "lookalike": "",
        "tagline": "",
    },
}

TEMPLATES = ["centered_card", "split_banner", "minimal_top"]
VIEWPORTS = {
    "desktop": (1280, 800),
    "mobile": (390, 844),
}
THEMES = ["light", "dark"]

# scenario -> (label, url_kind, texts_kind)
SCENARIOS = {
    # Difficult benign cases
    "official_login": (0, "official", "official"),
    "generic_login": (0, "official", "generic"),
    "content_page": (0, "official", "content"),
    "password_reset_benign": (0, "official", "reset"),
    # Phishing cases
    "impersonation_login": (1, "phish", "impersonation"),
    "clone_login": (1, "phish", "clone"),
    "lookalike_login": (1, "phish", "lookalike"),
    "harvest_generic": (1, "phish", "harvest"),
}

THEME_COLORS = {
    "light": {"page_bg": "#f4f6f9", "card_bg": "#ffffff", "text": "#1a202c",
              "muted": "#718096", "chrome": "#e8ecf1", "chrome_text": "#4a5568",
              "input_bg": "#ffffff", "input_border": "#cbd5e0",
              "button": "#2563eb", "button_text": "#ffffff"},
    "dark": {"page_bg": "#0f1419", "card_bg": "#1a2230", "text": "#e6edf3",
             "muted": "#8b98a9", "chrome": "#161c26", "chrome_text": "#9aa7b8",
             "input_bg": "#0d1420", "input_border": "#334155",
             "button": "#3b82f6", "button_text": "#ffffff"},
}


@dataclass
class FixtureSpec:
    fixture_id: str
    brand: str
    template: str
    scenario: str
    theme: str
    viewport: str
    label: int
    url_bar: str
    seed: int
    group: str
    width: int
    height: int
    extra: dict = field(default_factory=dict)


def _seed_for(*parts: str) -> int:
    h = hashlib.sha256("|".join(parts).encode()).digest()
    return int.from_bytes(h[:4], "big") % (2 ** 31)


def enumerate_specs() -> list[FixtureSpec]:
    specs = []
    for brand in BRANDS:
        b = BRANDS[brand]
        for template in TEMPLATES:
            for scenario, (label, url_kind, text_kind) in SCENARIOS.items():
                for theme in THEMES:
                    for viewport in VIEWPORTS:
                        if url_kind == "official":
                            url_bar = (f"https://{b['official_domain']}/"
                                       if brand != "generic" else
                                       f"https://{b['official_domain']}/login")
                        else:
                            phish = b["phish_domains"][
                                _seed_for(brand, template, scenario,
                                          theme, viewport) % len(b["phish_domains"])]
                            url_bar = f"https://{phish}/signin"
                        fid = f"{brand}__{template}__{scenario}__{theme}__{viewport}"
                        w, h = VIEWPORTS[viewport]
                        specs.append(FixtureSpec(
                            fixture_id=fid, brand=brand, template=template,
                            scenario=scenario, theme=theme, viewport=viewport,
                            label=label, url_bar=url_bar,
                            seed=_seed_for("oci27", fid),
                            group=f"{brand}:{template}",
                            width=w, height=h,
                            extra={"url_kind": url_kind, "text_kind": text_kind},
                        ))
    return specs


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

_FONT_CACHE: dict[int, ImageFont.FreeTypeFont | ImageFont.ImageFont] = {}


def _font(size: int):
    if size in _FONT_CACHE:
        return _FONT_CACHE[size]
    for name in ("arial.ttf", "DejaVuSans.ttf", "segoeui.ttf"):
        try:
            f = ImageFont.truetype(name, size)
            _FONT_CACHE[size] = f
            return f
        except Exception:
            continue
    f = ImageFont.load_default()
    _FONT_CACHE[size] = f
    return f


def _font_name() -> str:
    for name in ("arial.ttf", "DejaVuSans.ttf", "segoeui.ttf"):
        try:
            ImageFont.truetype(name, 12)
            return name
        except Exception:
            continue
    return "load_default"


def _scenario_texts(spec: FixtureSpec) -> dict:
    """Return headline/subline/button/url-extra strings for the scenario."""
    b = BRANDS[spec.brand]
    display = b["display"] or "Account Portal"
    kind = spec.extra["text_kind"]
    if kind == "official":
        return {"headline": f"{display} — Sign in" if display else "Sign in",
                "subline": b["tagline"] or "Access your account",
                "button": "Sign in", "note": ""}
    if kind == "generic":
        return {"headline": "Account Login",
                "subline": "Enter your credentials to continue",
                "button": "Log in", "note": ""}
    if kind == "content":
        return {"headline": "Product updates and news",
                "subline": "Read the latest announcements from our team",
                "button": "", "note": "article"}
    if kind == "reset":
        return {"headline": "Reset your password",
                "subline": "We'll send a reset link to your email",
                "button": "Send reset link", "note": ""}
    if kind == "impersonation":
        return {"headline": f"{display} Security Alert",
                "subline": "Unusual sign-in activity detected. Verify your "
                           "identity now to keep your account safe.",
                "button": "Verify now", "note": "warning"}
    if kind == "clone":
        return {"headline": f"{display} — Confirm your account",
                "subline": "We noticed a new device. Confirm your password "
                           "to continue.",
                "button": "Confirm", "note": ""}
    if kind == "lookalike":
        name = b["lookalike"] or "Secure Portal"
        return {"headline": f"{name} Account Verification",
                "subline": "Your session is about to expire. Re-enter your "
                           "credentials immediately.",
                "button": "Verify account", "note": "warning"}
    # harvest
    return {"headline": "Session Expired — Sign in again",
            "subline": "For your security, please re-authenticate to "
                       "continue.",
            "button": "Re-authenticate", "note": ""}


def _rounded(d: ImageDraw.ImageDraw, box, radius: int, **kw):
    d.rounded_rectangle(box, radius=radius, **kw)


def render_fixture(spec: FixtureSpec) -> bytes:
    """Render one fixture to PNG bytes. Deterministic per spec.seed."""
    rnd = random.Random(spec.seed)
    b = BRANDS[spec.brand]
    tc = THEME_COLORS[spec.theme]
    w, h = spec.width, spec.height
    mobile = spec.viewport == "mobile"
    texts = _scenario_texts(spec)

    img = Image.new("RGB", (w, h), tc["page_bg"])
    d = ImageDraw.Draw(img)

    # Browser chrome bar
    chrome_h = 46 if mobile else 52
    d.rectangle([0, 0, w, chrome_h], fill=tc["chrome"])
    # traffic-light dots (desktop only)
    if not mobile:
        for i, c in enumerate(("#ff5f57", "#febc2e", "#28c840")):
            d.ellipse([18 + i * 20, 20, 30 + i * 20, 32], fill=c)
    # URL pill
    pill_h = 26 if mobile else 30
    pill_y = (chrome_h - pill_h) // 2
    pill_x0 = 90 if not mobile else 12
    pill_x1 = w - 16
    _rounded(d, [pill_x0, pill_y, pill_x1, pill_y + pill_h], pill_h // 2,
             fill="#ffffff" if spec.theme == "light" else "#0b1220",
             outline=tc["input_border"])
    url_font = _font(13 if mobile else 15)
    d.text((pill_x0 + 12, pill_y + pill_h // 2 - 8), spec.url_bar[:64],
           fill=tc["chrome_text"], font=url_font)

    # Page content area
    top = chrome_h
    page_h = h - top

    def _header_band(height):
        d.rectangle([0, top, w, top + height], fill=b["primary"])
        if b["display"]:
            f = _font(30 if mobile else 40)
            d.text((24, top + height // 2 - 20), b["display"],
                   fill="#ffffff", font=f)
        else:
            f = _font(24 if mobile else 30)
            d.text((24, top + height // 2 - 15), "Account Portal",
                   fill="#ffffff", font=f)
        # accent stripe
        d.rectangle([0, top + height, w, top + height + 4], fill=b["accent"])

    def _draw_login_card(cx, cy, cw, ch):
        _rounded(d, [cx, cy, cx + cw, cy + ch], 12,
                 fill=tc["card_bg"], outline=tc["input_border"], width=1)
        f_h = _font(20 if mobile else 24)
        f_s = _font(14 if mobile else 16)
        f_in = _font(14 if mobile else 15)
        f_b = _font(15 if mobile else 17)
        d.text((cx + 24, cy + 20), texts["headline"], fill=tc["text"],
               font=f_h)
        if texts["subline"]:
            # wrap subline crudely into two lines
            words = texts["subline"].split()
            line1 = " ".join(words[:8])
            line2 = " ".join(words[8:16])
            d.text((cx + 24, cy + 58), line1, fill=tc["muted"], font=f_s)
            if line2:
                d.text((cx + 24, cy + 80), line2, fill=tc["muted"], font=f_s)
        iy = cy + (130 if texts["subline"] else 96)
        # Email field
        d.text((cx + 24, iy), "Email", fill=tc["muted"], font=f_in)
        _rounded(d, [cx + 24, iy + 20, cx + cw - 24, iy + 56], 6,
                 fill=tc["input_bg"], outline=tc["input_border"])
        # Password field
        d.text((cx + 24, iy + 76), "Password", fill=tc["muted"], font=f_in)
        _rounded(d, [cx + 24, iy + 96, cx + cw - 24, iy + 132], 6,
                 fill=tc["input_bg"], outline=tc["input_border"])
        # Button
        by = iy + 156
        _rounded(d, [cx + 24, by, cx + cw - 24, by + 44], 8,
                 fill=b["primary"] if spec.scenario not in
                 ("harvest_generic", "lookalike_login") else tc["button"])
        d.text((cx + cw // 2 - 30, by + 12), texts["button"] or "Continue",
               fill="#ffffff", font=f_b)
        if texts["note"] == "warning":
            d.rectangle([cx + 24, by + 56, cx + cw - 24, by + 92],
                        fill="#fef3c7" if spec.theme == "light" else "#3a2f10")
            d.text((cx + 32, by + 66), "⚠ Action required on your account",
                   fill="#92400e" if spec.theme == "light" else "#fbbf24",
                   font=_font(13 if mobile else 14))

    if spec.scenario == "content_page":
        _header_band(90 if mobile else 120)
        # Article body: headline + grey text bars + hero block
        y = top + (110 if mobile else 150)
        d.text((24, y), texts["headline"], fill=tc["text"],
               font=_font(26 if mobile else 36))
        y += 60 if mobile else 80
        for i in range(7 if mobile else 9):
            bw = int((w - 80) * (0.85 - 0.08 * (i % 3)))
            d.rectangle([24, y, 24 + bw, y + 14], fill=tc["muted"])
            y += 26
        # hero image block
        d.rectangle([24, y + 10, w - 24, y + (220 if mobile else 300)],
                    fill=b["accent"] if rnd.random() < 0.7 else b["primary"])
    elif spec.template == "split_banner":
        panel_w = int(w * (0.38 if not mobile else 0.30))
        d.rectangle([0, top, panel_w, h], fill=b["primary"])
        if b["display"]:
            f = _font(26 if mobile else 36)
            # word-wrap display into panel
            d.text((20, top + 40), b["display"], fill="#ffffff", font=f)
        d.rectangle([panel_w, top, panel_w + 4, h], fill=b["accent"])
        cw = w - panel_w - 60
        cx = panel_w + 30
        cy = top + max(30, (page_h - 420) // 3)
        _draw_login_card(cx, cy, cw, 400 if not mobile else 430)
    elif spec.template == "minimal_top":
        # thin brand strip instead of big band
        strip_h = 64 if mobile else 80
        d.rectangle([0, top, w, top + strip_h], fill=tc["card_bg"])
        d.rectangle([0, top + strip_h, w, top + strip_h + 3],
                    fill=b["primary"])
        name = b["display"] or "Account Portal"
        d.text((24, top + strip_h // 2 - 14), name, fill=tc["text"],
               font=_font(22 if mobile else 28))
        cw = min(w - 80, 460 if not mobile else w - 48)
        cx = (w - cw) // 2
        cy = top + strip_h + 50
        _draw_login_card(cx, cy, cw, 400 if not mobile else 430)
    else:  # centered_card
        band_h = 110 if mobile else 150
        _header_band(band_h)
        cw = min(w - 80, 480 if not mobile else w - 48)
        cx = (w - cw) // 2
        cy = top + band_h + 40
        if cy + 420 > h - 20:
            cy = top + band_h + 16
        _draw_login_card(cx, cy, cw, 400 if not mobile else 430)

    # seeded subtle noise: a few translucent-ish dots (deterministic jitter)
    for _ in range(6):
        x = rnd.randrange(0, w)
        y2 = rnd.randrange(top + 10, h - 10)
        r = rnd.randrange(2, 5)
        shade = tuple(max(0, min(255, c + rnd.choice((-18, 18))))
                      for c in Image.new("RGB", (1, 1),
                                         tc["muted"]).getpixel((0, 0)))
        d.ellipse([x, y2, x + r, y2 + r], fill=shade)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def render_fixture_jpeg(spec: FixtureSpec, quality: int = 85) -> bytes:
    img = Image.open(io.BytesIO(render_fixture(spec))).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


def font_provenance() -> str:
    return _font_name()
