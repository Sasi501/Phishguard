"""
Generate PhishGuard extension icons as PNG files.
Run once: python generate_icons.py
Requires: Pillow

Design: dark brand tile (#0b1220) + shield glyph in the verdict color with a
knockout symbol — matches the PhishGuard shield brand mark used by the web
dashboard (frontend/public/logo.svg) and the extension popup.
"""
from pathlib import Path

try:
    from PIL import Image, ImageDraw
except ImportError:
    print("Installing Pillow...")
    import subprocess, sys
    subprocess.check_call([sys.executable, "-m", "pip", "install", "Pillow"])
    from PIL import Image, ImageDraw

SIZES = [16, 32, 48, 128]
ICONS_DIR = Path(__file__).parent / "extension" / "icons"
ICONS_DIR.mkdir(exist_ok=True)

BG = (11, 18, 32, 255)          # #0b1220 brand background
SHIELD_STATES = {
    "grey":       "#64748b",    # slate — idle/unknown
    "safe":       "#22c55e",
    "suspicious": "#f59e0b",
    "phishing":   "#ef4444",
}
SS = 4  # supersample factor for smooth edges


def _hex(c):
    c = c.lstrip("#")
    return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4)) + (255,)


def _cubic(p0, p1, p2, p3, n=24):
    pts = []
    for i in range(n + 1):
        t = i / n
        mt = 1 - t
        x = mt**3 * p0[0] + 3 * mt * mt * t * p1[0] + 3 * mt * t * t * p2[0] + t**3 * p3[0]
        y = mt**3 * p0[1] + 3 * mt * mt * t * p1[1] + 3 * mt * t * t * p2[1] + t**3 * p3[1]
        pts.append((x, y))
    return pts


def shield_points(view=48.0):
    """Outline of the brand shield (same geometry as logo.svg), scaled to `view`."""
    s = view / 48.0
    pts = [(24 * s, 5 * s), (39 * s, 11.5 * s), (39 * s, 24 * s)]
    pts += _cubic((39, 24), (39, 33.2), (32.9, 40.6), (24, 43.5), 20)
    pts = [(x * s, y * s) for x, y in pts]
    pts += [(x * s, y * s) for x, y in _cubic((24, 43.5), (15.1, 40.6), (9, 33.2), (9, 24), 20)]
    pts += [(9 * s, 11.5 * s)]
    return pts


def _map(pts, size, pad):
    """Map 48-unit shield coords into a size×size icon with padding."""
    inner = size - 2 * pad
    return [(pad + x / 48.0 * inner, pad + y / 48.0 * inner) for x, y in pts]


def draw_icon(size, state):
    img = Image.new("RGBA", (size * SS, size * SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    s = size * SS

    # Dark brand tile with slightly rounded corners.
    radius = int(s * 0.18)
    d.rounded_rectangle([0, 0, s - 1, s - 1], radius=radius, fill=BG)

    color = _hex(SHIELD_STATES[state])
    shield = _map(shield_points(), s, s * 0.16)

    if state == "grey":
        # Idle state: shield outline only, no verdict glyph.
        d.line(shield + [shield[0]], fill=color, width=max(2, int(s * 0.045)),
               joint="curve")
    else:
        d.polygon(shield, fill=color)
        _draw_glyph(d, state, s)

    return img.resize((size, size), Image.LANCZOS)


def _draw_glyph(d, state, s):
    """Verdict symbol knocked out in brand-background color."""
    ink = BG
    u = s / 48.0
    w = max(2, int(s * 0.075))          # stroke width
    cx = 24 * u

    if state == "safe":                # check
        d.line([(17 * u, 24.5 * u), (21.5 * u, 29 * u), (31 * u, 19 * u)],
               fill=ink, width=w, joint="curve")
    elif state == "suspicious":        # exclamation
        d.line([(cx, 17 * u), (cx, 27 * u)], fill=ink, width=w)
        d.ellipse([cx - w * 0.9, 30.5 * u - w * 0.9, cx + w * 0.9, 30.5 * u + w * 0.9],
                  fill=ink)
    elif state == "phishing":          # cross
        d.line([(18 * u, 18 * u), (30 * u, 30 * u)], fill=ink, width=w)
        d.line([(30 * u, 18 * u), (18 * u, 30 * u)], fill=ink, width=w)


def main():
    for state in SHIELD_STATES:
        for size in SIZES:
            img = draw_icon(size, state)
            path = ICONS_DIR / f"icon-{state}-{size}.png"
            img.save(path, "PNG")
            print(f"  {path.name}")

    print(f"\nAll icons saved to: {ICONS_DIR}")


if __name__ == "__main__":
    main()
