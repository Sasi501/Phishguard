"""M70 visual QA — capture every nav panel at required viewports.
Uses installed Chrome via playwright channel='chrome'."""
import re, sys, time
from pathlib import Path
from playwright.sync_api import sync_playwright

BASE = 'http://localhost:5173/'
OUT = Path(__file__).resolve().parent.parent / 'reports' / 'm70_full_ui_completion' / 'shots'
OUT.mkdir(parents=True, exist_ok=True)
METRICS = OUT / 'layout_metrics.jsonl'

PANELS = [
    'Command Center', 'Global Dashboard', 'Email Intelligence',
    'Threat Intelligence', 'Early Warning', 'Investigations',
    'SOC Incidents', 'Threat Hunting', 'Campaigns', 'Relation Graph',
    'Deep Scan', 'Scan Analytics', 'Model Evaluation', 'Registry',
    'HITL Review', 'Compliance & Audit',
]
VIEWPORTS = [
    (1920, 1080), (1440, 900), (1366, 768),
    (1024, 768), (768, 1024), (390, 844),
]
USER, PW = 'qa_analyst_m69', 'Qa!Passw0rd'

def slug(s): return re.sub(r'[^a-z0-9]+', '_', s.lower()).strip('_')

def try_login(page):
    """If a visible password field exists, fill credentials scoped to its container."""
    try:
        pw = page.locator('input[type="password"]:visible').first
        if pw.count() == 0:
            return
        # container = nearest ancestor that also holds a text input + button
        cont = pw.locator('xpath=ancestor::*[.//input[not(@type="password")]][1]')
        scope = cont if cont.count() else page
        txt = scope.locator('input:not([type="password"]):not([type="checkbox"]):not([type="file"]):visible').first
        if txt.count():
            txt.fill(USER)
        pw.fill(PW)
        page.wait_for_timeout(300)
        btn = scope.locator('button:has-text("Sign in"), button:has-text("sign in")').first
        if btn.count() == 0:
            btn = page.locator('button:has-text("Sign in")').first
        if btn.count():
            try:
                btn.click(timeout=4000)
            except Exception:
                btn.click(force=True, timeout=4000)
            page.wait_for_timeout(1500)
    except Exception:
        return

def main():
    only = sys.argv[1] if len(sys.argv) > 1 else None
    vp_filter = sys.argv[2] if len(sys.argv) > 2 else None
    with sync_playwright() as p:
        browser = p.chromium.launch(channel='chrome', headless=True)
        for w, h in VIEWPORTS:
            vp = f'{w}x{h}'
            if vp_filter and vp != vp_filter:
                continue
            page = browser.new_page(viewport={'width': w, 'height': h})
            page.goto(BASE, wait_until='networkidle')
            page.wait_for_timeout(800)
            try_login(page)
            page.screenshot(path=str(OUT / f'{vp}_00_landing.png'))
            for label in PANELS:
                if only and only not in label:
                    continue
                # find sidebar/nav button by exact text
                btn = page.locator(
                    f'.pg-sidebar button[aria-label="{label}"], '
                    f'.pg-sidebar button:has-text("{label}")'
                ).first
                try:
                    if btn.count() == 0 or not btn.is_visible(timeout=600):
                        print(f'{vp} {label}: button not found')
                        continue
                    btn.click()
                    page.wait_for_timeout(1100)
                    try_login(page)
                    page.wait_for_timeout(600)
                    page.screenshot(path=str(OUT / f'{vp}_{slug(label)}.png'))
                    m = page.evaluate("""() => ({
                        vw: innerWidth,
                        scrollW: document.documentElement.scrollWidth,
                        overflowX: document.documentElement.scrollWidth > innerWidth,
                        hOverflowEls: [...document.querySelectorAll('body *')]
                          .filter(e => e.getBoundingClientRect().right > innerWidth + 2)
                          .slice(0, 5).map(e => e.className?.toString?.().slice(0,60) || e.tagName),
                    })""")
                    with METRICS.open('a') as f:
                        f.write(f'{vp}\t{label}\t{m["vw"]}\t{m["scrollW"]}\t{m["overflowX"]}\t{m["hOverflowEls"]}\n')
                    print(f'{vp} {label}: ok overflow={m["overflowX"]}')
                except Exception as e:
                    print(f'{vp} {label}: FAIL {e}')
            page.close()
        browser.close()

if __name__ == '__main__':
    main()
