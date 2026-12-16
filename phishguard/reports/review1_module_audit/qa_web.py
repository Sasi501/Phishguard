"""REVIEW 1 — web dashboard panel sweep: console errors, failed API calls, screenshots."""
import json, re, time
from pathlib import Path
from playwright.sync_api import sync_playwright

BASE='http://localhost:5173/'
OUT=Path(__file__).parent/'evidence'/'web_shots'; OUT.mkdir(parents=True,exist_ok=True)
USER,PW='qa_analyst_m69','Qa!Passw0rd'
PANELS=['Command Center','Global Dashboard','Email Intelligence','Threat Intelligence','Early Warning',
 'Investigations','SOC Incidents','Threat Hunting','Campaigns','Relation Graph','Deep Scan',
 'Scan Analytics','Model Evaluation','Registry','HITL Review','Compliance & Audit']

console_errs=[]; page_errs=[]; net_errs=[]
def slug(s): return re.sub(r'[^a-z0-9]+','_',s.lower()).strip('_')

with sync_playwright() as p:
    b=p.chromium.launch(channel='chrome',headless=True)
    pg=b.new_page(viewport={'width':1440,'height':900})
    pg.on('console',lambda m: console_errs.append(m.text[:200]) if m.type=='error' else None)
    pg.on('pageerror',lambda e: page_errs.append(str(e)[:200]))
    pg.on('response',lambda r: net_errs.append(f"{r.status} {r.request.method} {r.url[:110]}") if r.status>=400 else None)
    pg.goto(BASE,wait_until='networkidle',timeout=30000)
    pg.wait_for_timeout(1500)
    # login if password field visible
    pw=pg.locator('input[type="password"]:visible').first
    if pw.count():
        scope=pw.locator('xpath=ancestor::*[.//input[not(@type="password")]][1]')
        scope=scope if scope.count() else pg
        t=scope.locator('input:not([type="password"]):visible').first
        if t.count(): t.fill(USER)
        pw.fill(PW); pg.wait_for_timeout(300)
        btn=scope.locator('button:has-text("Sign in"),button:has-text("sign in")').first
        if btn.count(): btn.click(); pg.wait_for_timeout(2000)
        print('login attempted')
    results={}
    for name in PANELS:
        console_errs.clear(); page_errs.clear()
        before=len(net_errs)
        try:
            item=pg.locator(f'button[aria-label="{name}"], [title="{name}"], button:has-text("{name}"), [role="button"]:has-text("{name}")').first
            if item.count()==0:
                # sidebar collapsed? try nav label span
                item=pg.locator(f'span:has-text("{name}")').first
            if item.count()==0:
                results[name]={'status':'NAV_MISSING'}; print(name,'NAV_MISSING'); continue
            item.click(); pg.wait_for_timeout(2500)
            body=pg.inner_text('body')[:200000]
            err_hits=[l for l in body.split('\n') if re.search(r'error|failed|unavailable|403|401|500|not found',l,re.I)][:4]
            pg.screenshot(path=str(OUT/f'{slug(name)}.png'))
            results[name]={'status':'OK','console':console_errs[:5],'pageerr':page_errs[:3],
                           'net':net_errs[before:before+6],'errtext':err_hits}
            print(name,'OK',f'cerr={len(console_errs)} perr={len(page_errs)} net4xx={len(net_errs)-before}')
        except Exception as e:
            results[name]={'status':'EXC','err':str(e)[:200]}; print(name,'EXC',str(e)[:100])
    # real scan through UI
    console_errs.clear(); page_errs.clear()
    try:
        pg.locator('button:has-text("Command Center")').first.click(); pg.wait_for_timeout(1500)
        inp=pg.locator('input[type="url"],input[placeholder*="http"],input[name="url"]').first
        if inp.count():
            inp.fill('https://example.com'); pg.wait_for_timeout(300)
            btn=pg.locator('button:has-text("Scan"),button:has-text("Analyze"),button[type="submit"]').first
            if btn.count(): btn.click()
            pg.wait_for_timeout(15000)
            body=pg.inner_text('body')
            m=re.search(r'(safe|suspicious|phishing|malicious)[^\n]{0,40}',body,re.I)
            results['_scan']={'verdict_hint':m.group(0) if m else None,'cerr':console_errs[:3],'perr':page_errs[:3]}
            pg.screenshot(path=str(OUT/'zz_scan_result.png'))
            print('SCAN verdict hint:',results['_scan']['verdict_hint'])
        else:
            results['_scan']={'status':'NO_INPUT'}
    except Exception as e:
        results['_scan']={'status':'EXC','err':str(e)[:200]}
    json.dump({'panels':results,'all_net_errs':net_errs[:80]},open(OUT.parent/'web_audit.json','w'),indent=1)
    b.close()
print('DONE')
