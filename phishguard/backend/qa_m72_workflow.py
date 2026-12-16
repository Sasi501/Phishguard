import asyncio,sys,json,time
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
BASE="http://localhost:5173"
async def main():
    async with async_playwright() as pw:
        b=await pw.chromium.launch(channel="chrome")
        p=await b.new_page(viewport={"width":1920,"height":1080})
        errs=[]; fails=[]
        p.on("console",lambda m: errs.append(m.text) if m.type=="error" else None)
        p.on("pageerror",lambda e: errs.append(str(e)))
        p.on("response",lambda r: fails.append(f"{r.status} {r.url}") if r.status>=400 else None)
        t0=time.time()
        await p.goto(BASE+"/"); await p.wait_for_timeout(1500)
        steps=[]
        # 1 command center visible
        steps.append(("command_center",await p.locator(".hero-dashboard, main").count()>0))
        # 2 start scan
        cta=p.locator('button:has-text("Start New Scan")')
        if await cta.count(): await cta.first.click(); await p.wait_for_timeout(800)
        inp=p.locator('input[type="url"]')
        await inp.fill("https://example.com")
        await p.locator('button.scanner-panel__submit').click()
        # wait for result (up to 90s)
        try:
            await p.wait_for_selector(".xai-panel, .risk-assessment, [class*=verdict]",timeout=120000); ok=True
        except Exception: ok=False
        steps.append(("scan_result",ok))
        steps.append(("xai_panel",await p.locator(".xai-panel").count()>0))
        # 3 investigations
        await p.click("button.pg-sidebar__item:has-text('Investigations')")
        await p.wait_for_timeout(1500)
        pw_in=p.locator('input[placeholder=Password]')
        if await pw_in.count():
            await p.fill('input[placeholder=Username]','qa_analyst_m69')
            await pw_in.fill('Qa!Passw0rd')
            await p.click('button:has-text("Sign in")')
            await p.wait_for_timeout(2000)
        rows=await p.locator("tbody tr[tabindex], tbody tr").count()
        steps.append(("investigations_rows",rows>0))
        if rows:
            await p.locator("tbody tr").first.click(); await p.wait_for_timeout(1200)
            steps.append(("inv_detail",await p.locator(".inv-detail, [class*=detail]").count()>0))
        # 4 soc incidents
        await p.click("button.pg-sidebar__item:has-text('SOC Incidents')")
        await p.wait_for_timeout(1500)
        steps.append(("soc_panel",await p.locator(".soc-panel, table").count()>0))
        # 5 hunting
        await p.click("button.pg-sidebar__item:has-text('Threat Hunting')")
        await p.wait_for_timeout(1200)
        steps.append(("hunt_panel",await p.locator(".hunt-panel, .soc-panel, section").count()>0))
        # 6 hitl
        await p.click("button.pg-sidebar__item:has-text('HITL Review')")
        await p.wait_for_timeout(1200)
        steps.append(("hitl_panel",await p.locator(".hitl-panel, section").count()>0))
        # 7 campaigns
        await p.click("button.pg-sidebar__item:has-text('Campaigns')")
        await p.wait_for_timeout(1200)
        steps.append(("campaigns_panel",await p.locator("section, .campaign").count()>0))
        elapsed=round(time.time()-t0,1)
        print(json.dumps({"steps":steps,"elapsed_s":elapsed,"console_errors":errs[:10],"http_4xx_5xx":fails[:10]},indent=1))
        await b.close()
asyncio.run(main())
