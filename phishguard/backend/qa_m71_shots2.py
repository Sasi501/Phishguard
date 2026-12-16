import asyncio,sys
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
BASE="http://localhost:5173"; OUT="../reports/m71_accessibility_ux/shots/"
async def main():
    async with async_playwright() as pw:
        b=await pw.chromium.launch(channel="chrome")
        for w,h,nm in [(1920,1080,"desktop"),(390,844,"mobile")]:
            p=await b.new_page(viewport={"width":w,"height":h})
            await p.goto(BASE+"/"); await p.wait_for_timeout(1500)
            if await p.locator(".soc-login").count():
                pw_in=p.locator('input[type="password"]:visible').first
                cont=pw_in.locator('xpath=ancestor::*[.//input[not(@type="password")]][1]')
                await cont.locator('input:not([type="password"]):visible').first.fill("qa_analyst_m69")
                await pw_in.fill("Qa!Passw0rd")
                await cont.locator('button:has-text("Sign in"),button[type=submit]').first.click()
                await p.wait_for_timeout(1000)
            cta=p.locator('button:has-text("Start New Scan")')
            if await cta.count(): await cta.first.click(); await p.wait_for_timeout(800)
            adv=p.locator('button.pg-sidebar__viewmode-btn:has-text("Advanced")')
            if await adv.count(): await adv.first.click(); await p.wait_for_timeout(500)
            inp=p.locator('input[placeholder="https://example.com"], input.pg-input').first
            await inp.wait_for(timeout=10000)
            await inp.fill("https://example.com")
            await p.locator('button:has-text("Scan"),button:has-text("Analyze"),button[type=submit]').first.click()
            await p.wait_for_timeout(30000)
            print(nm,"xai-panel count:",await p.locator(".xai-panel").count())
            await p.screenshot(path=OUT+f"XAI_result_{nm}.png",full_page=True)
            await p.close()
        await b.close()
asyncio.run(main())
