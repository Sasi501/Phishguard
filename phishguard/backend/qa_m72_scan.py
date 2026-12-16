import asyncio,sys,json
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
async def main():
    async with async_playwright() as pw:
        b=await pw.chromium.launch(channel="chrome")
        p=await b.new_page(viewport={"width":1920,"height":1080})
        await p.goto("http://localhost:5173/"); await p.wait_for_timeout(1500)
        cta=p.locator('button:has-text("Start New Scan")')
        if await cta.count(): await cta.first.click(); await p.wait_for_timeout(800)
        await p.locator('input[type="url"]').fill("https://example.com")
        await p.locator('button.scanner-panel__submit').click()
        try:
            await p.wait_for_selector(".risk-card",timeout=30000)
            print("RESULT: yes")
        except Exception:
            print("RESULT: no; error banner:",await p.locator(".error-banner,[class*=error]").all_text_contents())
        await p.wait_for_timeout(1000)
        print("risk-card:",await p.locator(".risk-card").count(),"| xai:",await p.locator(".xai-panel").count(),"| basic-summary:",await p.locator("[class*=basic]").count())
        # switch to advanced to reveal XAI
        adv=p.locator('button.pg-sidebar__viewmode-btn:has-text("Advanced")')
        if await adv.count() and await adv.first.is_visible():
            await adv.first.click(); await p.wait_for_timeout(800)
            print("after advanced -> xai:",await p.locator(".xai-panel").count())
        await p.screenshot(path="../reports/m72_ui_acceptance/scan_result.png",full_page=True)
        await b.close()
asyncio.run(main())
