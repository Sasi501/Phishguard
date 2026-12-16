import asyncio,sys
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
BASE="http://localhost:5173"
OUT="../reports/m71_accessibility_ux/shots/"
PANELS=["HITL Review","XAI"]
async def main():
    async with async_playwright() as pw:
        b=await pw.chromium.launch(channel="chrome")
        for w,h,name in [(1920,1080,"desktop"),(390,844,"mobile")]:
            p=await b.new_page(viewport={"width":w,"height":h})
            await p.goto(BASE+"/"); await p.wait_for_timeout(1500)
            # global login if gated
            if await p.locator(".soc-login").count():
                pw_in=p.locator('input[type="password"]:visible').first
                cont=pw_in.locator('xpath=ancestor::*[.//input[not(@type="password")]][1]')
                txt=cont.locator('input:not([type="password"]):visible').first
                await txt.fill("qa_analyst_m69"); await pw_in.fill("Qa!Passw0rd")
                await cont.locator('button:has-text("Sign in"),button[type=submit]').first.click()
                await p.wait_for_timeout(1200)
            for label in PANELS:
                await p.click(f"button.pg-sidebar__item:has-text('{label}')")
                await p.wait_for_timeout(1800)
                # XAI may need a URL scan result; capture whatever renders
                await p.screenshot(path=OUT+f"{label.replace(' ','_')}_{name}.png",full_page=False)
                print("shot",label,name)
            await p.close()
        await b.close()
asyncio.run(main())
