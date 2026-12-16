import asyncio,sys
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
BASE="http://localhost:5173"
async def main():
    async with async_playwright() as pw:
        b=await pw.chromium.launch(channel="chrome")
        p=await b.new_page(viewport={"width":1920,"height":1080})
        await p.goto(BASE+"/"); await p.wait_for_timeout(1500)
        if await p.locator(".soc-login").count():
            await p.fill(".soc-login input[type=email], .soc-login input[name=email]","qa_analyst_m69@local.test")
            await p.fill(".soc-login input[type=password]","m69qa-password-123")
            await p.click(".soc-login button"); await p.wait_for_timeout(1500)
        await p.click("button.pg-sidebar__item:has-text('Investigations')")
        await p.wait_for_timeout(2000)
        print(await p.evaluate("()=>{const m=document.querySelector('.app-main');return m?m.className+' || '+m.children.length+' children || '+m.innerText.slice(0,300):'no app-main'}"))
        print("INV_PANEL:",await p.locator(".inv-panel, .investigations, [class*=invest]").count())
        await b.close()
asyncio.run(main())
