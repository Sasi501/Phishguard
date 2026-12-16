import asyncio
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
        btns=await p.locator("button.pg-sidebar__item").all_text_contents()
        print("NAV:",btns)
        await p.click("button.pg-sidebar__item:has-text('Investigations')")
        await p.wait_for_timeout(2000)
        print("TABLES:",await p.locator("table").count(),"| .dt-table:",await p.locator(".dt-table, [class*=datatable], [class*=data-table]").count())
        print("BODY_SNIP:",await p.evaluate("()=>document.querySelector('.app-main')?.innerText.slice(0,400)"))
        await b.close()
asyncio.run(main())
