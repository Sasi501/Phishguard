import asyncio, json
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
            await p.click(".soc-login button")
            await p.wait_for_timeout(1500)
        # click exact sidebar item
        await p.click("button.pg-sidebar__item:has-text('Investigations')")
        await p.wait_for_timeout(1500)
        print("ROWS:", await p.locator("table tbody tr").count())
        print("TH_SORTABLE:", await p.locator("th[aria-sort]").count())
        # keyboard: focus first data row, Enter opens detail
        row=await p.query_selector("tbody tr[tabindex]")
        if row:
            await row.focus(); await p.keyboard.press("Enter"); await p.wait_for_timeout(1200)
            print("DETAIL_OPEN:", await p.locator(".inv-detail, [class*=detail], .pg-card").count())
            print("FOCUS:", await p.evaluate("()=>document.activeElement.tagName+':'+(document.activeElement.className||'').toString().slice(0,60)"))
        # sort header keyboard
        th=await p.query_selector("th[aria-sort] .sortable, th[aria-sort] button, th[aria-sort]")
        if th:
            await th.focus(); await p.keyboard.press("Enter"); await p.wait_for_timeout(400)
            print("ARIA_SORT:", await p.evaluate("()=>document.querySelector('th[aria-sort]')?.getAttribute('aria-sort')"))
        await b.close()
asyncio.run(main())
