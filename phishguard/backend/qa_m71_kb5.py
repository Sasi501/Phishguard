import asyncio,sys
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
BASE="http://localhost:5173"
async def main():
    async with async_playwright() as pw:
        b=await pw.chromium.launch(channel="chrome")
        p=await b.new_page(viewport={"width":1920,"height":1080})
        await p.goto(BASE+"/"); await p.wait_for_timeout(1500)
        await p.click("button.pg-sidebar__item:has-text('Investigations')")
        await p.wait_for_timeout(1200)
        # panel-local sign in (username/password)
        await p.fill("input[placeholder=Username]","qa_analyst_m69")
        await p.fill("input[placeholder=Password]","Qa!Passw0rd")
        await p.click("button.pg-btn--primary:has-text('Sign in')")
        await p.wait_for_timeout(2000)
        print("TABLES:",await p.locator("table").count(),"ROWS:",await p.locator("tbody tr").count(),"TH:",await p.locator("th[aria-sort]").count())
        row=await p.query_selector("tbody tr[tabindex]")
        if row:
            await row.focus(); await p.keyboard.press("Enter"); await p.wait_for_timeout(1200)
            print("FOCUS_AFTER_ENTER:",await p.evaluate("()=>document.activeElement.tagName+':'+(document.activeElement.className||'').toString().slice(0,50)"))
        th=await p.query_selector("th[aria-sort]")
        if th:
            await th.focus(); await p.keyboard.press("Enter"); await p.wait_for_timeout(400)
            print("ARIA_SORT:",await p.evaluate("()=>document.querySelector('th[aria-sort]')?.getAttribute('aria-sort')"))
        await b.close()
asyncio.run(main())
