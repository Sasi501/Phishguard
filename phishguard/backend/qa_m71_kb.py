import asyncio, json
from playwright.async_api import async_playwright
BASE="http://localhost:5173"
async def main():
    async with async_playwright() as pw:
        b=await pw.chromium.launch(channel="chrome")
        p=await b.new_page(viewport={"width":1920,"height":1080})
        await p.goto(BASE+"/"); await p.wait_for_timeout(1500)
        # login if needed
        if await p.locator(".soc-login").count():
            await p.fill(".soc-login input[type=email], .soc-login input[name=email]","qa_analyst_m69@local.test")
            await p.fill(".soc-login input[type=password]","m69qa-password-123")
            await p.click(".soc-login button")
            await p.wait_for_timeout(1500)
        # open investigations
        await p.click("text=Investigations")
        await p.wait_for_timeout(1200)
        focus_log=[]
        for i in range(14):
            await p.keyboard.press("Tab")
            info=await p.evaluate("""()=>{const e=document.activeElement;
              return {tag:e.tagName,cls:(e.className||'').toString().slice(0,50),role:e.getAttribute('role'),txt:(e.textContent||'').trim().slice(0,40)}}""")
            focus_log.append(info)
        print(json.dumps(focus_log,indent=1))
        # sort via keyboard: focus first sort header and press Enter
        hdr=await p.query_selector("th .sortable, th[aria-sort]") or await p.query_selector("thead th")
        if hdr:
            await hdr.focus(); await p.keyboard.press("Enter"); await p.wait_for_timeout(400)
            print("SORT_AFTER:", await p.evaluate("()=>{const th=document.querySelector('th[aria-sort]');return th?th.getAttribute('aria-sort'):'none'}"))
        await b.close()
asyncio.run(main())
