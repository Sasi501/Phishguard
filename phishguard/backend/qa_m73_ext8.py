import asyncio,sys,json
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
EID="gbpdncnhifmpmillkbijhpiadbogikdm"
async def main():
    async with async_playwright() as pw:
        ctx=await pw.chromium.launch_persistent_context("C:/Users/sasim/AppData/Local/Temp/ext-profile-m73g",
            headless=False,
            args=[f"--load-extension=D:/Works/phishguard/phishguard/extension",f"--disable-extensions-except=D:/Works/phishguard/phishguard/extension"])
        # wake SW by navigating
        page=await ctx.new_page()
        await page.goto("https://example.com",wait_until="domcontentloaded")
        await asyncio.sleep(5)
        sws=[s for s in ctx.service_workers if "chrome-extension" in s.url]
        print("SW:",[s.url for s in sws])
        # try popup page
        pop=await ctx.new_page()
        try:
            await pop.goto(f"chrome-extension://{EID}/src/popup.html",timeout=8000)
            await asyncio.sleep(2)
            txt=await pop.evaluate("()=>document.body.innerText.slice(0,500)")
            print("POPUP:",txt.replace(chr(10),' / ')[:400])
            btns=await pop.evaluate("()=>[...document.querySelectorAll('button')].map(b=>b.textContent.trim())")
            print("BTNS:",btns)
            await pop.screenshot(path="../reports/m73_integration_acceptance/extension_popup.png")
        except Exception as e:
            print("POPUP NAV ERR:",str(e)[:150])
        # background: check chrome.runtime availability in SW
        if sws:
            sw=sws[0]
            info=await sw.evaluate("""async()=>{return {hasRuntime:!!chrome.runtime,hasTabs:!!chrome.tabs,
              cfg:(await chrome.storage.local.get('pg_backend_url'))}}""")
            print("SW INFO:",info)
        await ctx.close()
asyncio.run(main())
