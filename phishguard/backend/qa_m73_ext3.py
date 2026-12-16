import asyncio,sys
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
IDS=["aglbimcnfhpfghemnmogffgdpggallnf","najianddpilcapjfadejobdpmfkbidbo","pidmcbdbnfhjopcncbclpgdoinfkijhg"]
async def main():
    async with async_playwright() as pw:
        ctx=await pw.chromium.launch_persistent_context("C:/Users/sasim/AppData/Local/Temp/ext-profile-m73c",channel="chrome",headless=False,
            args=["--load-extension=D:\Works\phishguard\phishguard\extension","--disable-extensions-except=D:\Works\phishguard\phishguard\extension"])
        await asyncio.sleep(2)
        for eid in IDS:
            page=await ctx.new_page()
            try:
                r=await page.goto(f"chrome-extension://{eid}/src/popup.html",timeout=8000)
                await asyncio.sleep(1.5)
                txt=await page.evaluate("()=>document.body?document.body.innerText.slice(0,300):'NO BODY'")
                print(eid,"STATUS",r.status if r else None,"|",txt[:200].replace("\n"," / "))
                if "PhishGuard" in txt or "SAFE" in txt or "ANALYZ" in txt:
                    await page.screenshot(path="../reports/m73_integration_acceptance/extension_popup.png")
                    print("POPUP WORKS:",eid)
                    break
            except Exception as e:
                print(eid,"ERR",str(e)[:100])
            await page.close()
        await ctx.close()
asyncio.run(main())
