import asyncio,sys
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
EXT="../extension"
async def main():
    async with async_playwright() as pw:
        ctx=await pw.chromium.launch_persistent_context("C:/Users/sasim/AppData/Local/Temp/ext-profile-m73",channel="chrome",headless=False,
            args=[f"--load-extension={EXT}","--disable-extensions-except={EXT}"])
        await asyncio.sleep(3)
        sws=ctx.service_workers
        print("service workers:",[s.url for s in sws])
        ext_id=None
        for s in sws:
            if "chrome-extension://" in s.url: ext_id=s.url.split("/")[2]
        print("ext_id:",ext_id)
        if ext_id:
            page=await ctx.new_page()
            await page.goto(f"chrome-extension://{ext_id}/src/popup.html")
            await page.wait_for_timeout(2500)
            txt=await page.evaluate("()=>document.body.innerText.slice(0,600)")
            print("POPUP TEXT:",txt)
            await page.screenshot(path="../reports/m73_integration_acceptance/extension_popup.png")
        await ctx.close()
asyncio.run(main())
