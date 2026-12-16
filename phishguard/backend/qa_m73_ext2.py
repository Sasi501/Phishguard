import asyncio,sys
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
EXT="../extension"
async def main():
    async with async_playwright() as pw:
        ctx=await pw.chromium.launch_persistent_context("C:/Users/sasim/AppData/Local/Temp/ext-profile-m73b",channel="chrome",headless=False,
            args=[f"--load-extension={EXT}","--disable-extensions-except={EXT}"])
        page=await ctx.new_page()
        await page.goto("https://example.com",wait_until="domcontentloaded")
        await asyncio.sleep(4)
        sws=ctx.service_workers
        print("SWs:",[s.url for s in sws])
        ext_id=None
        for s in sws:
            if "chrome-extension://" in s.url: ext_id=s.url.split("/")[2]
        print("ext_id:",ext_id)
        if ext_id:
            pop=await ctx.new_page()
            await pop.goto(f"chrome-extension://{ext_id}/src/popup.html")
            await asyncio.sleep(2)
            txt=await pop.evaluate("()=>document.body.innerText.slice(0,700)")
            print("POPUP:",txt)
            # does popup detect active tab / offer scan?
            btns=await pop.evaluate("()=>[...document.querySelectorAll('button')].map(b=>b.textContent.trim())")
            print("BTNS:",btns)
            await pop.screenshot(path="../reports/m73_integration_acceptance/extension_popup.png")
        await ctx.close()
asyncio.run(main())
