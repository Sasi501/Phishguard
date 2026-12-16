import asyncio,sys,json,urllib.request
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
async def main():
    async with async_playwright() as pw:
        ctx=await pw.chromium.launch_persistent_context("C:/Users/sasim/AppData/Local/Temp/ext-profile-m73d",channel="chromium",headless=False,
            args=["--remote-debugging-port=9223","--load-extension=D:/Works/phishguard/phishguard/extension","--disable-extensions-except=D:/Works/phishguard/phishguard/extension"])
        page=await ctx.new_page()
        await page.goto("https://example.com",wait_until="domcontentloaded")
        await asyncio.sleep(5)
        targets=json.load(urllib.request.urlopen("http://localhost:9223/json"))
        for t in targets:
            print(t.get("type"),"|",t.get("url","")[:90])
        await ctx.close()
asyncio.run(main())
