import asyncio,sys,json,urllib.request
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
async def main():
    async with async_playwright() as pw:
        ctx=await pw.chromium.launch_persistent_context("C:/Users/sasim/AppData/Local/Temp/ext-profile-m73f",
            headless=False,
            args=["--remote-debugging-port=9225","--load-extension=D:/Works/phishguard/phishguard/extension","--disable-extensions-except=D:/Works/phishguard/phishguard/extension"])
        page=await ctx.new_page()
        await page.goto("https://example.com",wait_until="domcontentloaded")
        await asyncio.sleep(6)
        targets=json.load(urllib.request.urlopen("http://localhost:9225/json"))
        ext_targets=[t for t in targets if "chrome-extension" in t.get("url","")]
        for t in targets: print(t.get("type"),"|",t.get("url","")[:95])
        print("EXT TARGETS:",len(ext_targets))
        await ctx.close()
asyncio.run(main())
