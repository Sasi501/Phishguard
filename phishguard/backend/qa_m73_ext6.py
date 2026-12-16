import asyncio,sys,json,urllib.request
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
async def main():
    async with async_playwright() as pw:
        ctx=await pw.chromium.launch_persistent_context("C:/Users/sasim/AppData/Local/Temp/ext-profile-m73e",channel="chrome",headless=False,
            args=["--remote-debugging-port=9224","--load-extension=D:/Works/phishguard/phishguard/extension","--disable-extensions-except=D:/Works/phishguard/phishguard/extension","--disable-features=DisableLoadExtensionCommandLineSwitch"])
        page=await ctx.new_page()
        await page.goto("https://example.com",wait_until="domcontentloaded")
        await asyncio.sleep(5)
        targets=json.load(urllib.request.urlopen("http://localhost:9224/json"))
        for t in targets:
            print(t.get("type"),"|",t.get("url","")[:95])
        await ctx.close()
asyncio.run(main())
