import asyncio,sys,json
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
EID="gbpdncnhifmpmillkbijhpiadbogikdm"
async def main():
    async with async_playwright() as pw:
        ctx=await pw.chromium.launch_persistent_context("C:/Users/sasim/AppData/Local/Temp/ext-profile-m73h",
            headless=False,
            args=[f"--load-extension=D:/Works/phishguard/phishguard/extension",f"--disable-extensions-except=D:/Works/phishguard/phishguard/extension"])
        site=await ctx.new_page()
        await site.goto("https://example.com",wait_until="domcontentloaded")
        await asyncio.sleep(3)
        pop=await ctx.new_page()
        await pop.goto(f"chrome-extension://{EID}/src/popup.html")
        await asyncio.sleep(2)
        # trigger real scan of active tab via the same message the popup button sends
        resp=await pop.evaluate("""async()=>{try{const r=await chrome.runtime.sendMessage({type:'PHISHGUARD_SCAN_ACTIVE_TAB',force:true});return r}catch(e){return {err:String(e)}}}""")
        print("SCAN MSG:",resp)
        # wait for scan to complete then read stored state
        await asyncio.sleep(20)
        stored=await pop.evaluate("""async()=>{const all=await chrome.storage.local.get(null);return Object.keys(all).filter(k=>k.startsWith('tab_')).map(k=>({k,v:all[k]}))}""")
        print("STORED:",json.dumps(stored)[:1500])
        # popup re-render: read current text
        txt=await pop.evaluate("()=>document.body.innerText.slice(0,500)")
        print("POPUP NOW:",txt.replace(chr(10),' / ')[:400])
        await pop.screenshot(path="../reports/m73_integration_acceptance/extension_scan_result.png")
        await ctx.close()
asyncio.run(main())
