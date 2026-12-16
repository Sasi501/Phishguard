import asyncio,sys
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
async def main():
    async with async_playwright() as pw:
        b=await pw.chromium.launch(channel="chrome")
        p=await b.new_page(viewport={"width":1920,"height":1080})
        await p.goto("http://localhost:5173/"); await p.wait_for_timeout(1500)
        cta=p.locator('button:has-text("Start New Scan")')
        print("cta count:",await cta.count())
        if await cta.count(): await cta.first.click(); await p.wait_for_timeout(1000)
        inputs=await p.evaluate("""()=>[...document.querySelectorAll('input')].map(i=>({ph:i.placeholder,type:i.type,vis:i.offsetParent!==null}))""")
        print("INPUTS:",inputs)
        btns=await p.evaluate("""()=>[...document.querySelectorAll('button')].filter(b=>b.offsetParent).map(b=>b.textContent.trim().slice(0,30))""")
        print("BUTTONS:",btns[:20])
        await b.close()
asyncio.run(main())
