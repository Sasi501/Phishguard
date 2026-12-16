import asyncio,sys,json
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
AXE=open("../frontend/node_modules/axe-core/axe.min.js",encoding="utf-8").read()
async def main():
    async with async_playwright() as pw:
        b=await pw.chromium.launch(channel="chrome")
        p=await b.new_page(viewport={"width":1920,"height":1080})
        await p.goto("http://localhost:5173/"); await p.wait_for_timeout(1500)
        if await p.locator(".soc-login").count():
            pw_in=p.locator('input[type="password"]:visible').first
            cont=pw_in.locator('xpath=ancestor::*[.//input[not(@type="password")]][1]')
            await cont.locator('input:not([type="password"]):visible').first.fill("qa_analyst_m69")
            await pw_in.fill("Qa!Passw0rd")
            await cont.locator('button:has-text("Sign in"),button[type=submit]').first.click()
            await p.wait_for_timeout(1000)
        await p.click("button.pg-sidebar__item:has-text('Investigations')")
        await p.wait_for_timeout(1500)
        # panel login
        if await p.locator('input[placeholder=Password]').count():
            await p.fill('input[placeholder=Username]','qa_analyst_m69')
            await p.fill('input[placeholder=Password]','Qa!Passw0rd')
            await p.click('button:has-text("Sign in")'); await p.wait_for_timeout(2000)
        await p.evaluate(AXE)
        res=await p.evaluate("""async()=>{const r=await axe.run(document,{resultTypes:['violations']});
          return r.violations.map(v=>({id:v.id,nodes:v.nodes.map(n=>n.html.slice(0,120))}))}""")
        print(json.dumps(res,indent=1))
        await b.close()
asyncio.run(main())
