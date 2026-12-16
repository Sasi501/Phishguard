import asyncio,sys,json
sys.stdout.reconfigure(encoding='utf-8')
from playwright.async_api import async_playwright
BASE="http://localhost:5173"
AXE=open("../frontend/node_modules/axe-core/axe.min.js",encoding="utf-8").read()
PANELS=["command_center","global_dashboard","email_intelligence","threat_intelligence","early_warning","investigations","soc_incidents","threat_hunting","campaigns","relation_graph","deep_scan","scan_analytics","model_evaluation","registry","hitl_review","compliance_audit"]
NAV={"command_center":"Command Center","global_dashboard":"Global Dashboard","email_intelligence":"Email Intelligence","threat_intelligence":"Threat Intelligence","early_warning":"Early Warning","investigations":"Investigations","soc_incidents":"SOC Incidents","threat_hunting":"Threat Hunting","campaigns":"Campaigns","relation_graph":"Relation Graph","deep_scan":"Deep Scan","scan_analytics":"Scan Analytics","model_evaluation":"Model Evaluation","registry":"Registry","hitl_review":"HITL Review","compliance_audit":"Compliance & Audit"}
async def main():
    results={}
    async with async_playwright() as pw:
        b=await pw.chromium.launch(channel="chrome")
        p=await b.new_page(viewport={"width":1920,"height":1080})
        console_errs=[]
        p.on("console",lambda m: console_errs.append(m.text) if m.type=="error" else None)
        p.on("pageerror",lambda e: console_errs.append(str(e)))
        await p.goto(BASE+"/"); await p.wait_for_timeout(1500)
        if await p.locator(".soc-login").count():
            pw_in=p.locator('input[type="password"]:visible').first
            cont=pw_in.locator('xpath=ancestor::*[.//input[not(@type="password")]][1]')
            await cont.locator('input:not([type="password"]):visible').first.fill("qa_analyst_m69")
            await pw_in.fill("Qa!Passw0rd")
            await cont.locator('button:has-text("Sign in"),button[type=submit]').first.click()
            await p.wait_for_timeout(1000)
        for key,label in NAV.items():
            try:
                await p.click(f"button.pg-sidebar__item:has-text('{label}')",timeout=5000)
                await p.wait_for_timeout(1500)
                await p.evaluate(AXE)
                res=await p.evaluate("""async()=>{const r=await axe.run(document,{resultTypes:['violations']});
                  return r.violations.map(v=>({id:v.id,impact:v.impact,nodes:v.nodes.length,help:v.help}))}""")
                results[key]=res
                print(key, "violations:",len(res), [v['id'] for v in res][:6])
            except Exception as e:
                results[key]=[{"error":str(e)[:120]}]
                print(key,"ERROR",str(e)[:100])
        print("CONSOLE_ERRORS:",len(console_errs))
        for e in console_errs[:15]: print("  -",e[:160])
        json.dump({"panels":results,"console_errors":console_errs},open("../reports/m72_ui_acceptance/axe_results.json","w"),indent=1)
        await b.close()
asyncio.run(main())
