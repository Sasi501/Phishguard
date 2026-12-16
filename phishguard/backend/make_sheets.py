import os, sys
from PIL import Image, ImageDraw
SRC="../reports/m70_full_ui_completion/shots/"
OUT="../reports/m71_accessibility_ux/contact_sheets/"
os.makedirs(OUT, exist_ok=True)
VIEWPORTS=["1920x1080","1440x900","1366x768","1024x768","768x1024","390x844"]
TW,TH,LH=480,270,22   # thumb size + label height
COLS=4
for vp in VIEWPORTS:
    files=sorted(f for f in os.listdir(SRC) if f.startswith(vp+"_") and f.endswith(".png"))
    if not files: continue
    rows=(len(files)+COLS-1)//COLS
    sheet=Image.new("RGB",(COLS*TW,rows*(TH+LH)),(11,18,32))
    d=ImageDraw.Draw(sheet)
    for i,f in enumerate(files):
        im=Image.open(os.path.join(SRC,f)).convert("RGB")
        im.thumbnail((TW,TH))
        x=(i%COLS)*TW; y=(i//COLS)*(TH+LH)
        sheet.paste(im,(x,y))
        label=f[len(vp)+1:-4].replace("_"," ")
        d.text((x+6,y+TH+4),label,fill=(139,152,184))
    out=os.path.join(OUT,f"contact_{vp}.png")
    sheet.save(out)
    print(out,len(files),"panels")
