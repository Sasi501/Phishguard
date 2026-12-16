import re, subprocess, sys, time
ADB = r"C:\Users\sasim\AppData\Local\Android\Sdk\platform-tools\adb.exe"
DUMP = r"D:\Works\phishguard\ui_dump.xml"

def sh(*args):
    return subprocess.run([ADB, "shell"] + list(args), capture_output=True, text=True).stdout

def dump():
    sh("uiautomator dump //sdcard//ui.xml")
    subprocess.run([ADB, "pull", "//sdcard//ui.xml", DUMP], capture_output=True)
    return open(DUMP, encoding="utf-8", errors="replace").read()

def nodes(xml=None):
    x = xml or dump()
    out = []
    for m in re.finditer(r"<node[^>]*>", x):
        tag = m.group(0)
        t = re.search(r'text="([^"]*)"', tag)
        d = re.search(r'content-desc="([^"]*)"', tag)
        b = re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', tag)
        c = re.search(r'class="([^"]*)"', tag)
        label = ((t.group(1) if t else "") or (d.group(1) if d else "")).strip()
        if b:
            x1,y1,x2,y2 = map(int, b.groups())
            out.append({"label": label, "cx": (x1+x2)//2, "cy": (y1+y2)//2,
                        "cls": c.group(1).split(".")[-1] if c else "", "editable": "EditText" in tag})
    return out

def tap(x, y):
    sh("input tap", str(x), str(y)); time.sleep(1.2)

def tap_label(label, contains=True):
    for n in nodes():
        if (label.lower() in n["label"].lower()) if contains else (n["label"] == label):
            tap(n["cx"], n["cy"]); return n["label"]
    return None

def type_text(s):
    # adb input text needs escaping for special chars
    esc = s.replace(" ", "%s").replace("&","\&").replace("'","\'")
    sh("input text", esc)

def show():
    for n in nodes():
        if n["label"]:
            print(f'{n["label"][:60]:<62}| ({n["cx"]},{n["cy"]}) {n["cls"]}')
