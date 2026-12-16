import hashlib,os
p=os.path.abspath("../extension")
def ext_id(path):
    h=hashlib.sha256(path.encode()).digest()[:16]
    return ''.join(chr(ord('a')+(b>>4))+chr(ord('a')+(b&15)) for b in h)
for v in [p, p.replace(os.sep,'/'), p.lower()]:
    print(repr(v),'->',ext_id(v))
