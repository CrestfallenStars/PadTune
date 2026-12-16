import re
exe = open(r".\work\t3pro_updater_packed.exe","rb").read()
for a,b in ((0x88c380,0x88c530),(0x8998e0,0x899ae0)):
    print("==== 0x%x..0x%x ====" % (a,b))
    for m in re.finditer(rb"[ -~]{4,}", exe[a:b]):
        print("0x%06x %r" % (a+m.start(), m.group()))
