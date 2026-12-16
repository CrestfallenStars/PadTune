import re
exe = open(r".\work\t3pro_updater_packed.exe","rb").read()
for kw in (b"*.fw", b".fw\x00", b"Firmware File", b"firmware file", b"Open Firmware", b"JL_PACKAGE", b"hasTailInfo", b"makeTailInfo", b"JL_PACKAGE_ZIP", b"JlFw", b"jl_fw"):
    idx = [m.start() for m in re.finditer(re.escape(kw), exe)][:6]
    print(kw, [hex(i) for i in idx])
