import struct
exe = open(r".\work\t3pro_updater_packed.exe","rb").read()
for name, pat in (("JLFW", b"JLFW"), ("JL_FW", b"JL_FW"), ("JL_ZIP", b"JL_ZIP")):
    hits = []
    i = exe.find(pat)
    while i >= 0 and len(hits) < 20:
        hits.append(i); i = exe.find(pat, i+1)
    print(name, [hex(h) for h in hits])
# as immediate u32
for name, v in (("JLFW u32", 0x4A4C4657),):
    pat = struct.pack("<I", v)
    hits = [i for i in range(0x400,0x88b000-3) if exe[i:i+4]==pat]
    print(name, [hex(h) for h in hits[:10]])
