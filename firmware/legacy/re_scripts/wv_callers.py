import struct
w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()

TARGET = 0xb6d8a0
hits = []
for i in range(0x400, 0x88b000 - 5):
    if exe[i] == 0xE8:
        rel = struct.unpack_from("<i", exe, i+1)[0]
        va = 0x400000 + 0x1000 + (i - 0x400)
        if (va + 5 + rel) & 0xFFFFFFFF == TARGET:
            hits.append(i)
print("call sites to thunk:", [hex(h) for h in hits])
for h in hits:
    va = 0x400000 + 0x1000 + (h - 0x400)
    print("  file 0x%x VA 0x%x" % (h, va))
