import collections, math

p = r".\work\embedded_blob.bin"
d = open(p, "rb").read()
print("blob len", len(d))

# find markers
for k in (b"JLUFW", b"data\\", b"bt_update", b"uboot", b"app", b"G560159", b"G_For_T3P", b"V2.06"):
    pos = []
    i = d.find(k)
    while i >= 0 and len(pos) < 5:
        pos.append(i); i = d.find(k, i+1)
    print(k, [hex(x) for x in pos])

# compare with the app .bin
binp = r"%LOCALAPPDATA%\Programs\GameSir Connect\resources\dfu\packages\pc_update_GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.bin"
b = open(binp, "rb").read()
print("bin len", len(b))
best = None
for off in range(0, 0x2000):
    if d[off:off+32] == b[:32]:
        best = off; break
print("bin prefix found in blob at:", best)
if best is not None:
    same = sum(1 for i in range(len(b)) if d[best+i] == b[i])
    print("identical bytes over bin length:", same, "/", len(b), "=", round(100.0*same/len(b), 2), "%")

# dump around JLUFW
j = d.find(b"JLUFW")
print("\n--- around JLUFW (0x%x) ---" % j)
s = max(0, j-96)
for i in range(s, min(len(d), j+96), 16):
    row = d[i:i+16]
    print("%06x  %s  %s" % (i, " ".join("%02x" % x for x in row), "".join(chr(x) if 32 <= x < 127 else "." for x in row)))

# header dump
print("\n--- header 0x00-0x60 ---")
for i in range(0, 0x60, 16):
    row = d[i:i+16]
    print("%06x  %s  %s" % (i, " ".join("%02x" % x for x in row), "".join(chr(x) if 32 <= x < 127 else "." for x in row)))
