w = r".\work"
path = r"%LOCALAPPDATA%\Programs\GameSir Connect\resources\dfu\packages\pc_update_GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.bin"
b = open(path, "rb").read()
area_len = 0x63E38
tail = b[area_len:]
print("tail len 0x%x" % len(tail))
for i in range(0, len(tail), 16):
    row = tail[i:i+16]
    print("%04x  %s  %s" % (i, " ".join("%02x" % x for x in row), "".join(chr(x) if 32 <= x < 127 else "." for x in row)))
