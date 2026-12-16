import zlib
w = r".\work"
packed = open(r"%USERPROFILE%\Desktop\T3Pro-FW\GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe", "rb").read()
unpacked = open(w + r"\embedded_blob.bin", "rb").read()
print("packed len", len(packed), "unpacked blob len", len(unpacked))

# find zlib streams in packed
hits = []
for i in range(len(packed)-2):
    if packed[i] == 0x78 and packed[i+1] in (0x01, 0x9c, 0xda):
        hits.append(i)
print("zlib-like headers:", [hex(h) for h in hits[:10]], "total", len(hits))

for h in hits[:5]:
    try:
        d = zlib.decompressobj()
        out = d.decompress(packed[h:])
        print("at 0x%x -> %d bytes, matches unpacked blob: %s" % (h, len(out), out == unpacked))
    except Exception as e:
        print("at 0x%x fail %s" % (h, e))
