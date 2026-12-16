import zlib, lzma

base = r"%LOCALAPPDATA%\Programs\GameSir Connect\resources\dfu\packages" + "\\"
b = open(base + "pc_update_GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.bin", "rb").read()

# try decompressing at 4KB boundaries and 0x100 boundaries
def try_at(off, data):
    out = []
    # raw deflate
    try:
        d = zlib.decompressobj(-15)
        o = d.decompress(data, 65536)
        if len(o) > 256: out.append(("deflate", len(o), o[:32]))
    except Exception: pass
    # zlib
    try:
        d = zlib.decompressobj()
        o = d.decompress(data, 65536)
        if len(o) > 256: out.append(("zlib", len(o), o[:32]))
    except Exception: pass
    # lzma raw (props 5D)
    if len(data) > 5 and data[0] == 0x5D:
        try:
            flt = [{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 23, "lc": 3, "lp": 0, "pb": 2}]
            d = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=flt)
            o = d.decompress(data[5:], 65536)
            if len(o) > 256: out.append(("lzma", len(o), o[:32]))
        except Exception: pass
    return out

hits = 0
for step in (4096, 256):
    for off in range(0, min(len(b), 0x64000), step):
        r = try_at(off, b[off:])
        for kind, ln, head in r:
            print("HIT off=0x%x kind=%s out=%d head=%r" % (off, kind, ln, head))
            hits += 1
        if hits > 10: break
    if hits > 10: break
print("done hits=", hits)
