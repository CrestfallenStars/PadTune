import zlib, math, collections

p = r".\work\t3pro_updater_packed.exe"
b = open(p, "rb").read()
off = 0xc60ba4
d = zlib.decompressobj().decompress(b[off:], 4_000_000)
out = r".\work\embedded_blob.bin"
open(out, "wb").write(d)
print("len", len(d))
print("head64", d[:64].hex())
print("head_ascii", bytes([x if 32 <= x < 127 else 46 for x in d[:64]]))

def ent(x):
    c = collections.Counter(x); n = len(x)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
print("entropy", round(ent(d), 3))
print("printable ratio", round(sum(1 for x in d if 32 <= x < 127)/len(d), 3))

# search for product id / strings
for k in (b"G560159", b"G560163", b"G_For_T3P", b"V2.06", b"JLUFW", b"pc_update"):
    print(k, "at", d.find(k))

# first 256 bytes hexdump
for i in range(0, 256, 16):
    row = d[i:i+16]
    print("%04x  %s  %s" % (i, " ".join("%02x" % x for x in row), "".join(chr(x) if 32 <= x < 127 else "." for x in row)))
