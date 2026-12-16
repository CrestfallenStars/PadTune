import collections, math

p = r".\work\embedded_blob.bin"
d = open(p, "rb").read()

fw = d[0x66800:0x10A600]
ufw = d[0x10A600:0x1ae4a0]
open(r".\work\jl_isd.fw", "wb").write(fw)
open(r".\work\update_.ufw", "wb").write(ufw)
print("jl_isd.fw", len(fw), "update_.ufw", len(ufw))

def ent(x):
    c = collections.Counter(x); n = len(x)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

for name, x in (("jl_isd.fw", fw), ("update_.ufw", ufw)):
    print("\n==", name, "entropy=%.3f" % ent(x))
    print("head:", x[:48].hex())
    for k in (b"JLUFW", b"AC695", b"G560159", b"JL", b"uboot", b"app"):
        print("  ", k, "at", hex(x.find(k)) if x.find(k) >= 0 else "not found")
    # first 0x40 ascii
    print("  ascii:", "".join(chr(c) if 32 <= c < 127 else "." for c in x[:48]))
