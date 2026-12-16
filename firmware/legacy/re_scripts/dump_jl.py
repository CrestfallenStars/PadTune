p = r".\work\jl_isd.fw"
d = open(p, "rb").read()

def dump(off, n, label):
    print("\n--- %s @0x%x ---" % (label, off))
    for i in range(off, min(len(d), off+n), 16):
        row = d[i:i+16]
        print("%06x  %s  %s" % (i, " ".join("%02x" % x for x in row), "".join(chr(x) if 32 <= x < 127 else "." for x in row)))

dump(0x3f0, 0x60, "G560159 area")
dump(0x7ff0, 0x60, "JL magic area")
dump(0x67620, 0x80, "AC695 area")
dump(0x67930, 0x80, "uboot area")
dump(0x682a0, 0x60, "app area")
