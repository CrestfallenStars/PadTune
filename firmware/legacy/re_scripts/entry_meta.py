p = r".\work\embedded_blob.bin"
d = open(p, "rb").read()

names = ["data\\bt_update_.bin", "data\\config.ini", "data\\isd_config.ini",
         "data\\jl_isd.fw", "data\\update_.ufw", "tail.bin"]
start = 0x30
ENTRY = 0x210

for k in range(6):
    o = start + k * ENTRY
    tail = d[o+0x1d0:o+0x210]
    print("\nentry %d (%s) tail 0x1d0-0x210:" % (k, names[k]))
    print("  hex:", " ".join("%02x" % x for x in tail))
    vals = []
    for i in range(0, len(tail) - 3, 4):
        vals.append(int.from_bytes(tail[i:i+4], "little"))
    print("  u32 LE:", " ".join("0x%x" % v for v in vals))
