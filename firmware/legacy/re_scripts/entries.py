p = r".\work\embedded_blob.bin"
d = open(p, "rb").read()

ENTRY = 0x210
start = 0x30
i = start
idx = 0
while i + ENTRY <= 0x1ae490 and idx < 16:
    # filename: bytes until NUL at entry start
    j = i
    name = bytearray()
    while j < i + 0x80 and d[j] != 0:
        name.append(d[j]); j += 1
    nm = name.decode("ascii", "replace")
    if not nm:
        break
    # size fields: try 4-byte LE at various offsets within entry
    fields = []
    for fo in range(0x80, 0x100, 4):
        v = int.from_bytes(d[i+fo:i+fo+4], "little")
        if 0 < v < 0x2000000:
            fields.append((hex(fo), hex(v)))
    print("entry %d @0x%x name=%r" % (idx, i, nm))
    print("   size-ish:", fields[:8])
    i += ENTRY
    idx += 1

# also dump first 0x80 of entry 2..4 raw
for k in range(1, 4):
    o = start + k*ENTRY
    print("\nentry %d raw @0x%x:" % (k, o))
    for r in range(0, 0x50, 16):
        row = d[o+r:o+r+16]
        print("  %s  %s" % (" ".join("%02x" % x for x in row), "".join(chr(x) if 32 <= x < 127 else "." for x in row)))
