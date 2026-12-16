import struct, zlib
w = r".\work"
blob = open(w + r"\embedded_blob.bin", "rb").read()
count = struct.unpack_from("<I", blob, 4)[0]
print("count", count, "total", hex(struct.unpack_from("<I", blob, 8)[0]))
for k in range(count):
    base = 0x30 + k*0x210
    name = blob[base:base+0x200].split(b"\x00")[0].decode("latin1")
    meta = blob[base+0x200:base+0x210]
    print("[%d] base=0x%x name=%-28r meta=%s" % (k, base, name, meta.hex()))
    # show as u32s
    print("     u32:", ["%08x" % struct.unpack_from("<I", meta, i)[0] for i in range(0, 16, 4)])
