import zlib, struct
w = r".\work"
blob = open(w + r"\embedded_blob.bin", "rb").read()
print("header magic bytes:", blob[:4].hex(), "as u32 LE 0x%08x" % struct.unpack_from("<I", blob, 0)[0])
for name, data in (
    ("whole blob", blob),
    ("header+table 0..0xC60", blob[:0xC60]),
    ("table 0x30..0xC60", blob[0x30:0xC60]),
    ("header 0..0x30", blob[:0x30]),
):
    print("%-24s crc32=0x%08x" % (name, zlib.crc32(data) & 0xFFFFFFFF))
print("header u32:", ["%08x" % x for x in struct.unpack_from("<8I", blob, 0)])
