import zlib, struct
w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()
blob = open(w + r"\embedded_blob.bin", "rb").read()

start = 0xc60ba4
d = zlib.decompressobj(); d.decompress(exe[start:]); n = len(exe)-start-len(d.unused_data)
comp = exe[start:start+n]

targets = {0x5484E0E0, 0xE0E08454}
def show(name, data):
    v = zlib.crc32(data) & 0xFFFFFFFF
    mark = " <== MATCH" if v in targets else ""
    print("%-28s crc32=0x%08x%s" % (name, v, mark))

show("decompressed blob", blob)
show("compressed stream", comp)
show("blob header 0..0x30", blob[:0x30])
show("blob table 0x30..0xC60", blob[0x30:0xC60])
show("ufw region", blob[0x10a600:0x10a600+0xa3ea0])

# search exe for the error string
for pat in (b"Program data corruption", "Program data corruption".encode("utf-16-le"), b"corruption", b"data corruption"):
    idx = exe.find(pat)
    print(pat[:30], "at", hex(idx) if idx >= 0 else "not found")
