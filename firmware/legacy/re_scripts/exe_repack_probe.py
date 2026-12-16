import zlib, struct

w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()
blob = bytearray(open(w + r"\embedded_blob.bin", "rb").read())
patched = open(w + r"\update_patched.ufw", "rb").read()

start = 0xc60ba4
d = zlib.decompressobj()
out = d.decompress(exe[start:])
consumed = len(exe) - start - len(d.unused_data)
print("decompressed", len(out), "consumed", consumed, "unused", len(d.unused_data))

# search for consumed/uncompressed size near stream
for val, name in ((consumed, "consumed"), (len(out), "uncompressed")):
    for endian in ("<", ">"):
        pat = struct.pack(endian + "I", val)
        idx = exe.find(pat, start - 64, start)
        print(name, val, hex(val), endian, "found at", hex(idx) if idx >= 0 else "-")

# also look at the 64 bytes before the stream as u32s
pre = exe[start-64:start]
print("pre u32 LE:", ["%08x" % struct.unpack_from("<I", pre, i)[0] for i in range(0, 64, 4)])

# modified blob
blob[0x10a600:0x10a600+len(patched)] = patched
new = zlib.compress(bytes(blob), 9)
print("orig compressed", consumed, "new compressed", len(new), "diff", len(new) - consumed)
