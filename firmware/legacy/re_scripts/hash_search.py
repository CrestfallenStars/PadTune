import zlib, hashlib, struct
w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()
blob = open(w + r"\embedded_blob.bin", "rb").read()
ufw = open(w + r"\update_.ufw", "rb").read()

start = 0xc60ba4
d = zlib.decompressobj(); d.decompress(exe[start:]); n = len(exe)-start-len(d.unused_data)
stream = exe[start:start+n]

def crc_variants(data):
    out = {}
    out["crc32"] = zlib.crc32(data) & 0xFFFFFFFF
    out["adler32"] = zlib.adler32(data) & 0xFFFFFFFF
    # init 0
    out["crc32_init0"] = zlib.crc32(data, 0) & 0xFFFFFFFF
    return out

datasets = {"blob": blob, "stream": stream, "ufw": ufw}
for name, data in datasets.items():
    print("==", name, "len", len(data))
    for k, v in crc_variants(data).items():
        pat = struct.pack("<I", v)
        hit = exe.find(pat)
        print("  %-12s 0x%08x in_exe=%s" % (k, v, hex(hit) if hit >= 0 else "-"))
    for algo in ("md5", "sha1", "sha256"):
        h = hashlib.new(algo, data).digest()
        hit = exe.find(h)
        print("  %-12s %s in_exe=%s" % (algo, h.hex()[:16], hex(hit) if hit >= 0 else "-"))
