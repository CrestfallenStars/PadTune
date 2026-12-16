import zlib, hashlib, struct
w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()

secs = {".text": (0x400, 0x88ac00), ".rdata": (0x88b000, 0x369e00), ".data": (0xbf4e00, 0x1c200)}
for name, (off, size) in secs.items():
    data = exe[off:off+size]
    for algo in ("crc32", "adler32", "md5", "sha1"):
        if algo == "crc32": v = zlib.crc32(data) & 0xFFFFFFFF; pat = struct.pack("<I", v); desc = "0x%08x" % v
        elif algo == "adler32": v = zlib.adler32(data) & 0xFFFFFFFF; pat = struct.pack("<I", v); desc = "0x%08x" % v
        else: h = hashlib.new(algo, data).digest(); pat = h; desc = h.hex()[:16]
        hit = exe.find(pat)
        # skip hits inside the same section (coincidence) unless in .data/code
        print("%-7s %-8s %s in_exe=%s" % (name, algo, desc, hex(hit) if hit >= 0 else "-"))
