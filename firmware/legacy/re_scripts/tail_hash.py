import hashlib
w = r".\work"
blob = open(w + r"\embedded_blob.bin", "rb").read()
tail = blob[0x1ae600:0x1ae600+0x40]
h1 = tail[0:20]
h2 = tail[20:40]
print("tail h1:", h1.hex())
print("tail h2:", h2.hex())

files = [
    ("bt_update_.bin", 0x1200, 0x63E38),
    ("config.ini", 0x65200, 0x507),
    ("isd_config.ini", 0x65800, 0xE92),
    ("jl_isd.fw", 0x66800, 0xA3E00),
    ("update_.ufw", 0x10A600, 0xA3EA0),
    ("tail.bin", 0x1AE600, 0x40),
    ("whole blob", 0, len(blob)),
    ("blob up to tail", 0, 0x1AE600),
]
for name, off, size in files:
    d = blob[off:off+size]
    for algo in ("sha1", "sha256", "md5"):
        h = hashlib.new(algo, d).digest()
        if h[:20] == h1 or h[:20] == h2:
            print("MATCH", name, algo, h.hex())
    # also crc32
    import zlib
    v = zlib.crc32(d) & 0xFFFFFFFF
    if v.to_bytes(4, "little") in (h1[:4], h2[:4]):
        print("crc-ish", name, hex(v))
