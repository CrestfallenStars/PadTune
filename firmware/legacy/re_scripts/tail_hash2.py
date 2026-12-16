import hashlib, zlib
w = r".\work"
blob = open(w + r"\embedded_blob.bin", "rb").read()
tail = blob[0x1ae600:0x1ae600+0x40]
h1, h2 = tail[0:20], tail[20:40]
print("h1", h1.hex())
print("h2", h2.hex())

files = [
    ("bt", blob[0x1200:0x1200+0x63E38]),
    ("cfg", blob[0x65200:0x65200+0x507]),
    ("isd", blob[0x65800:0x65800+0xE92]),
    ("jl", blob[0x66800:0x66800+0xA3E00]),
    ("ufw", blob[0x10A600:0x10A600+0xA3EA0]),
]
cands = {}
for name, d in files:
    cands[name] = d
cands["all_files_cat"] = b"".join(d for _, d in files)
cands["blob_full"] = blob
cands["blob_0_1200"] = blob[:0x1200]
cands["blob_1200_1ae600"] = blob[0x1200:0x1AE600]
cands["blob_minus_tail"] = blob[:0x1AE600]
cands["blob_zero_tail"] = blob[:0x1AE600] + b"\x00"*0x40
cands["ufw_hdr"] = blob[0x10A600:0x10A600+0x40]
cands["table"] = blob[0x00:0x1AE60]

for name, d in cands.items():
    for algo in ("sha1", "sha256", "md5", "sha512"):
        h = hashlib.new(algo, d).digest()
        if h[:20] in (h1, h2):
            print("MATCH", name, algo, h.hex())
    # crc32 of data as 4 bytes somewhere in tail
    v = zlib.crc32(d) & 0xFFFFFFFF
    if v.to_bytes(4, "little") in (h1[:4], h2[:4], h1[16:20], h2[16:20]):
        print("CRC32-ish", name, hex(v))
print("done")
