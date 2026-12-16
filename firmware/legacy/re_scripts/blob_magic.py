import zlib, hashlib, struct
w = r".\work"
blob = open(w + r"\embedded_blob.bin", "rb").read()
target = 0x5484E0E0
print("target 0x%08X" % target)

# crc32 variants
def crc32_bzip2(data):
    poly = 0x04C11DB7
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b << 24
        for _ in range(8):
            crc = ((crc << 1) ^ poly) & 0xFFFFFFFF if crc & 0x80000000 else (crc << 1) & 0xFFFFFFFF
    return crc ^ 0xFFFFFFFF

def crc32_plain(data):
    poly = 0x04C11DB7
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b << 24
        for _ in range(8):
            crc = ((crc << 1) ^ poly) & 0xFFFFFFFF if crc & 0x80000000 else (crc << 1) & 0xFFFFFFFF
    return crc

cands = {
    "zlib.crc32": zlib.crc32(blob) & 0xFFFFFFFF,
    "crc32 init0": zlib.crc32(blob, 0) & 0xFFFFFFFF,
    "crc32_bzip2": crc32_bzip2(blob),
    "crc32_plain": crc32_plain(blob),
    "md5[:4] le": struct.unpack("<I", hashlib.md5(blob).digest()[:4])[0],
    "sha1[:4] le": struct.unpack("<I", hashlib.sha1(blob).digest()[:4])[0],
    "sha256[:4] le": struct.unpack("<I", hashlib.sha256(blob).digest()[:4])[0],
    "adler32": zlib.adler32(blob) & 0xFFFFFFFF,
}
for k, v in cands.items():
    print("%-14s 0x%08X %s" % (k, v, "MATCH" if v == target else ""))
