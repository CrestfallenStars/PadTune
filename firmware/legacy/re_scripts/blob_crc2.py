import struct, zlib
from jlufw import crc16

w = r".\work"
blob = open(w + r"\embedded_blob.bin", "rb").read()

# files: (name, offset, size) — from header + record meta (shifted)
files = [
    ("bt_update_.bin", 0x1200, 0x63E38),
    ("config.ini", 0x65200, 0x507),
    ("isd_config.ini", 0x65800, 0xE92),
    ("jl_isd.fw", 0x66800, 0xA3E00),
    ("update_.ufw", 0x10A600, 0xA3EA0),
    ("tail.bin", 0x1AE600, 0x40),
]
for name, off, size in files:
    data = blob[off:off+size]
    print("%-16s off=0x%06x size=0x%06x crc16=0x%04x crc32=0x%08x" % (
        name, off, size, crc16(data), zlib.crc32(data) & 0xFFFFFFFF))

print()
for k in range(6):
    base = 0x30 + k*0x210
    name = blob[base:base+0x200].split(b"\x00")[0].decode("latin1")
    meta = blob[base+0x200:base+0x210]
    f1 = struct.unpack_from("<I", meta, 0)[0]
    print("[%d] %-28s f1=0x%08x  u16lo=0x%04x u16hi=0x%04x" % (k, name, f1, f1 & 0xffff, f1 >> 16))
