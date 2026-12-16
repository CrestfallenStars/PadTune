import struct
from jlufw import crc16, lfsr_next

flash = open(r".\work\flash.bin", "rb").read()

def xcode(buf, seed=0xffff):
    b = bytearray(buf); v = seed
    b[0] = (~b[0]) & 0xff
    for i in range(1, len(b)):
        v = lfsr_next(v); b[i] ^= (v & 0xff)
    return bytes(b)

for off in (0x3020, 0x3040, 0x3060, 0x3080, 0x3000):
    ent = xcode(flash[off:off+32])
    stored = ent[0] | (ent[1] << 8)
    ok = stored == crc16(ent[2:32])
    name = ent[16:32].split(b"\x00")[0]
    print("@0x%x crc_ok=%s name=%r head=%s" % (off, ok, name, ent[:16].hex()))

print("\n-- scan 0x3000-0x3200 for decodable entries --")
for off in range(0x3000, 0x3200, 0x20):
    ent = xcode(flash[off:off+32])
    stored = ent[0] | (ent[1] << 8)
    if stored == crc16(ent[2:32]):
        name = ent[16:32].split(b"\x00")[0]
        doff, dsize = struct.unpack_from("<II", ent, 4)
        print("@0x%x name=%r data_off=0x%x size=0x%x attr=0x%02x" % (off, name, doff, dsize, ent[12]))
