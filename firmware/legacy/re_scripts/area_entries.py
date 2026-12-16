import struct
from jlufw import crc16

area = open(r".\work\app_area.bin", "rb").read()

print("area len 0x%x" % len(area))
off = 0x20
for k in range(16):
    ent = area[off:off+32]
    stored = ent[0] | (ent[1] << 8)
    ok = stored == crc16(ent[2:0x20])
    d_crc = ent[2] | (ent[3] << 8)
    doff, dsize = struct.unpack_from("<II", ent, 4)
    attr, resvd, idx = ent[12], ent[13], struct.unpack_from("<H", ent, 14)[0]
    name = ent[16:32].split(b"\x00")[0].decode("latin1", "replace")
    print("@0x%03x ok=%s name=%-16r off=0x%-6x size=0x%-6x attr=0x%02x idx=%d" % (off, ok, name, doff, dsize, attr, idx))
    if not ok:
        break
    off += 32
print("list end 0x%x" % off)
