import struct
from jlufw import crc16, lfsr_next

flash = open(r".\work\flash.bin", "rb").read()

def decrypt(buf, seed0):
    out = bytearray(buf); st = seed0; blk = 0
    for i in range(len(out)):
        if i and i % 32 == 0:
            blk += 1
            st = seed0 ^ ((blk * 32) >> 2)
        out[i] ^= (st & 0xff)
        st = lfsr_next(st)
    return bytes(out)

area = flash[0x3020:0x3020+0x63E38]
plain = decrypt(area, 0xa80f)
open(r".\work\app_area.bin", "wb").write(plain)

print("area len", len(plain))
print("head:", plain[:32].hex())
name = plain[0x10:0x20].split(b"\x00")[0]
print("name:", name)
hdr_crc = plain[0] | (plain[1] << 8)
print("hdr crc stored=0x%04x calc=0x%04x" % (hdr_crc, crc16(plain[2:0x20])))
area_len = struct.unpack_from("<I", plain, 8)[0]
print("area_len=0x%x" % area_len)
data_crc = plain[2] | (plain[3] << 8)
print("data crc stored=0x%04x calc=0x%04x" % (data_crc, crc16(plain[0x20:area_len])))

# app.bin entry at 0x20
ent = plain[0x20:0x40]
print("\napp.bin entry:", ent.hex())
print("  name:", ent[16:32].split(b"\x00")[0])
print("  hdr_crc=0x%04x calc=0x%04x" % (ent[0] | (ent[1] << 8), crc16(ent[2:0x20])))
doff, dsize = struct.unpack_from("<II", ent, 4)
print("  code_off=0x%x code_len=0x%x" % (doff, dsize))

