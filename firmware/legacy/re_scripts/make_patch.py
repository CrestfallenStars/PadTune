import struct
from jlufw import crc16, lfsr_next

w = r".\work"
ufw = open(w + r"\update_.ufw", "rb").read()
flash = bytearray(open(w + r"\flash.bin", "rb").read())
patched_code = open(w + r"\app_code_patched.bin", "rb").read()

def xcode(buf, seed=0xffff):
    b = bytearray(buf); v = seed
    b[0] = (~b[0]) & 0xff
    for i in range(1, len(b)):
        v = lfsr_next(v); b[i] ^= (v & 0xff)
    return bytes(b)

def decrypt(buf, seed0):
    out = bytearray(buf); st = seed0; blk = 0
    for i in range(len(out)):
        if i and i % 32 == 0:
            blk += 1
            st = seed0 ^ ((blk * 32) >> 2)
        out[i] ^= (st & 0xff)
        st = lfsr_next(st)
    return bytes(out)

AREA_OFF, AREA_LEN = 0x3020, 0x63E38
area = bytearray(decrypt(bytes(flash[AREA_OFF:AREA_OFF+AREA_LEN]), 0xa80f))

# verify original app.bin data_crc definition
code_off, code_len = 0xC0, 0x5B298
entry = area[0x20:0x40]
print("orig app.bin data_crc stored=0x%04x calc(code)=0x%04x" % (
    struct.unpack_from("<H", entry, 2)[0], crc16(bytes(area[code_off:code_off+code_len]))))

# patch code
area[code_off:code_off+code_len] = patched_code

# recompute app.bin entry data crc
new_code_crc = crc16(bytes(area[code_off:code_off+code_len]))
struct.pack_into("<H", area, 0x20 + 2, new_code_crc)
# recompute entry header crc
struct.pack_into("<H", area, 0x20, crc16(bytes(area[0x22:0x40])))

# recompute area data crc + header crc
area_len = struct.unpack_from("<I", area, 8)[0]
print("area_len", hex(area_len))
struct.pack_into("<H", area, 2, crc16(bytes(area[0x20:area_len])))
struct.pack_into("<H", area, 0, crc16(bytes(area[2:0x20])))
print("new area hdr=0x%04x data=0x%04x code=0x%04x" % (
    struct.unpack_from("<H", area, 0)[0], struct.unpack_from("<H", area, 2)[0], new_code_crc))

# encrypt back
enc = decrypt(bytes(area), 0xa80f)
flash[AREA_OFF:AREA_OFF+AREA_LEN] = enc
open(w + r"\flash_patched.bin", "wb").write(flash)

# rebuild ufw with new flash.bin member
u = bytearray(ufw)
u[0x400:0x400+0x67000] = bytes(flash)
# member 0 crc
ent_off = 0x40
ent = bytearray(xcode(u[ent_off:ent_off+0x50]))
struct.pack_into("<H", ent, 4, crc16(bytes(flash)))
u[ent_off:ent_off+0x50] = xcode(bytes(ent))
# table crc + header crc
hdr = bytearray(xcode(u[:0x40]))
count = struct.unpack_from("<H", hdr, 8)[0]
struct.pack_into("<H", hdr, 2, crc16(bytes(u[0x40:0x40+count*0x50])))
struct.pack_into("<H", hdr, 0, crc16(bytes(hdr[2:0x40])))
u[:0x40] = xcode(bytes(hdr))
open(w + r"\update_patched.ufw", "wb").write(u)
print("wrote flash_patched.bin / update_patched.ufw")
print("ufw header crc now:", hex(struct.unpack_from("<H", xcode(u[:0x40]), 0)[0]), "calc", hex(crc16(xcode(u[:0x40])[2:0x40])))
