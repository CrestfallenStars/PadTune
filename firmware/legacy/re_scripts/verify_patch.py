import sys, struct
sys.path.insert(0, r".\work")
import pi32v2isa
from jlufw import crc16, lfsr_next

w = r".\work"
u = open(w + r"\update_patched.ufw", "rb").read()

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

hdr = xcode(u[:0x40])
print("ufw chip:", hdr[0x10:0x18].split(b"\x00")[0], "count", struct.unpack_from("<H", hdr, 8)[0])
print("hdr crc stored=0x%04x calc=0x%04x" % (struct.unpack_from("<H", hdr, 0)[0], crc16(hdr[2:0x40])))

# member 0 crc
ent = xcode(u[0x40:0x90])
print("member0 crc stored=0x%04x calc=0x%04x" % (struct.unpack_from("<H", ent, 4)[0], crc16(u[0x400:0x400+0x67000])))

flash = u[0x400:0x400+0x67000]
area = decrypt(flash[0x3020:0x3020+0x63E38], 0xa80f)
print("area name:", area[0x10:0x20].split(b"\x00")[0])
print("area hdr crc stored=0x%04x calc=0x%04x" % (struct.unpack_from("<H", area, 0)[0], crc16(area[2:0x20])))
area_len = struct.unpack_from("<I", area, 8)[0]
print("area data crc stored=0x%04x calc=0x%04x (len 0x%x)" % (struct.unpack_from("<H", area, 2)[0], crc16(area[0x20:area_len]), area_len))
e2 = area[0x20:0x40]
print("app.bin entry crc stored=0x%04x calc=0x%04x" % (struct.unpack_from("<H", e2, 0)[0], crc16(e2[2:0x20])))
code_off, code_len = struct.unpack_from("<II", e2, 4)
print("code_off 0x%x len 0x%x data_crc stored=0x%04x calc=0x%04x" % (
    code_off, code_len, struct.unpack_from("<H", e2, 2)[0], crc16(area[code_off:code_off+code_len])))

t = pi32v2isa.load(w + r"\pi32v2isa\isa\pi32v2.toml")
code = area[code_off:code_off+code_len]
for off in (0x15f7e, 0x1600e):
    insn, fields, ln = pi32v2isa.decode(t, code, off)
    print("@0x%x: %s" % (off, pi32v2isa.format(insn, fields)))
