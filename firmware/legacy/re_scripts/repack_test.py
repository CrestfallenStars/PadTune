import struct
from jlufw import crc16, lfsr_next

w = r".\work"
ufw = open(w + r"\update_.ufw", "rb").read()
flash = open(w + r"\flash.bin", "rb").read()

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

# --- header/table round-trip ---
hdr = xcode(ufw[:0x40])
count = struct.unpack_from("<H", hdr, 8)[0]
print("count", count)

# rebuild table entries (decode->encode) and compare
tbl_ok = True
for k in range(count):
    off = 0x40 + k * 0x50
    ent = ufw[off:off+0x50]
    dec = xcode(ent)
    enc = xcode(dec)
    if enc != ent:
        tbl_ok = False
        print("entry", k, "round-trip FAIL")
print("table entries round-trip:", tbl_ok)

# rebuild header: recompute CRCs and compare
hdr2 = bytearray(hdr)
tbl = ufw[0x40:0x40 + count * 0x50]
struct.pack_into("<H", hdr2, 2, crc16(tbl))
struct.pack_into("<H", hdr2, 0, crc16(hdr2[2:0x40]))
enc = xcode(bytes(hdr2))
print("header rebuild matches:", enc == ufw[:0x40])
print("  orig hdr crc=0x%04x calc=0x%04x" % (struct.unpack_from("<H", hdr, 0)[0], crc16(hdr[2:0x40])))

# --- member crc check ---
ent0 = xcode(ufw[0x40:0x90])
crc_stored = struct.unpack_from("<H", ent0, 4)[0]
print("member0 crc stored=0x%04x calc=0x%04x" % (crc_stored, crc16(ufw[0x400:0x400+0x67000])))

# --- area round-trip ---
area = flash[0x3020:0x3020+0x63E38]
plain = decrypt(area, 0xa80f)
back = decrypt(plain, 0xa80f)
print("area round-trip:", back == area)
