from jlufw import crc16, lfsr_next

w = r".\work"
flash = open(w + r"\flash.bin", "rb").read()
ub = flash[0xC0:0xC0+0x1FE8]

def decrypt(buf, seed0):
    out = bytearray(buf); st = seed0; blk = 0
    for i in range(len(out)):
        if i and i % 32 == 0:
            blk += 1
            st = seed0 ^ ((blk * 32) >> 2)
        out[i] ^= (st & 0xff)
        st = lfsr_next(st)
    return bytes(out)

plain = decrypt(ub, 0xffff)
hdr = plain[:16]
count = hdr[0] | (hdr[1] << 8)
size = hdr[2] | (hdr[3] << 8)
load = int.from_bytes(hdr[4:8], "little")
off = int.from_bytes(hdr[8:12], "little")
data_crc = hdr[12] | (hdr[13] << 8)
hdr_crc = hdr[14] | (hdr[15] << 8)
print("BANKCB count=%d size=0x%x load=0x%x off=0x%x data_crc=0x%04x hdr_crc=0x%04x (calc 0x%04x)" % (
    count, size, load, off, data_crc, hdr_crc, crc16(hdr[0:14])))
data = plain[off:off+size]
print("data len", len(data), "crc=0x%04x %s" % (crc16(data), "MATCH" if crc16(data) == data_crc else "MISMATCH"))
open(w + r"\uboot_plain.bin", "wb").write(plain)
print("head:", plain[:48].hex())
import re
runs = re.findall(rb"[ -~]{6,}", plain)
print("runs:", len(runs), runs[:8])
