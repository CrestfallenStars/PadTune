from jlufw import crc16, lfsr_next

w = r".\work"
flash = open(w + r"\flash.bin", "rb").read()
ub = flash[0xC0:0xC0+0x1FE8]

hdr = ub[:16]
count = hdr[0] | (hdr[1] << 8)
size = hdr[2] | (hdr[3] << 8)
load = int.from_bytes(hdr[4:8], "little")
off = int.from_bytes(hdr[8:12], "little")
data_crc = hdr[12] | (hdr[13] << 8)
print("BANKCB count=%d size=0x%x load=0x%x off=0x%x data_crc=0x%04x" % (count, size, load, off, data_crc))

data = ub[off:off+size]
print("data len", len(data), "raw crc=0x%04x" % crc16(data))

def xcode(buf, seed=0xffff, invert=True):
    b = bytearray(buf); v = seed
    if invert: b[0] = (~b[0]) & 0xff
    for i in range(1, len(b)):
        v = lfsr_next(v); b[i] ^= (v & 0xff)
    return bytes(b)

for seed in (0xffff, 0x0000):
    for inv in (True, False):
        d = xcode(data, seed, inv)
        print("seed=0x%04x inv=%s crc=0x%04x %s" % (seed, inv, crc16(d), "MATCH" if crc16(d) == data_crc else ""))
        if crc16(d) == data_crc:
            open(w + r"\uboot_code.bin", "wb").write(d)
            print("saved uboot_code.bin", d[:32].hex())
