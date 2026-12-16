from jlufw import crc16, lfsr_next

w = r".\work"
flash = open(w + r"\flash.bin", "rb").read()
ub = flash[0xC0:0xC0+0x1FE8]
data_raw = ub[0x10:0x10+0x1FD8]

def decrypt(buf, seed0):
    out = bytearray(buf); st = seed0; blk = 0
    for i in range(len(out)):
        if i and i % 32 == 0:
            blk += 1
            st = seed0 ^ ((blk * 32) >> 2)
        out[i] ^= (st & 0xff)
        st = lfsr_next(st)
    return bytes(out)

def xcode(buf, seed=0xffff):
    b = bytearray(buf); v = seed
    b[0] = (~b[0]) & 0xff
    for i in range(1, len(b)):
        v = lfsr_next(v); b[i] ^= (v & 0xff)
    return bytes(b)

print("raw crc=0x%04x" % crc16(data_raw))
for seed in (0xffff, 0x0000, 0x180f, 0xa80f, 0x7a00, 0x1234):
    d = decrypt(data_raw, seed)
    print("block seed=0x%04x crc=0x%04x" % (seed, crc16(d)))
for seed in (0xffff, 0x0000, 0x180f):
    d = xcode(data_raw, seed)
    print("xcode seed=0x%04x crc=0x%04x" % (seed, crc16(d)))
