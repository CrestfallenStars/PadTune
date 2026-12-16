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

for seed in (0xffff, 0x0000):
    d = decrypt(data_raw, seed)
    print("seed=0x%04x crc=0x%04x %s" % (seed, crc16(d), "MATCH" if crc16(d) == 0xc5a1 else ""))

# brute force seed low16 (crc only depends on stream) over 0x10000..0x1FFFF etc
found = []
for seed in range(0, 0x100000):
    d = decrypt(data_raw[:0x40], seed)
    # full crc needed; do full only if quick check passes? just do full for candidates
# full scan is expensive; do targeted: try seeds 0..0xffff fully
for seed in range(0, 0x10000):
    d = decrypt(data_raw, seed)
    if crc16(d) == 0xc5a1:
        found.append(seed)
        print("FOUND seed=0x%04x" % seed)
        open(w + r"\uboot_data_plain.bin", "wb").write(d)
        break
print("done", found)
