from jlufw import crc16, lfsr_next

w = r".\work"
flash = open(w + r"\flash.bin", "rb").read()
ub = flash[0xC0:0xC0+0x1FE8]

def dec_block(seed):
    out = bytearray(ub[:32]); st = seed
    out[0] ^= st & 0xff
    for i in range(1, 32):
        st = lfsr_next(st); out[i] ^= (st & 0xff)
    return out

hits = []
for seed in range(0, 0x200000):
    b = dec_block(seed)
    if (b[14] | (b[15] << 8)) == crc16(b[0:14]):
        name = ""
        hits.append((seed, bytes(b[:16])))
        print("seed=0x%06x hdr=%s count=%d size=0x%x load=0x%x off=0x%x" % (
            seed, b[:16].hex(), b[0] | (b[1] << 8), b[2] | (b[3] << 8),
            int.from_bytes(b[4:8], "little"), int.from_bytes(b[8:12], "little")))
        if len(hits) >= 10:
            break
print("done hits", len(hits))
