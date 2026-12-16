d = open(r".\work\update_.ufw", "rb").read()
ota = d[0x682a0:0x682a0+0x35afa]
print("ota head:", ota[:32].hex())
print("ascii:", "".join(chr(x) if 32 <= x < 127 else "." for x in ota[:32]))

def lz4_block(src, maxout=1 << 22):
    out = bytearray(); i = 0; n = len(src)
    while i < n:
        token = src[i]; i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                b = src[i]; i += 1; lit += b
                if b != 255: break
        out += src[i:i+lit]; i += lit
        if i >= n: break
        off = src[i] | (src[i+1] << 8); i += 2
        if off == 0: break
        mlen = token & 0xf
        if mlen == 15:
            while True:
                b = src[i]; i += 1; mlen += b
                if b != 255: break
        mlen += 4
        start = len(out) - off
        if start < 0: raise ValueError("bad offset at i=%d out=%d" % (i, len(out)))
        for k in range(mlen): out.append(out[start+k])
        if len(out) > maxout: break
    return bytes(out)

for off in (0, 4, 8, 16):
    try:
        out = lz4_block(ota[off:])
        print("off=%d -> %d bytes head=%r" % (off, len(out), out[:32]))
    except Exception as e:
        print("off=%d fail: %s" % (off, e))
