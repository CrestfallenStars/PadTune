import struct

w = r".\work"
u = open(w + r"\update_.ufw", "rb").read()
ota = u[0x682a0:0x682a0+0x35afa]

blk = 0x100 + 0x20
csize, usize = struct.unpack_from("<II", ota, blk)
src = ota[blk+8:blk+8+csize]

def analyze(src, usize, dict_len):
    buf = bytearray(dict_len)
    i = 0; n = len(src); refs = []
    while i < n:
        token = src[i]; i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                b = src[i]; i += 1; lit += b
                if b != 255: break
        buf += src[i:i+lit]; i += lit
        if i >= n: break
        off = src[i] | (src[i+1] << 8); i += 2
        mlen = token & 0xf
        if mlen == 15:
            while True:
                b = src[i]; i += 1; mlen += b
                if b != 255: break
        mlen += 4
        start = len(buf) - off
        outpos = len(buf) - dict_len
        refs.append((outpos, off, mlen, outpos - off))
        for k in range(mlen):
            buf.append(buf[start + k])
    return refs

refs = analyze(src, usize, 0x10000)
neg = [r for r in refs if r[3] < 0]
print("matches:", len(refs), "dict refs:", len(neg))
if neg:
    print("most negative ref:", min(r[3] for r in neg))
    print("first 10 dict refs:", neg[:10])
print("max offset:", max(r[1] for r in refs))
print("first matches:", refs[:8])
