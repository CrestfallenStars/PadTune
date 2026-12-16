import struct

d = open(r".\work\update_.ufw", "rb").read()
ota = d[0x682a0:0x682a0+0x35afa]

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
        if start < 0: raise ValueError("bad offset i=%d out=%d" % (i, len(out)))
        for k in range(mlen): out.append(out[start+k])
        if len(out) > maxout: break
    return bytes(out)

for start in (0x100, 0x104, 0x108):
    try:
        out = lz4_block(ota[start:])
        print("start=0x%x -> %d bytes head=%r" % (start, len(out), out[:32]))
        if len(out) > 0x1000:
            open(r".\work\ota_img0.bin", "wb").write(out)
            print("saved", len(out))
            break
    except Exception as e:
        print("start=0x%x fail: %s" % (start, e))
