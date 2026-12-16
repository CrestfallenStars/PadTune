import struct, zlib, lzma

d = open(r".\work\update_.ufw", "rb").read()
blk = d[0x761d2:0x761d2+0x0EF4]
print("block len", len(blk), "head", blk[:16].hex())

def lz4_block(src, maxout=1 << 20):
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
        if start < 0: raise ValueError("bad offset")
        for k in range(mlen): out.append(out[start+k])
        if len(out) > maxout: break
    return bytes(out)

try:
    out = lz4_block(blk)
    print("LZ4 ->", len(out), "head", out[:32])
except Exception as e:
    print("LZ4 fail:", e)

for name, fn in (("zlib", lambda x: zlib.decompress(x)),
                 ("deflate", lambda x: zlib.decompressobj(-15).decompress(x))):
    try:
        out = fn(blk)
        print(name, "->", len(out), out[:32])
    except Exception as e:
        print(name, "fail", e)
