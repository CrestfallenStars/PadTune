import struct

w = r".\work"
u = open(w + r"\update_.ufw", "rb").read()
ota = u[0x682a0:0x682a0+0x35afa]

blk = 0x100 + 0x20
csize, usize = struct.unpack_from("<II", ota, blk)
src = ota[blk+8:blk+8+csize]
print("csize 0x%x usize 0x%x" % (csize, usize))

def lz4_parse(src, usize, dict_bytes, max_out=0x20000):
    """Parse LZ4 block with a prefix dictionary. Returns (ok, consumed, out, err)."""
    out = bytearray()
    hist = bytearray(dict_bytes) + out  # not used directly; we track pos
    i = 0
    n = len(src)
    total = len(dict_bytes)
    buf = bytearray(dict_bytes)
    while i < n:
        token = src[i]; i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                if i >= n: return False, i, None, "lit ext eof"
                b = src[i]; i += 1; lit += b
                if b != 255: break
        if i + lit > n: return False, i, None, "lit eof"
        buf += src[i:i+lit]; i += lit
        if i >= n: break
        if i + 2 > n: return False, i, None, "off eof"
        off = src[i] | (src[i+1] << 8); i += 2
        if off == 0: return False, i, None, "off 0"
        mlen = token & 0xf
        if mlen == 15:
            while True:
                if i >= n: return False, i, None, "mlen ext eof"
                b = src[i]; i += 1; mlen += b
                if b != 255: break
        mlen += 4
        start = len(buf) - off
        if start < 0: return False, i, None, "off beyond dict (%d>%d)" % (off, len(buf))
        for k in range(mlen):
            buf.append(buf[start + k])
        if len(buf) - total > max_out: return False, i, None, "out overflow"
    outlen = len(buf) - total
    return (i == n and outlen == usize), i, bytes(buf[total:]), "out=%d" % outlen

uboot = open(w + r"\uboot_data_plain.bin", "rb").read()
tests = [("zeros4k", bytes(0x1000)), ("zeros16k", bytes(0x4000)), ("zeros64k", bytes(0x10000)),
         ("uboot", uboot), ("uboot+zeros", uboot + bytes(0x10000))]
for name, d in tests:
    ok, consumed, out, err = lz4_parse(src, usize, d)
    print("%-14s ok=%s consumed=%d/%d %s" % (name, ok, consumed, len(src), err))
