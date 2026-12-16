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
        if start < 0: raise ValueError("bad offset at i=%d out=%d" % (i, len(out)))
        for k in range(mlen): out.append(out[start+k])
        if len(out) > maxout: break
    return bytes(out)

def parse_entry(off):
    crc, a, size, flags = struct.unpack_from("<IIII", ota, off)
    name = ota[off+16:off+32].split(b"\x00")[0].decode("latin1")
    return crc, a, size, flags, name

for off in (0, 0x20):
    print("entry @0x%x:" % off, parse_entry(off))

# try lz4 on data at 0x20
for start in (0x20, 0x24, 0x28):
    try:
        out = lz4_block(ota[start:])
        print("start=0x%x -> %d bytes head=%r" % (start, len(out), out[:32]))
        if len(out) > 0x1000:
            open(r".\work\ble_app_ota_decomp.bin", "wb").write(out)
            print("saved")
            break
    except Exception as e:
        print("start=0x%x fail: %s" % (start, e))
