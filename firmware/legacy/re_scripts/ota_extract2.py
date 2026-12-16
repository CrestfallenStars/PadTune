import struct
from jlufw import crc16

w = r".\work"
u = open(w + r"\update_.ufw", "rb").read()
ota = u[0x682a0:0x682a0+0x35afa]

def lz4_append(src, out, usize):
    """Decode one compressed segment appending to shared history `out`."""
    target = len(out) + usize
    i = 0; n = len(src)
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
        if off == 0: raise ValueError("off0 at %d" % i)
        mlen = token & 0xf
        if mlen == 15:
            while True:
                b = src[i]; i += 1; mlen += b
                if b != 255: break
        mlen += 4
        start = len(out) - off
        if start < 0: raise ValueError("bad off %d at i=%d out=%d" % (off, i, len(out)))
        for k in range(mlen):
            out.append(out[start+k])
    if len(out) != target:
        raise ValueError("len %d != %d" % (len(out), target))

for k in range(8):
    eoff = k * 0x20
    _crc, data_off, size, flags = struct.unpack_from("<IIII", ota, eoff)
    name = ota[eoff+16:eoff+32].split(b"\x00")[0].decode("latin1")
    h = ota[data_off:data_off+32]
    crc_head, crc_data, osize, run_addr, arg = struct.unpack_from("<HHIII", h, 0)
    pos = data_off + 0x20
    end = data_off + size
    out = bytearray(); nblk = 0
    try:
        while pos < end:
            csize, usize = struct.unpack_from("<II", ota, pos)
            data = ota[pos+8:pos+8+csize]
            lz4_append(data, out, usize)
            pos += 8 + csize
            nblk += 1
    except Exception as ex:
        print("%-18s FAIL after %d blocks: %s" % (name, nblk, ex))
        continue
    crc_ok = (len(out) == osize) and (crc16(bytes(out)) == crc_data)
    print("%-18s blocks=%d osize=0x%x crc=0x%04x/0x%04x %s run=0x%x" % (
        name, nblk, len(out), crc16(bytes(out)), crc_data,
        "CRC_OK" if crc_ok else "CRC_BAD", run_addr))
    open(w + r"\ota_" + name, "wb").write(bytes(out))
