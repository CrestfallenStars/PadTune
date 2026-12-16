import struct

def lfsr_next(v):
    w10 = v & 0xffffffff
    w16 = (w10 >> 0xf) & 1
    w15 = (((w10 & 0xffff) >> 0xb) & 1) ^ w16
    w1 = (w10 << 1) & 0xffffffff
    w2 = (w10 >> 0xa) & 0xffffffff
    w3 = w1 & 0xffffe000
    w4 = w1 & 0x40
    w1 = (w1 & ~1) | ((w10 >> 0xf) & 1)
    w3 = (w3 & ~(1 << 0xc)) | ((w15 & 1) << 0xc)
    w15b = w10 & 0xff
    w10b = (w15b >> 7) & 1
    w15 = ((w15b >> 4) & 1) ^ w16
    w3 = (w3 & ~(1 << 0xb)) | (((w10 >> 0xa) & 1) << 0xb)
    w4 = (w4 & ~0b11) | (w1 & 0b11)
    w3 = (w3 & ~(1 << 0xa)) | (((w10 >> 9) & 1) << 0xa)
    w4 = (w4 & ~(1 << 4)) | (((w10 >> 3) & 1) << 4)
    w3 = (w3 & ~(1 << 9)) | (((w10 >> 8) & 1) << 9)
    w4 = (w4 & ~(1 << 3)) | (((w10 >> 2) & 1) << 3)
    w3 = (w3 & ~(1 << 8)) | ((w10b & 1) << 8)
    w4 = (w4 & ~(1 << 2)) | (((w10 >> 1) & 1) << 2)
    w3 = (w3 & ~(1 << 7)) | (((w10 >> 6) & 1) << 7)
    w4 = (w4 & ~(1 << 5)) | ((w15 & 1) << 5)
    return (w4 | w3) & 0xffffffff

def xcode_block(buf, seed=0xffff):
    b = bytearray(buf); v = seed
    if b: b[0] = (~b[0]) & 0xff
    for i in range(1, len(b)):
        v = lfsr_next(v); b[i] ^= (v & 0xff)
    return b

_T = [0x0,0x1021,0x2042,0x3063,0x4084,0x50a5,0x60c6,0x70e7,
      0x8108,0x9129,0xa14a,0xb16b,0xc18c,0xd1ad,0xe1ce,0xf1ef]
def crc16(data, crc=0):
    for byte in data:
        crc = (_T[((crc >> 12) ^ (byte >> 4)) & 0xf] ^ (crc << 4)) & 0xffff
        crc = (_T[((crc >> 12) ^ (byte & 0xf)) & 0xf] ^ (crc << 4)) & 0xffff
    return crc

def member_decrypt(buf, key=0x180f, pos=0):
    out = bytearray(buf); n = len(out); i = 0
    while i < n:
        blk = min(32, n - i); st = (key ^ (pos >> 2)) & 0xffffffff
        out[i] ^= st & 0xff
        for j in range(1, blk):
            st = lfsr_next(st); out[i + j] ^= st & 0xff
        i += blk; pos += blk
    return bytes(out)

def decode_header(ufw):
    hdr = xcode_block(ufw[:0x40])
    stored_crc = struct.unpack_from('<H', hdr, 0)[0]
    calc_crc = crc16(hdr[2:0x40])
    total = struct.unpack_from('<I', hdr, 4)[0]
    count = struct.unpack_from('<H', hdr, 8)[0]
    chip = hdr[0x10:0x18].split(b'\x00')[0].decode('latin1')
    return hdr, stored_crc, calc_crc, total, count, chip

for path in (r".\work\update_.ufw",
             r".\work\jl_isd.fw"):
    d = open(path, "rb").read()
    print("\n==", path.split("\\")[-1], "len", len(d))
    hdr, sc, cc, total, count, chip = decode_header(d)
    print("chip=%r total=%d count=%d header_crc=%04x calc=%04x %s" % (chip, total, count, sc, cc, "OK" if sc == cc else "MISMATCH"))
    print("hdr hex:", hdr[:0x40].hex())
    if 0 < count < 32:
        for k in range(count):
            ent = xcode_block(d[0x40 + k*0x50:0x40 + (k+1)*0x50])
            flag = ent[0]
            idx = struct.unpack_from('<H', ent, 2)[0]
            crc = struct.unpack_from('<H', ent, 4)[0]
            off, size, rsize = struct.unpack_from('<III', ent, 8)
            name = ent[0x40:0x50].split(b'\x00')[0].decode('latin1')
            print("  [%d] name=%r off=0x%x size=0x%x rsize=0x%x flag=0x%02x crc=0x%04x idx=%d" % (k, name, off, size, rsize, flag, crc, idx))
