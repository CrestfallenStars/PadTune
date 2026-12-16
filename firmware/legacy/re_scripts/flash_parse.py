import struct
from jlufw import crc16, lfsr_next

flash = open(r".\work\flash.bin", "rb").read()

def xcode(buf, seed=0xffff):
    b = bytearray(buf); v = seed
    b[0] = (~b[0]) & 0xff
    for i in range(1, len(b)):
        v = lfsr_next(v); b[i] ^= (v & 0xff)
    return bytes(b)

# flash header
h = xcode(flash[:32])
hdr_crc = h[0] | (h[1] << 8)
print("flash header: crc=0x%04x calc=0x%04x burner=0x%x vid=%r flash_size=0x%x fs_ver=%d align=%d pid=%r" % (
    hdr_crc, crc16(h[2:32]), h[2] | (h[3] << 8), h[4:8], struct.unpack_from("<I", h, 8)[0], h[12], h[13], h[16:32].split(b"\x00")[0]))

# restore plaintext vid/pid from raw
vid_raw = flash[4:8]
pid_raw = flash[0x10:0x20]
print("raw vid=%r raw pid=%r" % (vid_raw, pid_raw.split(b"\x00")[0]))

print("\nfile entries:")
off = 0x20
entries = []
for k in range(32):
    if off + 32 > len(flash): break
    ent = xcode(flash[off:off+32])
    stored = ent[0] | (ent[1] << 8)
    if stored != crc16(ent[2:32]):
        break
    d_crc = ent[2] | (ent[3] << 8)
    doff, dsize = struct.unpack_from("<II", ent, 4)
    attr, resvd, idx = ent[12], ent[13], struct.unpack_from("<H", ent, 14)[0]
    name = ent[16:32].split(b"\x00")[0].decode("latin1", "replace")
    entries.append((off, name, doff, dsize, attr, idx, d_crc))
    print("@0x%03x name=%-16r off=0x%-6x size=0x%-6x attr=0x%02x idx=%d data_crc=0x%04x" % (off, name, doff, dsize, attr, idx, d_crc))
    off += 32

print("\nend of list at 0x%x" % off)
