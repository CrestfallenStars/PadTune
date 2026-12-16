import struct
w = r".\work"
u = open(w + r"\update_.ufw", "rb").read()
ota = u[0x682a0:0x682a0+0x35afa]
print("ota len 0x%x" % len(ota))
print("head:", ota[:0x100].hex())
print()
for k in range(10):
    off = k*0x20
    crc, a, size, flags = struct.unpack_from("<IIII", ota, off)
    name = ota[off+16:off+32].split(b"\x00")[0].decode("latin1")
    print("[%d] @0x%02x crc=0x%08x a=0x%x size=0x%x flags=0x%x name=%r" % (k, off, crc, a, size, flags, name))
    if not name or not name.isprintable():
        break
print()
data = ota[0x100:0x100+64]
print("data @0x100:", data.hex())
print("ascii:", "".join(chr(x) if 32<=x<127 else "." for x in data))
