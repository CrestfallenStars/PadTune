w = r".\work"
src = w + r"\t3pro_updater_packed.exe"
dst = w + r"\t3pro_unpacked_bypass.exe"
data = bytearray(open(src, "rb").read())

# VA 0x4159a1 -> file offset
off = 0x4159a1 - 0x400000 - 0x1000 + 0x400
print("file offset 0x%x bytes: %s" % (off, data[off:off+4].hex()))
assert data[off:off+2] == bytes.fromhex("7408"), "unexpected bytes"
# je 0x4159ab (no-signature path) -> jmp 0x4159a7 (success path: xor esi,esi)
data[off:off+2] = bytes.fromhex("eb04")
print("patched:", data[off:off+4].hex())
open(dst, "wb").write(data)
print("wrote", dst)
