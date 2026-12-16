w = r".\work"
src = w + r"\t3pro_updater_packed.exe"
dst = w + r"\t3pro_unpacked_bypass.exe"
data = bytearray(open(src, "rb").read())
off = 0x4159e6 - 0x400000 - 0x1000 + 0x400
print("file offset 0x%x bytes: %s" % (off, data[off:off+4].hex()))
assert data[off:off+2] == bytes.fromhex("8bc6"), "unexpected"
data[off:off+2] = bytes.fromhex("31c0")   # xor eax,eax
print("patched:", data[off:off+4].hex())
open(dst, "wb").write(data)
print("wrote", dst)
