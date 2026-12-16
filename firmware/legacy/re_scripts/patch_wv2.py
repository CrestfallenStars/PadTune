w = r".\work"
src = w + r"\t3pro_updater_packed.exe"
dst = w + r"\t3pro_unpacked_bypass.exe"
data = bytearray(open(src, "rb").read())
off = 0x76cca0
print("before:", data[off:off+8].hex())
assert data[off:off+6] == bytes.fromhex("ff2584c6c800")
# xor eax,eax ; ret 0xC ; nop   (stdcall, pops 3 args)
data[off:off+6] = bytes.fromhex("33c0c20c0090")
print("after :", data[off:off+8].hex())
open(dst, "wb").write(data)
print("wrote", dst)
