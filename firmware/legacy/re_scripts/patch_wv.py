import shutil
w = r".\work"
src = w + r"\t3pro_updater_packed.exe"
dst = w + r"\t3pro_unpacked_bypass.exe"
data = bytearray(open(src, "rb").read())
off = 0x76cca0
print("before:", data[off:off+8].hex())
assert data[off:off+6] == bytes.fromhex("ff2584c6c800"), "unexpected thunk bytes"
data[off:off+6] = bytes.fromhex("33c0c3909090")  # xor eax,eax ; ret ; nop nop nop
print("after :", data[off:off+8].hex())
open(dst, "wb").write(data)
print("wrote", dst, len(data))
