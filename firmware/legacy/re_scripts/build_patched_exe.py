import zlib, shutil

w = r".\work"
src = w + r"\t3pro_updater_packed.exe"
dst = w + r"\GDF-G560159_patched.exe"
exe = bytearray(open(src, "rb").read())
blob = bytearray(open(w + r"\embedded_blob.bin", "rb").read())
patched = open(w + r"\update_patched.ufw", "rb").read()

start = 0xc60ba4
# original consumed length
d = zlib.decompressobj(); d.decompress(bytes(exe[start:])); orig_len = len(exe) - start - len(d.unused_data)
print("orig compressed len", orig_len)

blob[0x10a600:0x10a600+len(patched)] = patched
new = zlib.compress(bytes(blob), 9)
print("new compressed len", len(new))
assert len(new) <= orig_len, "new stream too large"

exe[start:start+orig_len] = new + b"\x00" * (orig_len - len(new))
open(dst, "wb").write(exe)
print("wrote", dst, len(exe))

# verify by re-reading the patched exe
chk = open(dst, "rb").read()
d2 = zlib.decompressobj(); out2 = d2.decompress(chk[start:])
print("verify decompressed:", len(out2), "ufw match:", out2[0x10a600:0x10a600+len(patched)] == patched)
