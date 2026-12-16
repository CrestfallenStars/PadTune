import zlib, struct
from jlufw import crc16

w = r".\work"
exe = bytearray(open(w + r"\t3pro_updater_packed.exe", "rb").read())
blob = bytearray(open(w + r"\embedded_blob.bin", "rb").read())
patched = open(w + r"\update_patched.ufw", "rb").read()
orig = open(w + r"\update_.ufw", "rb").read()

# sanity: original fields
print("orig ufw crc16=0x%04x  patched ufw crc16=0x%04x" % (crc16(orig), crc16(patched)))
print("blob[0x862:0x864] before =", blob[0x862:0x864].hex())

start = 0xc60ba4
d = zlib.decompressobj(); d.decompress(bytes(exe[start:])); orig_len = len(exe) - start - len(d.unused_data)

blob[0x10a600:0x10a600+len(patched)] = patched
struct.pack_into("<H", blob, 0x862, crc16(patched))
print("blob[0x862:0x864] after  =", blob[0x862:0x864].hex())

new = zlib.compress(bytes(blob), 9)
print("orig compressed", orig_len, "new", len(new))
assert len(new) <= orig_len
exe[start:start+orig_len] = new + b"\x00" * (orig_len - len(new))
out = w + r"\GDF-G560159_patched.exe"
open(out, "wb").write(exe)
print("wrote", out)

# verify
chk = open(out, "rb").read()
d2 = zlib.decompressobj(); b2 = d2.decompress(chk[start:])
print("re-decompress len", len(b2))
print("ufw match:", b2[0x10a600:0x10a600+len(patched)] == patched)
stored = struct.unpack_from("<H", b2, 0x862)[0]
print("stored crc 0x%04x vs calc 0x%04x" % (stored, crc16(b2[0x10a600:0x10a600+len(patched)])))
