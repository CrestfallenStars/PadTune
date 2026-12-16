import zlib, struct
from jlufw import crc16

w = r".\work"
packed_path = r"%USERPROFILE%\Desktop\T3Pro-FW\GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe"
packed = bytearray(open(packed_path, "rb").read())
blob = bytearray(open(w + r"\embedded_blob.bin", "rb").read())
ufwp = open(w + r"\update_patched.ufw", "rb").read()

blob[0x10a600:0x10a600+len(ufwp)] = ufwp
struct.pack_into("<H", blob, 0x862, crc16(ufwp))
comp = zlib.compress(bytes(blob), 9)
print("new compressed len", len(comp), "orig 1621867")

start = 0x516fa4
orig = packed[start:start+1621867]
assert zlib.decompressobj().decompress(bytes(orig)) == bytes(open(w + r"\embedded_blob.bin","rb").read()), "orig stream mismatch"
assert len(comp) <= 1621867
packed[start:start+1621867] = comp + b"\x00" * (1621867 - len(comp))
out = w + r"\GDF-G560159_patched_packed.exe"
open(out, "wb").write(packed)
print("wrote", out, len(packed))
# verify
chk = open(out, "rb").read()
print("decompress ok:", zlib.decompressobj().decompress(chk[start:])[0x10a600:0x10a600+len(ufwp)] == ufwp)
