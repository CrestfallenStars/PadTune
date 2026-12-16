import struct
from jlufw import crc16

w = r".\work"
blob = bytearray(open(w + r"\embedded_blob.bin", "rb").read())
ufwp = open(w + r"\update_patched.ufw", "rb").read()

blob[0x10a600:0x10a600+len(ufwp)] = ufwp
struct.pack_into("<H", blob, 0x862, crc16(ufwp))

out = w + r"\GDF-G560159_patched.fw"
open(out, "wb").write(bytes(blob))
print("wrote", out, len(blob))
print("head:", blob[:16].hex())
print("ufw crc field:", blob[0x862:0x864].hex(), "calc", hex(crc16(bytes(blob[0x10a600:0x10a600+len(ufwp)]))))
