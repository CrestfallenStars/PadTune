import zlib, struct
w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()
blob = open(w + r"\embedded_blob.bin", "rb").read()
patched_blob = bytearray(blob)

# reconstruct patched blob (ufw + crc field)
ufwp = open(w + r"\update_patched.ufw", "rb").read()
from jlufw import crc16
patched_blob[0x10a600:0x10a600+len(ufwp)] = ufwp
struct.pack_into("<H", patched_blob, 0x862, crc16(ufwp))

start = 0xc60ba4
d = zlib.decompressobj(); d.decompress(exe[start:]); n = len(exe)-start-len(d.unused_data)

cands = {
    "crc32(blob_orig)": zlib.crc32(blob) & 0xFFFFFFFF,
    "crc32(blob_patched)": zlib.crc32(bytes(patched_blob)) & 0xFFFFFFFF,
    "crc32(stream_orig)": zlib.crc32(exe[start:start+n]) & 0xFFFFFFFF,
}
for name, v in cands.items():
    pat = struct.pack("<I", v)
    idx = [i for i in range(len(exe)-3) if exe[i:i+4] == pat]
    print("%-22s 0x%08x found at %s" % (name, v, [hex(i) for i in idx[:5]]))

# also search for ufw-related crc constants
for name, v in (("crc16(ufw_orig)", crc16(open(w + r"\update_.ufw","rb").read())), ("crc16(ufw_patched)", crc16(ufwp))):
    pat = struct.pack("<H", v)
    idx = [i for i in range(len(exe)-1) if exe[i:i+2] == pat]
    print("%-22s 0x%04x found at %s" % (name, v, [hex(i) for i in idx[:5]]))
