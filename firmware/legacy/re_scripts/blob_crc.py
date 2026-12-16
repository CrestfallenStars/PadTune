import struct, zlib
w = r".\work"
blob = open(w + r"\embedded_blob.bin", "rb").read()
ufw = open(w + r"\update_.ufw", "rb").read()
ufwp = open(w + r"\update_patched.ufw", "rb").read()

print("crc32(original ufw) = 0x%08X" % (zlib.crc32(ufw) & 0xFFFFFFFF))
print("crc32(patched  ufw) = 0x%08X" % (zlib.crc32(ufwp) & 0xFFFFFFFF))
print("record4 field1      = 0xECF705FE")
print("record3 field1      = 0x11720400")

# locate known files in blob
for name, head in (("bt_update", bytes.fromhex("a3742a3f7a7408f0")), ("jl_isd", bytes.fromhex("3b6b858fba4ae2f1"))):
    idx = blob.find(head)
    print(name, "at", hex(idx) if idx >= 0 else "not found")
print("ufw at 0x%x" % blob.find(ufw[:64]))
