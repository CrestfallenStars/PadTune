import struct, zlib

w = r".\work"
blob = open(w + r"\embedded_blob.bin", "rb").read()
print("blob len", len(blob))
for i in range(0, 0x300, 16):
    row = blob[i:i+16]
    asc = "".join(chr(x) if 32 <= x < 127 else "." for x in row)
    print("%04x  %s  %s" % (i, " ".join("%02x" % x for x in row), asc))
