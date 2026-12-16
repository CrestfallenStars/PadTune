import zlib
p = open(r"%USERPROFILE%\Desktop\T3Pro-FW\GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe","rb").read()
pat = bytes.fromhex("001ae80078da")
i = p.find(pat)
print("size+zlib pattern at:", hex(i) if i >= 0 else "not found")
if i >= 0:
    start = i + 4
    d = zlib.decompressobj(); out = d.decompress(p[start:])
    print("decompress -> %d bytes, matches blob: %s" % (len(out), out == open(r".\work\embedded_blob.bin","rb").read()))
    print("consumed", len(p)-start-len(d.unused_data))
# also search signature
sig = bytes.fromhex("30821570" "06092a864886f70d010702")
j = p.find(sig)
print("pkcs7 at:", hex(j) if j >= 0 else "not found")
