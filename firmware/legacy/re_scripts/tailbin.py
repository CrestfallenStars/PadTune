blob = open(r".\work\embedded_blob.bin","rb").read()
tail = blob[0x1ae600:0x1ae600+0x40]
print("tail.bin:", tail.hex())
print("ascii:", "".join(chr(x) if 32<=x<127 else "." for x in tail))
