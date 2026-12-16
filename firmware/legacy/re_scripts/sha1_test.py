import hashlib, zlib
w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()
blob = open(w + r"\embedded_blob.bin", "rb").read()
ufw = open(w + r"\update_.ufw", "rb").read()

TARGET = bytes.fromhex("3dd4d5bf581d4160e8fa5e48d9977470d7987dd8")
start = 0xc60ba4
d = zlib.decompressobj(); d.decompress(exe[start:]); n = len(exe)-start-len(d.unused_data)
stream = exe[start:start+n]

cands = {
    "compressed stream": stream,
    "decompressed blob": blob,
    "ufw": ufw,
    "exe[0:0xc5f614]": exe[:0xc5f614],
    "exe[0:0xc5f600]": exe[:0xc5f600],
    "exe[0:0xc60ba4]": exe[:0xc60ba4],
    "stream+pad": exe[start:start+n],
}
for name, data in cands.items():
    h = hashlib.sha1(data).digest()
    print("%-20s %s %s" % (name, h.hex(), "MATCH" if h == TARGET else ""))
