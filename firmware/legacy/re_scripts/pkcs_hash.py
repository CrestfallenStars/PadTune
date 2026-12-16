import hashlib
w = r".\work"
packed = open(r"%USERPROFILE%\Desktop\T3Pro-FW\GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe", "rb").read()
unpacked = open(w + r"\t3pro_updater_packed.exe", "rb").read()
TARGET = "3dd4d5bf581d4160e8fa5e48d9977470d7987dd8"
print("target", TARGET)
cands = {
 "packed full": packed,
 "unpacked full": unpacked,
 "packed[:0x515a28]": packed[:0x515a28],
 "unpacked[:0xc5f600]": unpacked[:0xc5f600],
 "packed without last 0x40": packed[:-0x40],
}
for name, d in cands.items():
    h = hashlib.sha1(d).hexdigest()
    print("%-26s %s %s" % (name, h, "MATCH" if h == TARGET else ""))
