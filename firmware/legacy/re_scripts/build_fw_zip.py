import zipfile, io
w = r".\work"
blob = open(w + r"\embedded_blob.bin", "rb").read()
ufwp = open(w + r"\update_patched.ufw", "rb").read()
tail = blob[0x1ae600:0x1ae600+0x40]

files = [
    ("data/bt_update_.bin", blob[0x1200:0x1200+0x63E38]),
    ("data/config.ini", blob[0x65200:0x65200+0x507]),
    ("data/isd_config.ini", blob[0x65800:0x65800+0xE92]),
    ("data/jl_isd.fw", blob[0x66800:0x66800+0xA3E00]),
    ("data/update_.ufw", ufwp),
    ("tail.bin", tail),
]
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
    for name, data in files:
        z.writestr(name, data)
zipdata = buf.getvalue()
out = zipdata + tail   # append tail (JL_ZIP marker at end)
p = w + r"\GDF-G560159_patched_zip.fw"
open(p, "wb").write(out)
print("zip part", len(zipdata), "tail", len(tail), "total", len(out))
print("last 0x40:", out[-0x40:].hex())
print("JL_ZIP at end offset:", hex(out.rfind(b"JL_ZIP")))
