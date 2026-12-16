import zlib, struct
w = r".\work"
blob = open(w + r"\embedded_blob.bin", "rb").read()
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()

files = [
    ("bt_update_.bin", 0x1200, 0x63E38),
    ("config.ini", 0x65200, 0x507),
    ("isd_config.ini", 0x65800, 0xE92),
    ("jl_isd.fw", 0x66800, 0xA3E00),
    ("update_.ufw", 0x10A600, 0xA3EA0),
    ("tail.bin", 0x1AE600, 0x40),
]
for name, off, size in files:
    v = zlib.crc32(blob[off:off+size]) & 0xFFFFFFFF
    pat = struct.pack("<I", v)
    in_blob = [i for i in range(0, 0xC60 - 3) if blob[i:i+4] == pat]
    in_exe = exe.find(pat)
    print("%-16s crc32=0x%08x in_table=%s in_exe=%s" % (name, v, [hex(x) for x in in_blob], hex(in_exe) if in_exe >= 0 else "-"))
