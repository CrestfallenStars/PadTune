import struct
exe = open(r".\work\t3pro_updater_packed.exe","rb").read()
for name, v in (("sig_start 0xc5f628", 0xc5f628), ("sig_hdr 0xc5f600", 0xc5f600),
                ("ovl 0xc60ba4", 0xc60ba4), ("size_be 0x1ae800", 0x1ae800),
                ("filelen 0xdecb0f", 0xdecb0f), ("0x1570", 0x1570), ("0x15a4", 0x15a4)):
    pat = struct.pack("<I", v)
    hits = [i for i in range(0x400, 0x88b000-3) if exe[i:i+4] == pat]
    print("%-18s 0x%-8x hits in .text: %s" % (name, v, [hex(h) for h in hits[:6]]))
