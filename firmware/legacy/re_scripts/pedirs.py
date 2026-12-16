import struct
exe = open(r".\work\t3pro_updater_packed.exe","rb").read()
lf = struct.unpack_from("<I", exe, 0x3C)[0]
opt = lf + 24
magic = struct.unpack_from("<H", exe, opt)[0]
print("opt magic 0x%x" % magic)
# data directories start at opt+96 for PE32, opt+112 for PE32+
dd = opt + (96 if magic == 0x10b else 112)
names = ["export","import","resource","exception","security","basereloc","debug","arch","globalptr","tls","loadcfg","boundimport","iat","delayimport","clr","reserved"]
for i, n in enumerate(names):
    rva, size = struct.unpack_from("<II", exe, dd + i*8)
    if rva or size:
        print("%-12s rva=0x%08x size=0x%x" % (n, rva, size))
