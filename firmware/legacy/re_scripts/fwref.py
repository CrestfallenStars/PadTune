import struct
exe = open(r".\work\t3pro_updater_packed.exe","rb").read()
# .rdata VA 0x88c000 raw 0x88b000
def va(foff): return 0x400000 + 0x88c000 + (foff - 0x88b000)
for name, foff in (("please select a FW file", 0x88c40c), ("Invalid firmware file", 0x88c478), ("PID is empty", 0x88c444)):
    v = va(foff)
    pat = struct.pack("<I", v)
    hits = [i for i in range(0x400,0x88b000-3) if exe[i:i+4]==pat]
    print(name, "VA 0x%x" % v, "refs:", [hex(h) for h in hits[:8]])
