import struct
exe = open(r".\work\t3pro_updater_packed.exe","rb").read()
def va(foff): return 0x400000 + 0x88c000 + (foff - 0x88b000)
for name, foff in (("JL_PACKAGE_ZIP::makeTailInfo", 0x899908),
                   ("JL_PACKAGE_ZIP::unpackage", 0x899928),
                   ("JL_PACKAGE_ZIP::hasTailInfo", 0x8999c0),
                   ("jl_fw::unpackage", 0x899a6c),
                   ("jl_fw::hasTailInfo", 0x899a80)):
    v = va(foff)
    pat = struct.pack("<I", v)
    hits = [i for i in range(0x400,0x88b000-3) if exe[i:i+4]==pat]
    print("%-30s VA 0x%x refs %s" % (name, v, [hex(h) for h in hits[:8]]))
