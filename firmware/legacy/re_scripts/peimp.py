import struct
w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()

lf = struct.unpack_from("<I", exe, 0x3C)[0]
opt = lf + 24
magic = struct.unpack_from("<H", exe, opt)[0]
dd = opt + (96 if magic == 0x10b else 112)
imp_rva, imp_size = struct.unpack_from("<II", exe, dd + 8)

# sections
nsec = struct.unpack_from("<H", exe, lf+6)[0]
opt_size = struct.unpack_from("<H", exe, lf+20)[0]
sec = lf + 24 + opt_size
secs = []
for i in range(nsec):
    o = sec + i*40
    name = exe[o:o+8].split(b"\x00")[0].decode("latin1")
    vs, va, rs, ro = struct.unpack_from("<IIII", exe, o+8)
    secs.append((name, va, vs, ro, rs))

def rva_to_off(rva):
    for name, va, vs, ro, rs in secs:
        if va <= rva < va + max(vs, rs):
            return ro + (rva - va)
    return None

off = rva_to_off(imp_rva)
print("import dir rva 0x%x off 0x%x" % (imp_rva, off))
idx = 0
while True:
    desc = exe[off + idx*20: off + idx*20 + 20]
    if len(desc) < 20: break
    oft, tds, fc, name_rva, ft = struct.unpack("<IIIII", desc)
    if name_rva == 0: break
    dll_off = rva_to_off(name_rva)
    dll = exe[dll_off:dll_off+64].split(b"\x00")[0].decode("latin1")
    if dll.lower() in ("crypt32.dll", "bcrypt.dll", "ncrypt.dll", "advapi32.dll"):
        print("==", dll)
        thunk = oft or ft
        toff = rva_to_off(thunk)
        j = 0
        while True:
            val = struct.unpack_from("<I", exe, toff + j*4)[0]
            if val == 0: break
            if val & 0x80000000:
                print("   ordinal", val & 0xffff)
            else:
                noff = rva_to_off(val)
                fn = exe[noff+2:noff+2+64].split(b"\x00")[0].decode("latin1")
                print("   ", fn)
            j += 1
    idx += 1
