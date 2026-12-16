import struct
w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()

lf = struct.unpack_from("<I", exe, 0x3C)[0]
opt = lf + 24
magic = struct.unpack_from("<H", exe, opt)[0]
dd = opt + (96 if magic == 0x10b else 112)
imp_rva, imp_size = struct.unpack_from("<II", exe, dd + 8)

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
iat = {}
idx = 0
while True:
    desc = exe[off + idx*20: off + idx*20 + 20]
    oft, tds, fc, name_rva, ft = struct.unpack("<IIIII", desc)
    if name_rva == 0: break
    dll = exe[rva_to_off(name_rva):][:32].split(b"\x00")[0].decode("latin1")
    thunk = oft or ft
    toff = rva_to_off(thunk)
    j = 0
    while True:
        val = struct.unpack_from("<I", exe, toff + j*4)[0]
        if val == 0: break
        if not (val & 0x80000000):
            fn = exe[rva_to_off(val)+2:][:48].split(b"\x00")[0].decode("latin1")
            iat[fn] = ft + j*4
        j += 1
    idx += 1

interesting = ["CryptCreateHash", "CryptDecrypt", "CryptGetHashParam", "CryptDestroyHash",
               "CryptAcquireContextA", "CryptAcquireContextW", "CryptSignHashA", "CryptGetUserKey",
               "CryptExportKey", "SystemFunction036"]
for fn in interesting:
    if fn not in iat:
        print(fn, "not imported"); continue
    va = 0x400000 + iat[fn]
    pat = b"\xff\x15" + struct.pack("<I", va)
    sites = []
    i = exe.find(pat)
    while i >= 0:
        sites.append(i); i = exe.find(pat, i+1)
    print("%-24s IAT VA=0x%08x call sites: %s" % (fn, va, [hex(s) for s in sites[:12]]))
