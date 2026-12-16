import struct
w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()

lf = struct.unpack_from("<I", exe, 0x3C)[0]; opt = lf+24
magic = struct.unpack_from("<H", exe, opt)[0]; dd = opt + (96 if magic==0x10b else 112)
imp_rva, imp_size = struct.unpack_from("<II", exe, dd+8)
nsec = struct.unpack_from("<H", exe, lf+6)[0]; osz = struct.unpack_from("<H", exe, lf+20)[0]
sec = lf+24+osz; secs=[]
for i in range(nsec):
    o=sec+i*40; vs,va,rs,ro = struct.unpack_from("<IIII", exe, o+8); secs.append((va,vs,ro,rs))
def r2o(rva):
    for va,vs,ro,rs in secs:
        if va <= rva < va+max(vs,rs): return ro+(rva-va)
off=r2o(imp_rva); idx=0; wv=None
while True:
    oft,tds,fc,nr,ft = struct.unpack("<IIIII", exe[off+idx*20:off+idx*20+20])
    if nr==0: break
    dll=exe[r2o(nr):][:64].split(b"\x00")[0].decode("latin1")
    if dll.lower().startswith("wintrust"):
        thunk=oft or ft; toff=r2o(thunk); j=0
        while True:
            v=struct.unpack_from("<I", exe, toff+j*4)[0]
            if v==0: break
            fn=exe[r2o(v)+2:][:48].split(b"\x00")[0].decode("latin1")
            if fn=="WinVerifyTrust": wv=ft+j*4
            j+=1
    idx+=1

print("WinVerifyTrust IAT RVA = 0x%x" % wv)
va = 0x400000 + wv
pat = b"\xff\x15" + struct.pack("<I", va)
sites = []
i = exe.find(pat)
while i >= 0:
    sites.append(i); i = exe.find(pat, i+1)
print("call sites (file offsets):", [hex(s) for s in sites])
# also call via register? search for the IAT address as a 4-byte operand anywhere in .text
pat2 = struct.pack("<I", va)
sites2 = [i for i in range(0x400, 0x88b000-3) if exe[i:i+4]==pat2]
print("any references to IAT VA in .text:", [hex(s) for s in sites2[:10]])
