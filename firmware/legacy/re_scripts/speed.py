import sys, time
sys.path.insert(0, r".\work")
import pi32v2isa
t = pi32v2isa.load(r".\work\pi32v2isa\isa\pi32v2.toml")
data = open(r".\work\app_code.bin","rb").read()
start=time.time(); off=0; n=0; lines=[]
limit=0x4000
while off < limit:
    r = pi32v2isa.decode(t, data, off)
    if not r:
        off += 2; n += 1; continue
    insn, fields, ln = r
    lines.append("%06x  %s" % (off, pi32v2isa.format(insn, fields)))
    off += ln; n += 1
print("instrs", n, "time %.1fs" % (time.time()-start))
print("\n".join(lines[:5]))
