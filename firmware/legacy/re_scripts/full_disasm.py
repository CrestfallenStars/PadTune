import sys, time
sys.path.insert(0, r".\work")
import pi32v2isa

w = r".\work"
t = pi32v2isa.load(w + r"\pi32v2isa\isa\pi32v2.toml")
data = open(w + r"\app_code.bin", "rb").read()
out = open(w + r"\app_disasm.txt", "w", encoding="utf-8")
start = time.time()
off = 0
n = 0
while off < len(data):
    r = pi32v2isa.decode(t, data, off)
    if not r:
        out.write("%06x  .word 0x%04x\n" % (off, data[off] | (data[off+1] << 8) if off + 1 < len(data) else 0))
        off += 2
        n += 1
        continue
    insn, fields, ln = r
    try:
        text = pi32v2isa.format(insn, fields)
    except Exception:
        text = "?"
    out.write("%06x  %s\n" % (off, text))
    off += ln
    n += 1
out.close()
print("done instrs", n, "time %.1fs" % (time.time() - start))
