import sys, collections, math, re
sys.path.insert(0, r".\work")
import pi32v2isa
from jlufw import lfsr_next

w = r".\work"
flash = open(w + r"\flash.bin", "rb").read()
ub = flash[0xC0:0xC0+0x1FE8]

def xcode(buf, seed=0xffff):
    b = bytearray(buf); v = seed
    b[0] = (~b[0]) & 0xff
    for i in range(1, len(b)):
        v = lfsr_next(v); b[i] ^= (v & 0xff)
    return bytes(b)

def ent(x):
    c = collections.Counter(x); n = len(x)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

for name, data in (("raw", ub), ("xcode", xcode(ub))):
    print(name, "entropy %.3f" % ent(data), "head", data[:24].hex())
    print("  ascii:", "".join(chr(x) if 32 <= x < 127 else "." for x in data[:48]))
    runs = re.findall(rb"[ -~]{6,}", data)
    print("  runs:", len(runs), runs[:5])

t = pi32v2isa.load(w + r"\pi32v2isa\isa\pi32v2.toml")
for name, data in (("raw", ub), ("xcode", xcode(ub))):
    print("-- disasm", name)
    off = 0
    for _ in range(8):
        r = pi32v2isa.decode(t, data, off)
        if not r:
            off += 2; continue
        insn, f, ln = r
        print("  %04x %s" % (off, pi32v2isa.format(insn, f)))
        off += ln
