import sys
sys.path.insert(0, r".\work")
import pi32v2isa

w = r".\work"
t = pi32v2isa.load(w + r"\pi32v2isa\isa\pi32v2.toml")
data = bytearray(open(w + r"\app_code.bin", "rb").read())

patches = []
for off, field, newval in ((0x15f7e, "n", 1800), (0x1600e, "i", 1800)):
    insn, fields, ln = pi32v2isa.decode(t, data, off)
    print("orig @0x%x: %s" % (off, pi32v2isa.format(insn, fields)))
    old = bytes(data[off:off+ln])
    fields2 = dict(fields)
    fields2[field] = newval
    new = pi32v2isa.encode(insn, fields2)
    print("  old bytes:", old.hex(), "new:", new.hex(), "len", len(new), "vs", ln)
    # verify decode of new
    tm = bytearray(data)
    tm[off:off+ln] = new
    r2 = pi32v2isa.decode(t, tm, off)
    print("  new text:", pi32v2isa.format(*[r2[0], r2[1]]))
    patches.append((off, ln, new))

out = bytearray(data)
for off, ln, new in patches:
    out[off:off+ln] = new
open(w + r"\app_code_patched.bin", "wb").write(out)
print("wrote app_code_patched.bin")
