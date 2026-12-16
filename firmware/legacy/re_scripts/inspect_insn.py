import sys
sys.path.insert(0, r".\work")
import pi32v2isa

w = r".\work"
t = pi32v2isa.load(w + r"\pi32v2isa\isa\pi32v2.toml")
data = open(w + r"\app_code.bin", "rb").read()

for off in (0x15f7e, 0x1600e):
    print("\n== 0x%x ==" % off)
    print("bytes:", data[off:off+8].hex())
    insn, fields, ln = pi32v2isa.decode(t, data, off)
    print("id:", insn.id, "len:", ln)
    print("text:", pi32v2isa.format(insn, fields))
    print("syntax:", insn.syntax)
    print("fields:", fields)
    print("widths:", {k: len(insn.field_bits(k)) for k in insn.fields})
