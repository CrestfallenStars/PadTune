p = r".\work\jl_isd.fw"
d = open(p, "rb").read()
raw = d[0x67620:0x69a00]
txt = raw.decode("utf-8", "replace")
outp = r".\work\isd_cfg_text.txt"
open(outp, "w", encoding="utf-8").write(txt)
print("wrote", len(txt))
# print keyword lines to a separate file
kw = ("key", "encrypt", "crypt", "secure", "crc", "flash", "addr", "entry", "chip", "pid", "uboot", "app", "size")
lines = []
for line in txt.splitlines():
    s = line.strip()
    if s and any(k in s.lower() for k in kw):
        lines.append(s)
open(r".\work\isd_kw.txt", "w", encoding="utf-8").write("\n".join(lines))
print("kw lines", len(lines))
