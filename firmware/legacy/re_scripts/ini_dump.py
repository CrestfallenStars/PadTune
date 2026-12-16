p = r".\work\embedded_blob.bin"
d = open(p, "rb").read()
txt = d[0x65000:0x68000].decode("utf-8", "replace")
# cut at first binary-ish run
out = []
for line in txt.splitlines():
    s = line.strip()
    if s and all((32 <= ord(c) < 127) or ord(c) > 0x2000 for c in s):
        out.append(s)
    elif not s:
        out.append("")
    else:
        break
text = "\n".join(out)
open(r".\work\updater_ini.txt", "w", encoding="utf-8").write(text)
print(text[:6000])
