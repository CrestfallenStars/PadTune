a = open(r".\work\t3pro_updater_packed.exe","rb").read()
b = open(r".\work\GDF-G560159_patched.exe","rb").read()
print("sizes", len(a), len(b), "equal", len(a)==len(b))
start = 0xc60ba4
d = [i for i in range(len(a)) if a[i] != b[i]]
print("diff count", len(d))
print("min/max diff", hex(min(d)), hex(max(d)))
print("all within stream region:", min(d) >= start and max(d) < start+1621867)
print("PE header first 64 bytes equal:", a[:64]==b[:64])
