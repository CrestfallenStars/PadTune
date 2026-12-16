import math, collections

base = r"%LOCALAPPDATA%\Programs\GameSir Connect\resources\dfu\packages" + "\\"
a = open(base + "pc_update_GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.bin", "rb").read()
b = open(base + "pc_update_GDF-G560163(G_For_T3P_V2.06)_928E_V1.0_241118.bin", "rb").read()

def ent(x):
    if not x: return 0.0
    c = collections.Counter(x)
    n = len(x)
    return -sum((v/n) * math.log2(v/n) for v in c.values())

print("=== sizes ===", len(a), len(b))

# tail layout: find last non-zero byte
def last_nonzero(x):
    i = len(x) - 1
    while i >= 0 and x[i] == 0:
        i -= 1
    return i
print("A last nonzero:", hex(last_nonzero(a)), "B:", hex(last_nonzero(b)))

# zero-run map in last 2048 bytes
for name, x in (("A", a), ("B", b)):
    tail = x[-2048:]
    runs = []
    i = 0
    while i < len(tail):
        if tail[i] == 0:
            j = i
            while j < len(tail) and tail[j] == 0: j += 1
            if j - i >= 8: runs.append((len(x)-2048+i, j-i))
            i = j
        else:
            i += 1
    print(name, "zero runs >=8 in last 2KB:", [(hex(o), n) for o, n in runs][:10])

# entropy per 256 bytes: first 2KB and last 2KB
for name, x in (("A", a), ("B", b)):
    print(name, "head 256B entropies:", [round(ent(x[i:i+256]), 2) for i in range(0, 1024, 256)])
    print(name, "tail 256B entropies:", [round(ent(x[i:i+256]), 2) for i in range(len(x)-1536, len(x), 256)])

# duplicate 16-byte blocks in payload
def dup16(x, limit=0x63E00):
    seen = set(); dup = 0
    for i in range(0, limit - 16, 16):
        blk = x[i:i+16]
        if blk in seen: dup += 1
        else: seen.add(blk)
    return dup, limit // 16
for name, x in (("A", a), ("B", b)):
    d, n = dup16(x)
    print(name, "duplicate 16B blocks:", d, "/", n)

# XOR of the two payloads
n = min(len(a), len(b), 0x63E00)
x = bytes(a[i] ^ b[i] for i in range(n))
print("XOR(A,B) entropy:", round(ent(x), 3))
print("XOR first 32:", x[:32].hex())

# payload start
print("A first 64:", a[:64].hex())
print("B first 64:", b[:64].hex())

# 24-byte constant from ufw tail, search in bin
pat = bytes.fromhex("1c4bb54aa815520a5af99457570b2e2292bd139265367342")
for name, x in (("A", a), ("B", b)):
    print(name, "24-byte ufw marker found at:", x.find(pat))
