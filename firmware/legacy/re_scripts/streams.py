import math, collections, random

base = r"%LOCALAPPDATA%\Programs\GameSir Connect\resources\dfu\packages" + "\\"
b = open(base + "pc_update_GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.bin", "rb").read()
data = b[:4096]

def ent(x):
    c = collections.Counter(x); n = len(x)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def rc4(key, n):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for _ in range(n):
        i = (i + 1) & 0xFF; j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(S[(S[i] + S[j]) & 0xFF])
    return bytes(out)

keys = [b"G560159_V1.0", b"G560159", b"G_For_T3P_V2.06", b"5FFD", b"\x5f\xfd",
        b"36C805B69088B4E10B374FBF7EFCF8F0", b"GameSir", b"JL", b"jl", b"T3P"]
print("raw entropy=%.3f" % ent(data))
for k in keys:
    out = bytes(a ^ c for a, c in zip(data, rc4(k, len(data))))
    print("RC4 %-28r ent=%.3f head=%r" % (k, ent(out), out[:24]))

# PRNG keystreams
def lcg_stream(seed, n):
    x = seed & 0xFFFFFFFF
    out = bytearray()
    for _ in range(n):
        x = (1103515245 * x + 12345) & 0xFFFFFFFF
        out.append((x >> 16) & 0xFF)
    return bytes(out)

def pyrand_stream(seed, n):
    r = random.Random(seed)
    return bytes(r.randrange(256) for _ in range(n))

for seed in (0x5FFD, 0x928E, 0x4E45, 0x5FFD928E):
    out = bytes(a ^ c for a, c in zip(data, lcg_stream(seed, len(data))))
    print("LCG seed=0x%x ent=%.3f head=%r" % (seed, ent(out), out[:24]))
    out = bytes(a ^ c for a, c in zip(data, pyrand_stream(seed, len(data))))
    print("Pyr seed=0x%x ent=%.3f head=%r" % (seed, ent(out), out[:24]))
