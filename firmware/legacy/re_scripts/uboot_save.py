import re
from jlufw import crc16, lfsr_next

w = r".\work"
flash = open(w + r"\flash.bin", "rb").read()
ub = flash[0xC0:0xC0+0x1FE8]
data_raw = ub[0x10:0x10+0x1FD8]

def xcode(buf, seed=0xffff):
    b = bytearray(buf); v = seed
    b[0] = (~b[0]) & 0xff
    for i in range(1, len(b)):
        v = lfsr_next(v); b[i] ^= (v & 0xff)
    return bytes(b)

data = xcode(data_raw)
print("crc=0x%04x (expect 0xc5a1)" % crc16(data))
open(w + r"\uboot_data_plain.bin", "wb").write(data)
print("head:", data[:48].hex())
runs = re.findall(rb"[ -~]{5,}", data)
print("runs:", len(runs))
for r in runs[:25]:
    print("   ", r[:80])
