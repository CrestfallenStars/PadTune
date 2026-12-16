from jlufw import lfsr_next

flash = open(r".\work\flash.bin", "rb").read()

def xcode(buf, seed=0xffff):
    b = bytearray(buf); v = seed
    b[0] = (~b[0]) & 0xff
    for i in range(1, len(b)):
        v = lfsr_next(v); b[i] ^= (v & 0xff)
    return bytes(b)

def decrypt(buf, seed0):
    out = bytearray(buf); st = seed0; blk = 0
    for i in range(len(out)):
        if i and i % 32 == 0:
            blk += 1
            st = seed0 ^ ((blk * 32) >> 2)
        out[i] ^= (st & 0xff)
        st = lfsr_next(st)
    return bytes(out)

area = flash[0x3020:0x3020+0x63E38]
plain = decrypt(area, 0xa80f)
back = decrypt(plain, 0xa80f)
print("area round-trip:", back == area)

hdr = flash[:32]
h2 = xcode(hdr)
h3 = xcode(h2)
print("flash header round-trip:", h3 == hdr)

# check ufw member flash.bin round-trip: flash.bin is inside ufw at 0x400
ufw = open(r".\work\update_.ufw", "rb").read()
fb = ufw[0x400:0x400+0x67000]
print("ufw flash.bin == extracted flash.bin:", fb == flash)
