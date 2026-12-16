w = r".\work"
exe = open(w + r"\t3pro_updater_packed.exe", "rb").read()
base = 0xc5f600

def tlv(buf, off):
    tag = buf[off]; off += 1
    l = buf[off]; off += 1
    if l & 0x80:
        n = l & 0x7f
        l = int.from_bytes(buf[off:off+n], "big"); off += n
    return tag, l, off

def walk(buf, off, end, depth=0, limit=6):
    while off < end and depth < limit:
        tag, ln, c = tlv(buf, off)
        hdr = c - off
        print("%s@0x%x tag=0x%02x len=%d" % ("  "*depth, off, tag, ln))
        if tag & 0x20:  # constructed
            walk(buf, c, c+ln, depth+1, limit)
        else:
            val = buf[c:c+min(ln, 24)]
            print("%s  val=%s" % ("  "*depth, val.hex()))
        off = c + ln

# find the SEQUENCE start
i = base
while i < base + 0x40:
    if exe[i] == 0x30 and exe[i+1] == 0x82:
        break
    i += 1
print("PKCS7 at file 0x%x" % i)
tag, ln, c = tlv(exe, i)
print("top tag 0x%02x len 0x%x content 0x%x end 0x%x" % (tag, ln, c, c+ln))
walk(exe, c, c+ln, 0, 4)
