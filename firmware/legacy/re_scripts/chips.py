p = r".\work\embedded_blob.bin"
d = open(p, "rb").read()

chips = [b"AC632N", b"AC635N", b"AC636N", b"AC638N", b"AC69", b"AC70", b"AD14", b"AD16", b"JL703", b"BR23", b"BR25", b"BR30"]
for c in chips:
    pos = []
    i = d.find(c)
    while i >= 0 and len(pos) < 4:
        pos.append(i); i = d.find(c, i+1)
    if pos:
        print(c, [hex(x) for x in pos])

# look for INI section headers in the text region 0x65000-0x70000
import re
region = d[0x65000:0x72000]
for m in re.finditer(rb"\[[A-Za-z0-9_]{2,30}\]", region):
    print("INI section @0x%x: %r" % (0x65000+m.start(), m.group()))
    if m.start() > 0x5000: break
