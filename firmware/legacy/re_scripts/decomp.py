import struct, lzma, binascii

p = r".\work\update_.ufw"
d = open(p, "rb").read()

heads = [0x761b2, 0x7e766, 0x82b7e, 0x8c8b6, 0x9175d]
for h in heads:
    crc_head, crc_data, osize, length, arg = struct.unpack_from("<HHIII", d, h)
    name = d[h+16:h+32].split(b"\x00")[0].decode("ascii", "replace")
    data = d[h+32:h+length]
    print("\nhead @0x%x name=%r osize=0x%x len=0x%x arg=0x%x datasize=%d" % (h, name, osize, length, arg, len(data)))
    # try LZMA alone
    ok = False
    for fmt, flt in [("alone", None)]:
        try:
            out = lzma.decompress(data, format=lzma.FORMAT_ALONE)
            print("   LZMA alone -> %d bytes (expect %d)" % (len(out), osize))
            ok = True
        except Exception as e:
            print("   alone fail:", e)
    if not ok:
        for props in [(3,0,2)]:
            for dictsz in (1<<16, 1<<20, 1<<23):
                try:
                    flt = [{"id": lzma.FILTER_LZMA1, "dict_size": dictsz, "lc": 3, "lp": 0, "pb": 2}]
                    dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=flt)
                    out = dec.decompress(data, osize + 1024)
                    if len(out) >= osize:
                        print("   RAW LZMA dict=%d -> %d bytes" % (dictsz, len(out)))
                        ok = True
                        break
                except Exception:
                    pass
    if not ok:
        print("   head:", data[:16].hex())
