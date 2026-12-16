import struct, lzma, zlib

p = r".\work\update_.ufw"
d = open(p, "rb").read()
h = 0x761b2
data = d[h+32:h+0x9000]

# parse block header
csize, usize = struct.unpack_from("<II", data, 0)
print("first block: csize=0x%x usize=0x%x" % (csize, usize))
blk = data[8:8+csize]
print("block head:", blk[:16].hex())

def try_all(blk, label):
    print("\n--", label, "len", len(blk))
    try:
        out = zlib.decompress(blk)
        print("  zlib ->", len(out))
    except Exception as e:
        print("  zlib fail", e)
    try:
        out = zlib.decompressobj(-15).decompress(blk)
        print("  raw deflate ->", len(out))
    except Exception as e:
        print("  raw deflate fail", e)
    try:
        out = lzma.decompress(blk, format=lzma.FORMAT_ALONE)
        print("  lzma alone ->", len(out))
    except Exception as e:
        print("  lzma alone fail", e)
    for dictsz in (1 << 12, 1 << 16, 1 << 20):
        try:
            flt = [{"id": lzma.FILTER_LZMA1, "dict_size": dictsz, "lc": 3, "lp": 0, "pb": 2}]
            out = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=flt).decompress(blk, 8192)
            if len(out) > 0:
                print("  raw lzma dict=%d -> %d" % (dictsz, len(out)))
        except Exception:
            pass

try_all(blk, "first block data")
