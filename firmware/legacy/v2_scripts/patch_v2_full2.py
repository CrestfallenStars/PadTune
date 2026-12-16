"""v2 firmware v3 patches:
   1. flags mask 0xF -> 0xFF            (0x638E8)
   2. default flags = 0x11 (50% bright) (0x63976)
   3. brightness hook r1 = flags>>4     (0x63A9C)
   4. full-charge latch: call full_check at 0x63B80, function at 0x63D64
      - hw flag g+712 sets latch
      - else pct>=100 for TARGET blink_cnt ticks (~30 min) latches
      - pct<=98 resets, pct==99 pauses, unplug resets
"""
import os, struct, sys, zlib

RE = r".\firmware\legacy"
sys.path.insert(0, RE); sys.path.insert(0, os.path.join(RE, "extracted", "tools"))
import build_t3pro_patch as bp
import pi32v2isa
from pi32v2isa import asm, elf, ld

SRC = r".\build_root\rust_v2\firmware\GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe"
OUT = r".\work\v3_fullbuild"
os.makedirs(OUT, exist_ok=True)

TONE_OFF, TONE_LEN = 0x5B6C8, 0x8770
PC_ENT, PC_ABS, PC_SIZE = 0x5BA28, 0x638B8, 0x578
MASK_SITE, DEFAULT_SITE, HOOK_OFF = 0x638E8, 0x63976, 0x63A9C
BLOCK_OFF, BLOCK_LEN = 0x63B80, 20
FUNC_OFF = 0x63D64
TARGET = 55470

isa = pi32v2isa.load(bp.ISA_TOML_PATH)
exe = open(SRC, "rb").read()
blob = zlib.decompress(exe[bp.OVERLAY_OFF + 4:])
pkg = bp.unpack_jl_package_zip(blob)
raw = {e[7]: e for e in pkg["entries"]}
d = {e[7]: e[8] for e in pkg["entries"]}
_, isd_m = bp.verify_jl_fw_container(d["data\\jl_isd.fw"], "src")
orig_flash = isd_m["flash.bin"][4]
area = bytearray(bp.area_crypt(orig_flash[bp.FLASH_APP_OFF:bp.FLASH_APP_OFF + bp.FLASH_APP_LEN], bp.CHIP_KEY))
pristine = bytes(area)

def assemble(src, va, syms=None):
    obj = os.path.join(OUT, "p.o")
    open(obj, "wb").write(asm.assemble_source(src, filename="p.s", tab=isa))
    o = ld.Options(); o.inputs = [("file", obj)]; o.ttext = va
    if syms:
        o.defsyms = [(k, hex(v)) for k, v in syms.items()]
    o.output = os.path.join(OUT, "p.elf")
    lk, data = ld.link(o)
    if data is None:
        for m in getattr(lk, "errors", []): print("  ", m)
        raise SystemExit(1)
    e = elf.read(data)
    return bytes(next(s for s in e.sections if s.name == ".text").data)

def show(off, n):
    pc, out = off, []
    while pc < off + n:
        r = pi32v2isa.decode(isa, bytes(area), pc)
        if r is None: out.append(f"  {pc:06x} <bad>"); break
        insn, vals, sz = r
        out.append(f"  {pc:06x} ({sz}B) {pi32v2isa.format(insn, vals)}")
        pc += sz
    return "\n".join(out)

# ---- 1/2: mask + default flags ----
i1, f1, s1 = pi32v2isa.decode(isa, bytes(area), MASK_SITE)
assert "&" in pi32v2isa.format(i1, f1)
t = dict(f1); t[[k for k in ("n", "i", "imm") if k in f1][0]] = 0xFF
e = pi32v2isa.encode(i1, t); assert len(e) == s1
area[MASK_SITE:MASK_SITE + s1] = e

i2, f2, s2 = pi32v2isa.decode(isa, bytes(area), DEFAULT_SITE)
assert pi32v2isa.format(i2, f2) == "r0 = 1"
t = dict(f2); t[[k for k in ("n", "i", "imm") if k in f2][0]] = 17
e = pi32v2isa.encode(i2, t); assert len(e) == s2
area[DEFAULT_SITE:DEFAULT_SITE + s2] = e

# ---- 3: brightness hook (same as before) ----
head = assemble(".text\n_p:\n    r2 = 179840\n    r2 = b[r2+3] (u)\n    r1 = r2 >> 4\n", 0x1E00000 + HOOK_OFF)
assert len(head) <= 0x10
area[HOOK_OFF:HOOK_OFF + 20] = head + b"\x00\x00" * ((0x10 - len(head)) // 2) + pristine[HOOK_OFF + 0x10:HOOK_OFF + 0x14]

# ---- 4a: full_check function in free space ----
FUNC_VA = 0x1E00000 + FUNC_OFF
func_src = f"""
.text
_full_check:
    [--sp] = {{rets, r7-r4}}
    r4 = 179840
    r1 = 0
    r0 = b[r15+59] (u)
    if (r0 != 0) goto charging
    r0 = 0
    [r4+44] = r0
    goto done
charging:
    r0 = 712
    r0 = b[r15+r0] (u)
    if (r0 == 0) goto no_hw_full
    r0 = {TARGET}
    [r4+44] = r0
    r1 = 1
    goto done
no_hw_full:
    r0 = [r4+44]
    r2 = {TARGET}
    if (r0 < r2) goto accumulate
    r1 = 1
    goto done
accumulate:
    r3 = b[r15+94] (u)
    r2 = 100
    if (r3 < r2) goto below100
    r0 = [r4+44]
    r0 = r0 + 1
    [r4+44] = r0
    r2 = {TARGET}
    if (r0 < r2) goto done
    r1 = 1
    goto done
below100:
    r2 = 98
    if (r3 <= r2) goto reset_cnt
    goto done
reset_cnt:
    r0 = 0
    [r4+44] = r0
done:
    r0 = b[r15+94] (u)
    {{pc, r7-r4}} = [sp++]
"""
func = assemble(func_src, FUNC_VA)
print(f"[ok] full_check: {len(func)} bytes at 0x{FUNC_OFF:x} (free 212)")
assert len(func) <= 212
area[FUNC_OFF:FUNC_OFF + len(func)] = func

# ---- 4b: hook block at 0x63B80 ----
blk = assemble(""".text
_p:
    call full_check
    if (r1 == 0) goto blink_path
    r6 = 4
    goto solid_path
""", 0x1E00000 + BLOCK_OFF, {
    "full_check": FUNC_VA,
    "blink_path": 0x1E00000 + 0x63B94,
    "solid_path": 0x1E00000 + 0x63BD0,
})
print(f"[ok] block: {len(blk)} bytes")
assert len(blk) <= BLOCK_LEN, len(blk)
area[BLOCK_OFF:BLOCK_OFF + BLOCK_LEN] = blk + b"\x00\x00" * ((BLOCK_LEN - len(blk)) // 2)

print("\n=== block ===")
print(show(BLOCK_OFF, BLOCK_LEN))
print("=== function (first 12) ===")
print(show(FUNC_OFF, 24))

# ---- CRCs + rebuild ----
struct.pack_into("<H", area, PC_ENT + 2, bp.crc16(bytes(area[PC_ABS:PC_ABS + PC_SIZE])))
struct.pack_into("<H", area, PC_ENT, bp.crc16(bytes(area[PC_ENT + 2:PC_ENT + 0x20])))
struct.pack_into("<H", area, TONE_OFF + 2, bp.crc16(bytes(area[TONE_OFF + 0x20:TONE_OFF + TONE_LEN])))
struct.pack_into("<H", area, TONE_OFF, bp.crc16(bytes(area[TONE_OFF + 2:TONE_OFF + 0x20])))

enc = bp.area_crypt(bytes(area), bp.CHIP_KEY)
flash = bytearray(orig_flash)
flash[bp.FLASH_APP_OFF:bp.FLASH_APP_OFF + bp.FLASH_APP_LEN] = enc
flash = bytes(flash)
new_isd = bp.rebuild_jl_fw_with_flash(d["data\\jl_isd.fw"], flash)
new_ufw = bp.rebuild_jl_fw_with_flash(d["data\\update_.ufw"], flash, hdr_key=0xFFFF)
new_blob = bytearray(blob)
for name, payload in (("data\\bt_update_.bin", enc), ("data\\jl_isd.fw", new_isd), ("data\\update_.ufw", new_ufw)):
    _, eoff, _, _, _, o, sz, _, _ = raw[name]
    new_blob[o:o + sz] = payload
    struct.pack_into("<H", new_blob, eoff + 2, bp.crc16(payload))
cnt = pkg["cnt"]
struct.pack_into("<H", new_blob, 2, bp.crc16(bytes(new_blob[0x20:0x20 + cnt * 0x210])))
struct.pack_into("<H", new_blob, 0, bp.crc16(bytes(new_blob[2:0x20])))
new_blob = bytes(new_blob)
comp = zlib.compress(new_blob, 9)
new_exe = exe[:bp.OVERLAY_OFF] + struct.pack(">I", len(new_blob)) + comp
bp.verify_output_exe(new_exe, exe)

name = "GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe"
open(os.path.join(OUT, name), "wb").write(new_exe)
changed = [i for i in range(len(area)) if area[i] != pristine[i]]
print(f"\nwrote {len(new_exe)} bytes; area changes {len(changed)}")
print("changed:", [hex(x) for x in changed])
