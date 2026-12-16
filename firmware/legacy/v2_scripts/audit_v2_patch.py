"""Audit the patched firmware: list every changed byte and re-disassemble the site."""
import sys, zlib, struct
sys.path.insert(0, r".\firmware\legacy")
import build_t3pro_patch as bp
import pi32v2isa

SRC = r".\build_root\rust_v2\firmware\GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe"
OUT = r".\work\v2_patch_build\GDF-G560159_v2_nofull_pct.exe"

def area_of(exe):
    blob = zlib.decompress(exe[bp.OVERLAY_OFF + 4:])
    pkg = bp.unpack_jl_package_zip(blob)
    d = {e[7]: e[8] for e in pkg["entries"]}
    _, m = bp.verify_jl_fw_container(d["data\\jl_isd.fw"], "x")
    flash = m["flash.bin"][4]
    return bp.area_crypt(flash[bp.FLASH_APP_OFF:bp.FLASH_APP_OFF + bp.FLASH_APP_LEN], bp.CHIP_KEY), exe

a0, e0 = area_of(open(SRC, "rb").read())
a1, e1 = area_of(open(OUT, "rb").read())

print(f"exe size  : {len(e0)} -> {len(e1)}")
print(f"area size : {len(a0)} -> {len(a1)}")

diffs = [i for i in range(min(len(a0), len(a1))) if a0[i] != a1[i]]
print(f"area bytes changed: {len(diffs)}")
for i in diffs:
    print(f"  0x{i:05x}: {a0[i]:02x} -> {a1[i]:02x}")

isa = pi32v2isa.load(bp.ISA_TOML_PATH)
print("\n--- disassembly at the patch site (patched) ---")
pc = 0x63B7E
while pc < 0x63B9A:
    insn, vals, sz = pi32v2isa.decode(isa, a1, pc)
    print(f"  {pc:06x}  ({sz}B) {pi32v2isa.format(insn, vals)}")
    pc += sz

print("\n--- CRCs after patch ---")
for label, off in (("pc.wtg data", 0x5BA2A), ("pc.wtg hdr", 0x5BA28),
                   ("tone dir data", 0x5B6CA), ("tone dir hdr", 0x5B6C8)):
    print(f"  {label:15s} 0x{struct.unpack_from('<H', a1, off)[0]:04x}")
print("  pc.wtg payload crc16:", hex(bp.crc16(a1[0x638B8:0x638B8+0x578])))
print("  tone dir  crc16     :", hex(bp.crc16(a1[0x5B6C8+0x20:0x5B6C8+0x8770])))

# outside tone region nothing may have changed
tone_start, tone_end = 0x5B6C8, 0x5B6C8 + 0x8770
outside = [i for i in diffs if not (tone_start <= i < tone_end)]
print(f"\nchanges outside the tone region: {len(outside)} {outside}")
