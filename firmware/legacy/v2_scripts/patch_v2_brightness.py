"""v2 firmware + 2 patches:
   1. full-charge: only the hardware flag may latch 4-LED solid  (0x63B8A: 100 -> 101)
   2. brightness:  flags high nibble selects the RGB shift       (0x63A9C hook, 0x638E8 mask)
Levels: 0=100% 1=50% 2=25% 3=12.5% 4=6.2%
"""
import os
import struct
import sys
import zlib

RE = r".\firmware\legacy"
sys.path.insert(0, RE)
sys.path.insert(0, os.path.join(RE, "extracted", "tools"))
import build_t3pro_patch as bp
import pi32v2isa
from pi32v2isa import asm, elf, ld

SRC = r".\build_root\rust_v2\firmware\GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe"
OUT_DIR = r".\work\v2_bright_build"
os.makedirs(OUT_DIR, exist_ok=True)

TONE_OFF, TONE_LEN = 0x5B6C8, 0x8770
PC_ENT, PC_ABS, PC_SIZE = 0x5BA28, 0x638B8, 0x578

FULL_SITE = 0x63B8A       # r1 = 100
MASK_SITE = 0x638E8       # r0 = r0 & 0xF
HOOK_OFF, HOOK_LEN = 0x63A9C, 20
SCALE_RGB_SHIFT = 0x1E0101DC

isa = pi32v2isa.load(bp.ISA_TOML_PATH)
exe = open(SRC, "rb").read()
blob = zlib.decompress(exe[bp.OVERLAY_OFF + 4:])
pkg = bp.unpack_jl_package_zip(blob)
raw = {e[7]: e for e in pkg["entries"]}
d = {e[7]: e[8] for e in pkg["entries"]}
_, isd_m = bp.verify_jl_fw_container(d["data\\jl_isd.fw"], "src isd")
orig_flash = isd_m["flash.bin"][4]
area = bytearray(bp.area_crypt(orig_flash[bp.FLASH_APP_OFF:bp.FLASH_APP_OFF + bp.FLASH_APP_LEN], bp.CHIP_KEY))
pristine = bytes(area)

def show(off, n=20):
    pc, out = off, []
    while pc < off + n:
        r = pi32v2isa.decode(isa, bytes(area), pc)
        if r is None:
            out.append(f"  {pc:06x} <bad>"); break
        insn, vals, sz = r
        out.append(f"  {pc:06x} ({sz}B) {pi32v2isa.format(insn, vals)}")
        pc += sz
    return "\n".join(out)

print("=== before ===")
print(show(HOOK_OFF, HOOK_LEN))

# ---------- 1. full-charge ----------
insn, fields, size = pi32v2isa.decode(isa, bytes(area), FULL_SITE)
assert pi32v2isa.format(insn, fields) == "r1 = 100", pi32v2isa.format(insn, fields)
f2 = dict(fields); f2["n"] = 101
enc = pi32v2isa.encode(insn, f2)
assert len(enc) == size
area[FULL_SITE:FULL_SITE + size] = enc

# ---------- 2. flags mask ----------
insn, fields, size = pi32v2isa.decode(isa, bytes(area), MASK_SITE)
fmt = pi32v2isa.format(insn, fields)
assert fmt in ("r0 = r0 & 0xF", "r0 = r0 & 15"), fmt
patched_mask = False
for key in ("i", "n", "imm"):
    if key in fields:
        t = dict(fields); t[key] = 0xFF
        e = pi32v2isa.encode(insn, t)
        if len(e) == size:
            back = pi32v2isa.format(*pi32v2isa.decode(isa, e, 0)[:2])
            if "& 0xFF" in back or "& 255" in back:
                area[MASK_SITE:MASK_SITE + size] = e
                print(f"[ok] mask patched via '{key}': {back}")
                patched_mask = True
                break
assert patched_mask, f"mask re-encode failed, fields={list(fields)}"

# ---------- 2b. firmware default flags -> batt_led_en + shift 1 (50%) ----------
DEFAULT_SITE = 0x63976
insn, fields, size = pi32v2isa.decode(isa, bytes(area), DEFAULT_SITE)
fmt = pi32v2isa.format(insn, fields)
assert fmt == "r0 = 1", fmt
ok = False
for key in ("n", "i", "imm"):
    if key in fields:
        t = dict(fields); t[key] = 17
        e = pi32v2isa.encode(insn, t)
        if len(e) == size and pi32v2isa.format(*pi32v2isa.decode(isa, e, 0)[:2]) == "r0 = 17":
            area[DEFAULT_SITE:DEFAULT_SITE + size] = e
            print("[ok] firmware default flags patched: r0 = 17 (0x11)")
            ok = True
            break
assert ok, f"default flags patch failed: {list(fields)}"

# ---------- 3. brightness hook ----------
def assemble_text(src_text):
    obj = os.path.join(OUT_DIR, "hook.o")
    open(obj, "wb").write(asm.assemble_source(src_text, filename="hook.s", tab=isa))
    o = ld.Options()
    o.inputs = [("file", obj)]
    o.ttext = 0x1E00000 + HOOK_OFF
    o.output = os.path.join(OUT_DIR, "hook.elf")
    lk, data = ld.link(o)
    if data is None:
        print("link errors:")
        for m in getattr(lk, "errors", []):
            print("  ", m)
        raise SystemExit(1)
    e = elf.read(data)
    return bytes(next(s for s in e.sections if s.name == ".text").data)

HOOK_VA = 0x1E00000 + HOOK_OFF
prefix = ".text\n_p:\n    r2 = 179840\n    r2 = b[r2+3] (u)\n    r1 = r2 >> 4\n"
head = assemble_text(prefix)
print(f"[ok] hook head assembled: {len(head)} bytes")
# Reuse the original 4-byte `goto scale_rgb_shift` verbatim by placing it at the
# same address (HOOK_OFF + 0x10); its encoded target is therefore unchanged.
GOTO_OFF_IN_HOOK = 0x10
assert len(head) <= GOTO_OFF_IN_HOOK, f"head too big: {len(head)}"
goto_bytes = pristine[HOOK_OFF + GOTO_OFF_IN_HOOK:HOOK_OFF + GOTO_OFF_IN_HOOK + 4]
print(f"[ok] reusing original goto bytes: {goto_bytes.hex(' ')}")
code = head + b"\x00\x00" * ((GOTO_OFF_IN_HOOK - len(head)) // 2) + goto_bytes
print(f"[ok] hook assembled: {len(code)} bytes (slot {HOOK_LEN})")
assert len(code) == GOTO_OFF_IN_HOOK + 4
area[HOOK_OFF:HOOK_OFF + HOOK_LEN] = code + b"\x00\x00" * ((HOOK_LEN - len(code)) // 2)

print("\n=== after ===")
print(show(HOOK_OFF, HOOK_LEN))
print(show(FULL_SITE, 8))
print(show(MASK_SITE, 4))

# ---------- 4. CRCs ----------
struct.pack_into("<H", area, PC_ENT + 2, bp.crc16(bytes(area[PC_ABS:PC_ABS + PC_SIZE])))
struct.pack_into("<H", area, PC_ENT, bp.crc16(bytes(area[PC_ENT + 2:PC_ENT + 0x20])))
struct.pack_into("<H", area, TONE_OFF + 2, bp.crc16(bytes(area[TONE_OFF + 0x20:TONE_OFF + TONE_LEN])))
struct.pack_into("<H", area, TONE_OFF, bp.crc16(bytes(area[TONE_OFF + 2:TONE_OFF + 0x20])))
assert struct.unpack_from("<H", area, PC_ENT + 2)[0] == bp.crc16(area[PC_ABS:PC_ABS + PC_SIZE])
assert struct.unpack_from("<H", area, TONE_OFF + 2)[0] == bp.crc16(area[TONE_OFF + 0x20:TONE_OFF + TONE_LEN])
print("\n[ok] tone entry + dir CRCs recomputed")

# ---------- 5. rebuild ----------
enc = bp.area_crypt(bytes(area), bp.CHIP_KEY)
flash = bytearray(orig_flash)
flash[bp.FLASH_APP_OFF:bp.FLASH_APP_OFF + bp.FLASH_APP_LEN] = enc
flash = bytes(flash)

new_isd = bp.rebuild_jl_fw_with_flash(d["data\\jl_isd.fw"], flash)
new_ufw = bp.rebuild_jl_fw_with_flash(d["data\\update_.ufw"], flash, hdr_key=0xFFFF)
new_blob = bytearray(blob)
for name, payload in (("data\\bt_update_.bin", enc), ("data\\jl_isd.fw", new_isd), ("data\\update_.ufw", new_ufw)):
    _, eoff, _, _, _, o, sz, _, _ = raw[name]
    assert len(payload) == sz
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
open(os.path.join(OUT_DIR, name), "wb").write(new_exe)
open(os.path.join(OUT_DIR, "jl_isd_patched.fw"), "wb").write(new_isd)
print(f"\nwrote {len(new_exe)} bytes (source {len(exe)}, delta {len(new_exe)-len(exe)})")
changed = [i for i in range(len(area)) if area[i] != pristine[i]]
print(f"area bytes changed: {len(changed)} at {[hex(x) for x in changed]}")
