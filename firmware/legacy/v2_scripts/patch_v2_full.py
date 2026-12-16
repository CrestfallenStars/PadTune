"""Patch the v2 firmware: stop treating pct>=100 as 'fully charged'.

Cave code (pc.wtg, area 0x638B8):
    063b80  r1 = 712
    063b84  r1 = b[r15+r1] (u)     ; hardware full flag
    063b88  if (r1 != 0) goto 6    ; -> solid
    063b8a  r1 = 100               ; <-- patched to 101
    063b8c  if (r0 < r1) goto 4    ; -> blink path
    063b90  r6 = 4                 ; solid (premature full)

Changing 100 -> 101 makes the "pct>=100" clause impossible (pct is 0..100), so
only the stock hardware full flag can latch the all-solid state.
"""
import struct
import sys
import zlib

sys.path.insert(0, r".\firmware\legacy")
import build_t3pro_patch as bp
import pi32v2isa

SRC_EXE = r".\build_root\rust_v2\firmware\GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe"
OUT_DIR = r".\work\v2_patch_build"
import os
os.makedirs(OUT_DIR, exist_ok=True)

TONE_DIR_OFF = 0x5B6C8
TONE_DIR_LEN = 0x8770
PC_WTG_ENT = 0x5BA28
PC_WTG_ABS = 0x638B8
PC_WTG_SIZE = 0x578
PATCH_VA = 0x63B8A

# ---------- 1. unpack ----------
exe = open(SRC_EXE, "rb").read()
blob = zlib.decompress(exe[bp.OVERLAY_OFF + 4:])
pkg = bp.unpack_jl_package_zip(blob)
raw = {e[7]: e for e in pkg["entries"]}
by_name = {e[7]: e[8] for e in pkg["entries"]}
orig_isd = by_name["data\\jl_isd.fw"]
orig_ufw = by_name["data\\update_.ufw"]
_, isd_m = bp.verify_jl_fw_container(orig_isd, "src jl_isd.fw")
orig_flash = isd_m["flash.bin"][4]
area = bytearray(bp.area_crypt(orig_flash[bp.FLASH_APP_OFF:bp.FLASH_APP_OFF + bp.FLASH_APP_LEN],
                               bp.CHIP_KEY))

# ---------- 2. verify existing CRCs before touching anything ----------
assert struct.unpack_from("<H", area, PC_WTG_ENT)[0] == bp.crc16(area[PC_WTG_ENT + 2:PC_WTG_ENT + 0x20])
assert struct.unpack_from("<H", area, PC_WTG_ENT + 2)[0] == bp.crc16(area[PC_WTG_ABS:PC_WTG_ABS + PC_WTG_SIZE])
assert struct.unpack_from("<H", area, TONE_DIR_OFF)[0] == bp.crc16(area[TONE_DIR_OFF + 2:TONE_DIR_OFF + 0x20])
assert struct.unpack_from("<H", area, TONE_DIR_OFF + 2)[0] == bp.crc16(area[TONE_DIR_OFF + 0x20:TONE_DIR_OFF + TONE_DIR_LEN])
print("[ok] tone entry + dir CRCs verified on the unmodified area")

# ---------- 3. patch the instruction ----------
isa = pi32v2isa.load(bp.ISA_TOML_PATH)
insn, fields, size = pi32v2isa.decode(isa, bytes(area), PATCH_VA)
fmt = pi32v2isa.format(insn, fields)
print(f"at 0x{PATCH_VA:x}: '{fmt}' ({size}B) fields={fields}")
assert fmt == "r1 = 100", f"unexpected instruction: {fmt}"

patched = False
for key in ("i", "n", "imm", "val"):
    if key in fields:
        trial = dict(fields)
        trial[key] = 101
        enc = pi32v2isa.encode(insn, trial)
        if len(enc) == size:
            back = pi32v2isa.format(*pi32v2isa.decode(isa, enc, 0)[:2])
            if back == "r1 = 101":
                area[PATCH_VA:PATCH_VA + size] = enc
                print(f"[ok] patched via field '{key}': {area[PATCH_VA:PATCH_VA+size].hex(' ')} -> '{back}'")
                patched = True
                break
assert patched, f"could not re-encode; fields = {list(fields)}"

# ---------- 4. recompute tone CRCs ----------
struct.pack_into("<H", area, PC_WTG_ENT + 2, bp.crc16(bytes(area[PC_WTG_ABS:PC_WTG_ABS + PC_WTG_SIZE])))
struct.pack_into("<H", area, PC_WTG_ENT, bp.crc16(bytes(area[PC_WTG_ENT + 2:PC_WTG_ENT + 0x20])))
struct.pack_into("<H", area, TONE_DIR_OFF + 2, bp.crc16(bytes(area[TONE_DIR_OFF + 0x20:TONE_DIR_OFF + TONE_DIR_LEN])))
struct.pack_into("<H", area, TONE_DIR_OFF, bp.crc16(bytes(area[TONE_DIR_OFF + 2:TONE_DIR_OFF + 0x20])))
assert struct.unpack_from("<H", area, PC_WTG_ENT + 2)[0] == bp.crc16(area[PC_WTG_ABS:PC_WTG_ABS + PC_WTG_SIZE])
print("[ok] tone entry + dir CRCs recomputed")

# ---------- 5. re-encrypt and rebuild every container ----------
enc_area = bp.area_crypt(bytes(area), bp.CHIP_KEY)
flash = bytearray(orig_flash)
flash[bp.FLASH_APP_OFF:bp.FLASH_APP_OFF + bp.FLASH_APP_LEN] = enc_area
flash = bytes(flash)

new_isd = bp.rebuild_jl_fw_with_flash(orig_isd, flash)
new_ufw = bp.rebuild_jl_fw_with_flash(orig_ufw, flash, hdr_key=0xFFFF)
new_bt = enc_area

new_blob = bytearray(blob)
for name, payload in (("data\\bt_update_.bin", new_bt),
                      ("data\\jl_isd.fw", new_isd),
                      ("data\\update_.ufw", new_ufw)):
    _, eoff, _, _, _, off, sz, _, _ = raw[name]
    assert len(payload) == sz
    new_blob[off:off + sz] = payload
    struct.pack_into("<H", new_blob, eoff + 2, bp.crc16(payload))
cnt = pkg["cnt"]
struct.pack_into("<H", new_blob, 2, bp.crc16(bytes(new_blob[0x20:0x20 + cnt * 0x210])))
struct.pack_into("<H", new_blob, 0, bp.crc16(bytes(new_blob[2:0x20])))
new_blob = bytes(new_blob)

comp = zlib.compress(new_blob, 9)
new_exe = exe[:bp.OVERLAY_OFF] + struct.pack(">I", len(new_blob)) + comp

# ---------- 6. verify ----------
bp.verify_output_exe(new_exe, exe)

exe_path = os.path.join(OUT_DIR, "GDF-G560159_v2_nofull_pct.exe")
open(exe_path, "wb").write(new_exe)
open(os.path.join(OUT_DIR, "jl_isd_patched.fw"), "wb").write(new_isd)
print(f"\nwrote {len(new_exe)} bytes -> {exe_path}")
print(f"size delta vs source: {len(new_exe) - len(exe)} bytes")
