#!/usr/bin/env python3
"""
GameSir T3 Pro / Tarantula Pro (G560159 / AC695X BR23)
Reproducible Custom Firmware v4.5 Builder & Verifier

Assembles `firmware/src/cave_v45.s` with the bundled `pi32v2isa` toolchain,
patches the 12 hook sites in the stock v2.06 firmware (`firmware/stock/`),
recalculates all container CRC-16 checksums (SDFILE / app_area / flash /
jl_isd.fw / update_.ufw / JL_PACKAGE_ZIP), and packs the official PE overlay
without touching the PE header or Authenticode signature.

Usage:
  python firmware/build_firmware.py --out-dir firmware/out --verify-baseline
"""

import argparse
import hashlib
import os
import struct
import sys
import tempfile
import zlib

FIRMWARE_DIR = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.join(FIRMWARE_DIR, "tools")
sys.path.insert(0, TOOLS_DIR)

import pi32v2isa  # noqa: E402
from pi32v2isa import asm, elf, ld  # noqa: E402

ORIG_EXE_NAME = "GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe"
DEFAULT_STOCK_EXE = os.path.join(FIRMWARE_DIR, "stock", ORIG_EXE_NAME)
DEFAULT_CAVE_SRC = os.path.join(FIRMWARE_DIR, "src", "cave_v45.s")
ISA_TOML_PATH = os.path.join(TOOLS_DIR, "pi32v2isa", "isa", "pi32v2.toml")

# Expected deterministic hashes (independent of host OS zlib compression bytes)
STOCK_EXE_SHA256 = "8df0e435a9a52b25a09659cb675e4392baf6de343884e69352409fc4e3ab5b52"
V45_BASELINE_SHA256 = {
    "cave":     "537128e47efff960bfd8b378dfc554221d1bd5d4a28c076efb66598a083d38ab",
    "app_area": "d7c405865b5e216befe2b5688572cde1d46fde224dc3bac3624edd72ca9d0e2f",
    "flash":    "8a99f718a198ffe8647fe1d9082371d4452bdb6e2fe1156451d378850a551f0c",
    "blob":     "b46d17ad99edf7c386b989eab2fc8c9ee2be8e00d044478c2811c55626d57791",
}

# Verified firmware container & memory constants
OVERLAY_OFF = 0x516FA0          # SecurityDir.VA (0x515A20) + Size (0x1580)
CHIP_KEY = 0xA80F               # Decoded from jl_isd.fw & update_.ufw tail.bin
FLASH_APP_OFF = 0x3020
FLASH_APP_LEN = 0x63E38
APP_AREA_LEN = 0x5B6C8
APP_CODE_OFF = 0xC0
APP_CODE_LEN = 0x5B298

APP_AREA_VA = 0x1E00000
APP_CODE_VA = APP_AREA_VA + APP_CODE_OFF  # 0x1E000C0

# Code cave: tone/paired.wtg (area + 0x0616A8, 2080 bytes, 0 speaker refs)
CAVE_AREA_OFF = 0x0616A8
CAVE_MAX_LEN = 0x820            # 2080 bytes
CAVE_VA = APP_AREA_VA + CAVE_AREA_OFF  # 0x1E616A8

TONE_DIR_OFF = 0x5B6C8
TONE_DIR_LEN = 0x08770
PAIRED_WTG_ENT_OFF = 0x5B968

# External stock firmware symbols (VA = APP_CODE_VA + code_off)
STOCK_SYMS = {
    "syscfg_read":          APP_CODE_VA + 0x048BD0,
    "syscfg_write":         APP_CODE_VA + 0x048CA8,
    "flash_lock":           APP_CODE_VA + 0x00B408,
    "flash_unlock":         APP_CODE_VA + 0x00B414,
    "save_vm_41":           APP_CODE_VA + 0x0100E4,
    "rgb_fill_helper":      APP_CODE_VA + 0x01013E,
    "chg_lightbar_set":     APP_CODE_VA + 0x0180BA,
    "is_wireless_conn":     APP_CODE_VA + 0x00A802,
    "hid_unknown_cont":     APP_CODE_VA + 0x0105B0,
    "hid_send_reply":       APP_CODE_VA + 0x0111DA,
    "chg_bar_stock_cont":   APP_CODE_VA + 0x019FB8,
    "led_merge_19240":      APP_CODE_VA + 0x019240,
    "sleep_do_sleep":       APP_CODE_VA + 0x01E930,
    "sleep_keep_awake":     APP_CODE_VA + 0x01E77C,
    "led_idle_do_off":      APP_CODE_VA + 0x01E966,
    "led_idle_keep_on":     APP_CODE_VA + 0x01E71E,
}

_CRC_T = [
    0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50A5, 0x60C6, 0x70E7,
    0x8108, 0x9129, 0xA14A, 0xB16B, 0xC18C, 0xD1AD, 0xE1CE, 0xF1EF,
]


def crc16(data: bytes, crc: int = 0) -> int:
    for byte in data:
        crc = (_CRC_T[((crc >> 12) ^ (byte >> 4)) & 0xF] ^ (crc << 4)) & 0xFFFF
        crc = (_CRC_T[((crc >> 12) ^ (byte & 0xF)) & 0xF] ^ (crc << 4)) & 0xFFFF
    return crc


def lfsr_next(v: int) -> int:
    w10 = v & 0xFFFFFFFF
    w16 = (w10 >> 0xF) & 1
    w15 = ((w10 & 0xFFFF) >> 0xB & 1) ^ w16
    w1 = (w10 << 1) & 0xFFFFFFFF
    w3 = w1 & 0xFFFFE000
    w4 = w1 & 0x40
    w1 = (w1 & ~1) | ((w10 >> 0xF) & 1)
    w3 = (w3 & ~(1 << 0xC)) | ((w15 & 1) << 0xC)
    w15b = w10 & 0xFF
    w10b = (w15b >> 7) & 1
    w15 = ((w15b >> 4) & 1) ^ w16
    w3 = (w3 & ~(1 << 0xB)) | (((w10 >> 0xA) & 1) << 0xB)
    w4 = (w4 & ~0b11) | (w1 & 0b11)
    w3 = (w3 & ~(1 << 0xA)) | (((w10 >> 9) & 1) << 0xA)
    w4 = (w4 & ~(1 << 4)) | (((w10 >> 3) & 1) << 4)
    w3 = (w3 & ~(1 << 9)) | (((w10 >> 8) & 1) << 9)
    w4 = (w4 & ~(1 << 3)) | (((w10 >> 2) & 1) << 3)
    w3 = (w3 & ~(1 << 8)) | ((w10b & 1) << 8)
    w4 = (w4 & ~(1 << 2)) | (((w10 >> 1) & 1) << 2)
    w3 = (w3 & ~(1 << 7)) | (((w10 >> 6) & 1) << 7)
    w4 = (w4 & ~(1 << 5)) | ((w15 & 1) << 5)
    return (w4 | w3) & 0xFFFFFFFF


def xcode_raw(buf: bytes, seed: int) -> bytes:
    b = bytearray(buf)
    v = seed
    for i in range(len(b)):
        b[i] ^= (v & 0xFF)
        v = lfsr_next(v)
    return bytes(b)


def area_crypt(buf: bytes, seed0: int = CHIP_KEY) -> bytes:
    out = bytearray(buf)
    st = seed0
    blk = 0
    for i in range(len(out)):
        if i and i % 32 == 0:
            blk += 1
            st = seed0 ^ ((blk * 32) >> 2)
        out[i] ^= (st & 0xFF)
        st = lfsr_next(st)
    return bytes(out)


def decode_tail_key(tail: bytes) -> int:
    assert len(tail) == 0x40
    assert tail[0x22:0x28] == bytes.fromhex("139265367342"), "Invalid tail magic"
    stored_crc = struct.unpack_from("<H", tail, 0x20)[0]
    assert stored_crc == crc16(tail[:0x20]), "Invalid tail CRC16"
    b = tail[:32]
    s = sum(b[:16]) & 0xFF
    thresh = 0x55 if s <= 0x10 else (0xAA if s >= 0xE0 else s)
    key = 0
    for i in range(16):
        if (b[16 + i] ^ b[15 - i]) < thresh:
            key |= (1 << i)
    return key


def unpack_jl_package_zip(blob: bytes) -> dict:
    tail_key = decode_tail_key(
        blob[-0x40:] if blob[-0x40:][0x22:0x28] == bytes.fromhex("139265367342") else blob[0x1AE600:0x1AE640]
    )
    assert tail_key == 0xFFFF, f"Unexpected blob tail key {hex(tail_key)}"
    hdr_crc, tbl_crc, cnt, total_sz = struct.unpack_from("<HHII", blob, 0)
    assert hdr_crc == crc16(blob[2:0x20]), f"blob hdr_crc mismatch: {hex(hdr_crc)}"
    assert tbl_crc == crc16(blob[0x20:0x20 + cnt * 0x210]), "blob tbl_crc mismatch"
    assert total_sz == len(blob)
    entries = []
    for i in range(cnt):
        eoff = 0x20 + i * 0x210
        flag, idx, dcrc, off, sz, _rsv = struct.unpack_from("<BBHIII", blob, eoff)
        name = blob[eoff + 0x10:eoff + 0x210].split(b"\x00")[0].decode("ascii")
        data = blob[off:off + sz]
        assert dcrc == crc16(data), f"blob entry {name} CRC mismatch"
        entries.append((i, eoff, flag, idx, dcrc, off, sz, name, data))
    return {"cnt": cnt, "entries": entries}


def verify_jl_fw_container(fw: bytes, label: str, hdr_key: int = None):
    tail_key = decode_tail_key(fw[-0x40:])
    key = tail_key if hdr_key is None else hdr_key
    hdr = xcode_raw(fw[:0x40], key)
    hcrc, tcrc, total, cnt = struct.unpack_from("<HHIH", hdr, 0)
    assert hcrc == crc16(hdr[2:0x40]), f"{label} hdr_crc mismatch"
    assert tcrc == crc16(fw[0x40:0x40 + cnt * 0x50]), f"{label} tbl_crc mismatch"
    assert total == len(fw), f"{label} total_size mismatch"
    members = {}
    for i in range(cnt):
        ent = xcode_raw(fw[0x40 + i * 0x50:0x40 + (i + 1) * 0x50], key)
        idx, dcrc = struct.unpack_from("<HH", ent, 2)
        off, sz, rsz = struct.unpack_from("<III", ent, 8)
        name = ent[0x40:0x50].split(b"\x00")[0].decode("ascii")
        if key != 0xFFFF or name in ("flash.bin", "ota.bin", "tail.bin", "info.log"):
            check_len = sz if key == 0xFFFF else rsz
            calc = crc16(fw[off:off + check_len])
            assert dcrc == calc, f"{label}[{i}] {name} dcrc mismatch: {hex(dcrc)} vs {hex(calc)}"
        members[name] = (i, off, sz, rsz, fw[off:off + sz])
    return tail_key, members


def rebuild_jl_fw_with_flash(orig_fw: bytes, new_flash: bytes, hdr_key: int = None) -> bytes:
    tail_key = decode_tail_key(orig_fw[-0x40:])
    key = tail_key if hdr_key is None else hdr_key
    fw = bytearray(orig_fw)
    hdr = bytearray(xcode_raw(fw[:0x40], key))
    _, _, _, cnt = struct.unpack_from("<HHIH", hdr, 0)

    ent0 = bytearray(xcode_raw(fw[0x40:0x90], key))
    name0 = ent0[0x40:0x50].split(b"\x00")[0].decode("ascii")
    off0, sz0, rsz0 = struct.unpack_from("<III", ent0, 8)
    assert name0 == "flash.bin" and sz0 == rsz0 == len(new_flash)

    fw[off0:off0 + sz0] = new_flash
    struct.pack_into("<H", ent0, 4, crc16(new_flash))
    fw[0x40:0x90] = xcode_raw(bytes(ent0), key)

    new_tcrc = crc16(bytes(fw[0x40:0x40 + cnt * 0x50]))
    struct.pack_into("<H", hdr, 2, new_tcrc)
    new_hcrc = crc16(bytes(hdr[2:0x40]))
    struct.pack_into("<H", hdr, 0, new_hcrc)
    fw[0:0x40] = xcode_raw(bytes(hdr), key)
    return bytes(fw)


def assemble_cave(isa_tbl, cave_src_path: str) -> tuple[bytes, dict]:
    with open(cave_src_path, "r", encoding="utf-8") as f:
        src = f.read()
    obj_bytes = asm.assemble_source(src, filename=os.path.basename(cave_src_path), tab=isa_tbl)
    with tempfile.TemporaryDirectory() as td:
        obj_path = os.path.join(td, "cave.o")
        with open(obj_path, "wb") as f:
            f.write(obj_bytes)
        opts = ld.Options()
        opts.inputs = [("file", obj_path)]
        opts.ttext = CAVE_VA
        opts.defsyms = [(k, hex(v)) for k, v in STOCK_SYMS.items()]
        link_res, elf_bytes = ld.link(opts)
        if elf_bytes is None:
            for err in getattr(link_res, "errors", []):
                print("  [LD ERROR]", err, file=sys.stderr)
            raise RuntimeError("Failed to link cave_v45.s")
        e = elf.read(elf_bytes)
        syms = {sym.name: sym.value for sym in getattr(e, "symbols", []) if sym.name}
        code_bytes = None
        for s in e.sections:
            if s.name == ".text":
                code_bytes = bytes(s.data)
                break
        if code_bytes is None:
            raise RuntimeError("No .text section in linked ELF")
        assert len(code_bytes) <= CAVE_MAX_LEN, (
            f"Code cave overflow: {len(code_bytes)} > {CAVE_MAX_LEN} bytes"
        )
        return code_bytes, syms


def assemble_patch_snippet(isa_tbl, va: int, asm_text: str, syms: dict, expected_len: int) -> bytes:
    full_src = ".text\n_patch:\n" + asm_text + "\n"
    obj_bytes = asm.assemble_source(full_src, filename=f"patch_{va:x}.s", tab=isa_tbl)
    with tempfile.TemporaryDirectory() as td:
        obj_p = os.path.join(td, "p.o")
        with open(obj_p, "wb") as f:
            f.write(obj_bytes)
        opts = ld.Options()
        opts.inputs = [("file", obj_p)]
        opts.ttext = va
        opts.defsyms = [(k, hex(v)) for k, v in syms.items()]
        link_res, elf_bytes = ld.link(opts)
        if elf_bytes is None:
            for err in getattr(link_res, "errors", []):
                print("  [LD ERROR]", err, file=sys.stderr)
            raise RuntimeError(f"Failed to link patch snippet at 0x{va:08X}")
        e = elf.read(elf_bytes)
        data = bytes(next(s for s in e.sections if s.name == ".text").data)
        assert len(data) <= expected_len, f"Patch at 0x{va:08X} too large: {len(data)} > {expected_len}"
        if len(data) < expected_len:
            rem = expected_len - len(data)
            assert rem % 2 == 0
            nop_obj = asm.assemble_source(".text\n" + ("nop\n" * (rem // 2)), tab=isa_tbl)
            nop_p = os.path.join(td, "nop.o")
            with open(nop_p, "wb") as f:
                f.write(nop_obj)
            o2 = ld.Options()
            o2.inputs = [("file", nop_p)]
            o2.ttext = va + len(data)
            _, e2b = ld.link(o2)
            nops = bytes(next(s for s in elf.read(e2b).sections if s.name == ".text").data)
            assert len(nops) == rem
            data += nops
        return data


def disassemble_check(isa_tbl, data: bytes, base_va: int, label: str, verbose: bool, syms_by_va: dict):
    pc = 0
    count = 0
    while pc < len(data):
        va = base_va + pc
        res = pi32v2isa.decode(isa_tbl, data, pc)
        assert res is not None, f"Decode failed in {label} at VA 0x{va:08X}: {data[pc:pc+4].hex()}"
        insn, vals, sz = res
        if verbose:
            if va in syms_by_va:
                print(f"  <{syms_by_va[va]}>:")
            print(f"  0x{va:08x} ({sz}B) {data[pc:pc+sz].hex():<12} {pi32v2isa.format(insn, vals)}")
        pc += sz
        count += 1
    assert pc == len(data), f"{label}: decode boundary mismatch {pc} != {len(data)}"
    return count


def patch_app_area_v45(orig_area: bytes, cave_src_path: str, verbose: bool) -> tuple[bytes, bytes]:
    isa_tbl = pi32v2isa.load(ISA_TOML_PATH)

    cave_bytes, cave_syms = assemble_cave(isa_tbl, cave_src_path)
    all_syms = dict(STOCK_SYMS)
    all_syms.update(cave_syms)
    syms_by_va = {v: k for k, v in all_syms.items()}

    n_cave_insns = disassemble_check(
        isa_tbl, cave_bytes, CAVE_VA, "v4.5 Code Cave (tone/paired.wtg)", verbose, syms_by_va
    )
    print(f"  [OK] Code cave assembled: {len(cave_bytes)} / {CAVE_MAX_LEN} B ({CAVE_MAX_LEN - len(cave_bytes)} B free), {n_cave_insns} instructions")

    area = bytearray(orig_area)
    code = bytearray(area[APP_CODE_OFF:APP_CODE_OFF + APP_CODE_LEN])

    def apply_hook(name: str, code_off: int, byte_len: int, expect_insns: list[str], patch_asm: str):
        pc = code_off
        got = []
        while pc < code_off + byte_len:
            res = pi32v2isa.decode(isa_tbl, code, pc)
            assert res is not None
            insn, vals, sz = res
            got.append(pi32v2isa.format(insn, vals))
            pc += sz
        assert pc == code_off + byte_len, f"{name}: boundary mismatch"
        assert got == expect_insns, f"{name}: expected {expect_insns}, got {got}"

        va = APP_CODE_VA + code_off
        patch_bytes = assemble_patch_snippet(isa_tbl, va, patch_asm, all_syms, byte_len)
        code[code_off:code_off + byte_len] = patch_bytes
        disassemble_check(isa_tbl, patch_bytes, va, f"Hook {name}", verbose, syms_by_va)

    # 12 verified hook sites (Option B v4.5)
    apply_hook("1. Heap end -> 0x2BE80", 0x049B72, 6, ["r5 = 179968"], "r5 = 179840")
    apply_hook("2. Boot VM load", 0x007B90, 4, ["call 266300"], "call hook_boot_load")
    apply_hook("3. Deferred VM save", 0x01A762, 4, ["call -42626"], "call hook_deferred_save")
    apply_hook("4. HID cmd trampoline", 0x0105AA, 6, ["r0 = 4", "b[sp+9] = r0"], "goto hook_hid_cmd")
    apply_hook(
        "5a. Wireless sleep timer",
        0x01E91E, 18,
        ["r0 = [r15+700]", "r0 += 1", "r1 = r0 >> 2", "[r15+700] = r0", "if (r1 < 1605) goto -436"],
        "call hook_sleep_tick\nif (r0 != 0) goto sleep_do_sleep\ngoto sleep_keep_awake",
    )
    apply_hook(
        "5b. Wired LED idle timer",
        0x01E952, 20,
        ["r0 = h[r15+272] (u)", "r0 += 1", "r1 = uextra(r0, p:2, l:14)", "h[r15+272] = r0", "if (r1 < 1605) goto -584"],
        "call hook_led_idle_tick\nif (r0 != 0) goto led_idle_do_off\ngoto led_idle_keep_on",
    )
    apply_hook("5c. Wired LED activity reset", 0x01E718, 6, ["r0 = 0", "h[r15+272] = r0"], "call hook_led_idle_reset")
    apply_hook("6. 4-LED battery gauge", 0x019240, 8, ["r0 = 868", "r0 = b[r15+r0] (u)"], "call hook_batt_led_gauge")
    apply_hook("7. Charging lightbar toggle", 0x019FB0, 8, ["r0 = 712", "r0 = b[r15+r0] (u)"], "goto hook_chg_bar_check")
    apply_hook("8. RGB linear brightness scaler", 0x0195E6, 6, ["r1 = 1", "call -38096"], "call hook_rgb_scale")
    apply_hook(
        "9. Dynamic full-charge ADC clamp",
        0x01A4C0, 40,
        [
            "if (r2 >= 2030) {",
            "r0 = 2030",
            "r1 = r0.l (u)",
            "if (r1 <= 1665) {",
            "r0 = 1665",
            "r0 = r0.l (u)",
            "r0 = r0 * 0x64",
            "r1 = 4294800796",
            "r0 += r1",
            "r1 = 365",
            "r0 = r0 / r1 (s)",
        ],
        "call hook_batt_pct_calc",
    )
    apply_hook("10. Low-battery red bar toggle", 0x01C54C, 8, ["r0 = 820", "r0 = b[r15+r0] (u)"], "call hook_low_batt_bar_check")

    area[APP_CODE_OFF:APP_CODE_OFF + APP_CODE_LEN] = code
    padded_cave = cave_bytes + b"\xFF" * (CAVE_MAX_LEN - len(cave_bytes))
    area[CAVE_AREA_OFF:CAVE_AREA_OFF + CAVE_MAX_LEN] = padded_cave

    # Update app.bin, app_area_head, tone/paired.wtg, and tone dir CRCs
    struct.pack_into("<H", area, 0x22, crc16(bytes(area[APP_CODE_OFF:APP_CODE_OFF + APP_CODE_LEN])))
    struct.pack_into("<H", area, 0x20, crc16(bytes(area[0x22:0x40])))
    struct.pack_into("<H", area, 0x02, crc16(bytes(area[0x20:APP_AREA_LEN])))
    struct.pack_into("<H", area, 0x00, crc16(bytes(area[0x02:0x20])))

    struct.pack_into("<H", area, PAIRED_WTG_ENT_OFF + 2, crc16(bytes(area[CAVE_AREA_OFF:CAVE_AREA_OFF + CAVE_MAX_LEN])))
    struct.pack_into("<H", area, PAIRED_WTG_ENT_OFF + 0, crc16(bytes(area[PAIRED_WTG_ENT_OFF + 2:PAIRED_WTG_ENT_OFF + 32])))
    struct.pack_into("<H", area, TONE_DIR_OFF + 2, crc16(bytes(area[TONE_DIR_OFF + 0x20:TONE_DIR_OFF + TONE_DIR_LEN])))
    struct.pack_into("<H", area, TONE_DIR_OFF + 0, crc16(bytes(area[TONE_DIR_OFF + 2:TONE_DIR_OFF + 32])))

    return bytes(area), padded_cave


def rebuild_from_area(orig_exe: bytes, new_area: bytes) -> dict:
    orig_uncomp_len = struct.unpack_from(">I", orig_exe, OVERLAY_OFF)[0]
    orig_blob = zlib.decompress(orig_exe[OVERLAY_OFF + 4:])
    assert len(orig_blob) == orig_uncomp_len

    pkg = unpack_jl_package_zip(orig_blob)
    by_name = {e[7]: e for e in pkg["entries"]}

    orig_isd = by_name["data\\jl_isd.fw"][8]
    orig_ufw = by_name["data\\update_.ufw"][8]
    _, isd_members = verify_jl_fw_container(orig_isd, "orig jl_isd.fw")
    orig_flash = isd_members["flash.bin"][4]

    enc_area = area_crypt(new_area, CHIP_KEY)
    assert len(enc_area) == FLASH_APP_LEN

    new_flash = bytearray(orig_flash)
    new_flash[FLASH_APP_OFF:FLASH_APP_OFF + FLASH_APP_LEN] = enc_area
    new_flash = bytes(new_flash)

    new_isd = rebuild_jl_fw_with_flash(orig_isd, new_flash)
    new_ufw = rebuild_jl_fw_with_flash(orig_ufw, new_flash, hdr_key=0xFFFF)
    new_bt = enc_area

    new_blob = bytearray(orig_blob)
    for name, payload in [
        ("data\\bt_update_.bin", new_bt),
        ("data\\jl_isd.fw", new_isd),
        ("data\\update_.ufw", new_ufw),
    ]:
        _, eoff, _, _, _, off, sz, _, _ = by_name[name]
        assert len(payload) == sz
        new_blob[off:off + sz] = payload
        struct.pack_into("<H", new_blob, eoff + 2, crc16(payload))

    cnt = pkg["cnt"]
    struct.pack_into("<H", new_blob, 2, crc16(bytes(new_blob[0x20:0x20 + cnt * 0x210])))
    struct.pack_into("<H", new_blob, 0, crc16(bytes(new_blob[2:0x20])))
    new_blob = bytes(new_blob)

    comp = zlib.compress(new_blob, 9)
    new_exe = orig_exe[:OVERLAY_OFF] + struct.pack(">I", len(new_blob)) + comp
    return {
        "area": new_area,
        "flash": new_flash,
        "jl_isd": new_isd,
        "update_ufw": new_ufw,
        "blob": new_blob,
        "exe": new_exe,
    }


def verify_output_exe(exe_bytes: bytes, orig_exe: bytes):
    assert exe_bytes[:OVERLAY_OFF] == orig_exe[:OVERLAY_OFF], "PE/Authenticode prefix modified!"
    uncomp_len = struct.unpack_from(">I", exe_bytes, OVERLAY_OFF)[0]
    blob = zlib.decompress(exe_bytes[OVERLAY_OFF + 4:])
    assert len(blob) == uncomp_len

    pkg = unpack_jl_package_zip(blob)
    by_name = {e[7]: e[8] for e in pkg["entries"]}
    k_isd, m_isd = verify_jl_fw_container(by_name["data\\jl_isd.fw"], "v4.5 jl_isd.fw")
    k_ufw, m_ufw = verify_jl_fw_container(by_name["data\\update_.ufw"], "v4.5 update_.ufw", hdr_key=0xFFFF)
    assert k_isd == CHIP_KEY and k_ufw == CHIP_KEY
    assert m_isd["flash.bin"][4] == m_ufw["flash.bin"][4]

    flash = m_isd["flash.bin"][4]
    assert by_name["data\\bt_update_.bin"] == flash[FLASH_APP_OFF:FLASH_APP_OFF + FLASH_APP_LEN]
    area = area_crypt(flash[FLASH_APP_OFF:FLASH_APP_OFF + FLASH_APP_LEN], CHIP_KEY)

    assert struct.unpack_from("<H", area, 0x00)[0] == crc16(area[0x02:0x20])
    assert struct.unpack_from("<H", area, 0x02)[0] == crc16(area[0x20:APP_AREA_LEN])
    assert struct.unpack_from("<H", area, 0x20)[0] == crc16(area[0x22:0x40])
    assert struct.unpack_from("<H", area, 0x22)[0] == crc16(area[APP_CODE_OFF:APP_CODE_OFF + APP_CODE_LEN])
    assert struct.unpack_from("<H", area, PAIRED_WTG_ENT_OFF)[0] == crc16(area[PAIRED_WTG_ENT_OFF + 2:PAIRED_WTG_ENT_OFF + 32])
    assert struct.unpack_from("<H", area, PAIRED_WTG_ENT_OFF + 2)[0] == crc16(area[CAVE_AREA_OFF:CAVE_AREA_OFF + CAVE_MAX_LEN])
    assert struct.unpack_from("<H", area, TONE_DIR_OFF)[0] == crc16(area[TONE_DIR_OFF + 2:TONE_DIR_OFF + 32])
    assert struct.unpack_from("<H", area, TONE_DIR_OFF + 2)[0] == crc16(area[TONE_DIR_OFF + 0x20:TONE_DIR_OFF + TONE_DIR_LEN])

    print("  [PASS] Full container & CRC-16 verification passed (PE/Authenticode untouched).")


def main():
    ap = argparse.ArgumentParser(
        description="Build GameSir T3 Pro / Tarantula Pro v4.5 Custom Firmware Updater / 构建增强固件升级器"
    )
    ap.add_argument("--stock-exe", default=DEFAULT_STOCK_EXE, help="Path to stock OEM v2.06 updater EXE / 原厂升级器路径")
    ap.add_argument("--cave-src", default=DEFAULT_CAVE_SRC, help="Path to cave_v45.s / 代码洞汇编源码路径")
    ap.add_argument("--out-dir", default=os.path.join(FIRMWARE_DIR, "out"), help="Output directory / 输出目录")
    ap.add_argument("--verify-baseline", action="store_true", help="Assert exact SHA-256 parity against v4.5 baseline")
    ap.add_argument("--verbose", action="store_true", help="Print full cave and hook disassembly")
    args = ap.parse_args()

    with open(args.stock_exe, "rb") as f:
        orig_exe = f.read()
    stock_sha = hashlib.sha256(orig_exe).hexdigest()
    print(f"Stock OEM EXE : {args.stock_exe}")
    print(f"Stock SHA-256 : {stock_sha}")
    if os.path.abspath(args.stock_exe) == os.path.abspath(DEFAULT_STOCK_EXE):
        assert stock_sha == STOCK_EXE_SHA256, f"Stock EXE SHA-256 mismatch: {stock_sha}"

    # Extract stock app_area.bin cleanly from stock EXE
    orig_blob = zlib.decompress(orig_exe[OVERLAY_OFF + 4:])
    orig_pkg = unpack_jl_package_zip(orig_blob)
    orig_by_name = {e[7]: e[8] for e in orig_pkg["entries"]}
    _, orig_isd_m = verify_jl_fw_container(orig_by_name["data\\jl_isd.fw"], "stock jl_isd.fw")
    orig_flash = orig_isd_m["flash.bin"][4]
    orig_area = area_crypt(orig_flash[FLASH_APP_OFF:FLASH_APP_OFF + FLASH_APP_LEN], CHIP_KEY)

    print("\n[1/4] 0-diff identity round-trip check...")
    rt = rebuild_from_area(orig_exe, orig_area)
    assert rt["blob"] == orig_blob, "0-diff round-trip uncompressed blob mismatch!"
    print("  [PASS] 0-diff identity round-trip matches stock blob 100% bit-for-bit.")

    print("\n[2/4] Assembling cave_v45.s and patching 12 hook sites...")
    new_area, padded_cave = patch_app_area_v45(orig_area, args.cave_src, verbose=args.verbose)

    print("\n[3/4] Rebuilding containers & verifying CRCs...")
    res = rebuild_from_area(orig_exe, new_area)
    verify_output_exe(res["exe"], orig_exe)

    hashes = {
        "cave":     hashlib.sha256(padded_cave).hexdigest(),
        "app_area": hashlib.sha256(res["area"]).hexdigest(),
        "flash":    hashlib.sha256(res["flash"]).hexdigest(),
        "blob":     hashlib.sha256(res["blob"]).hexdigest(),
        "exe":      hashlib.sha256(res["exe"]).hexdigest(),
    }
    print("  Layer SHA-256:")
    for k, v in hashes.items():
        print(f"    {k:<10s}: {v}")

    if args.verify_baseline:
        for k, expected in V45_BASELINE_SHA256.items():
            assert hashes[k] == expected, f"Baseline SHA-256 mismatch for {k}: got {hashes[k]}, expected {expected}"
        print("  [PASS] Exact v4.5 baseline SHA-256 parity verified across cave/app_area/flash/blob!")

    print("\n[4/4] Writing outputs...")
    os.makedirs(args.out_dir, exist_ok=True)
    outputs = {
        ORIG_EXE_NAME: res["exe"],
        "jl_isd_v45.fw": res["jl_isd"],
        "update_v45.ufw": res["update_ufw"],
        "flash_v45.bin": res["flash"],
        "app_area_v45.bin": res["area"],
    }
    for fname, data in outputs.items():
        p = os.path.join(args.out_dir, fname)
        with open(p, "wb") as f:
            f.write(data)
        print(f"  wrote {p} ({len(data):,} bytes)")


if __name__ == "__main__":
    main()
