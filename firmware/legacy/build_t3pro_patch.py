#!/usr/bin/env python3
"""
GameSir T3 Pro (G560159 / AC695X) Auto-Sleep Firmware Patcher & Official Updater Repacker.

Rebuilds and verifies all container layers cleanly:
  app_code.bin -> app_area.bin (seed 0xA80F) -> flash.bin
               -> jl_isd.fw (seed 0xA80F, the actual file flashed per config.ini!)
               -> update_.ufw (seed 0xFFFF)
               -> bt_update_.bin
               -> embedded_blob.bin (JL_PACKAGE_ZIP: entry CRCs + tbl_crc + hdr_crc)
               -> Official packed EXE overlay (PE & Authenticode untouched)
"""

import argparse
import os
import struct
import sys
import zlib

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
EXTRACTED_DIR = os.path.join(BASE_DIR, "extracted")
ARTIFACTS_DIR = os.path.join(EXTRACTED_DIR, "firmware_and_artifacts")
TOOLS_DIR = os.path.join(EXTRACTED_DIR, "tools")
sys.path.insert(0, TOOLS_DIR)

import pi32v2isa  # noqa: E402

ORIG_EXE_NAME = "GDF-G560159(G_For_T3P_V2.06)_5FFD_V1.0_241112.exe"
ORIG_EXE_PATH = os.path.join(ARTIFACTS_DIR, ORIG_EXE_NAME)
ISA_TOML_PATH = os.path.join(TOOLS_DIR, "pi32v2isa", "isa", "pi32v2.toml")

# Verified constants
OVERLAY_OFF = 0x516FA0          # SecurityDir.VirtualAddress (0x515A20) + Size (0x1580)
CHIP_KEY = 0xA80F               # Decoded from jl_isd.fw & update_.ufw tail.bin
FLASH_APP_OFF = 0x3020
FLASH_APP_LEN = 0x63E38
APP_AREA_LEN = 0x5B6C8
APP_CODE_OFF = 0xC0
APP_CODE_LEN = 0x5B298

# Real connected auto-sleep timer in main periodic loop (0x18eee):
#   01e91e: r0 = [r15+700]
#   01e922: r0 += 1
#   01e924: r1 = r0 >> 2              (2B: 81 a2)
#   01e926: [r15+700] = r0
#   01e92a: if (r1 < 1605) goto -436  (6B: 03 ff 45 16 26 ff)
#   01e930: r0 = 12
#   01e932: call 0x00b8d4             (Set_Gamepad_Sleep(12) -> Set_Chip_Sleep(12, 2))
# Measured original duration: 10m25s = 625s for 1605 * 4 = 6420 ticks (~97.352 ms/tick)
SLEEP_SHIFT_OFF = 0x1E924
SLEEP_CMP_OFF = 0x1E92A
LED_UEXTRA_OFF = 0x1E958
LED_CMP_OFF = 0x1E960
ORIG_TICKS = 1605 * 4           # 6420 ticks
ORIG_SECONDS = 625.0            # measured 10m25s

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
    """Raw LFSR XOR used by jl_fw (0x4182c0) with arbitrary chipKey (e.g. 0xA80F or 0xFFFF)."""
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
    """Simulate JL_PACKAGE_ZIP::unpackage (0x421330)."""
    tail_key = decode_tail_key(blob[-0x40:] if blob[-0x40:][0x22:0x28] == bytes.fromhex("139265367342") else blob[0x1AE600:0x1AE640])
    assert tail_key == 0xFFFF, f"Unexpected blob tail key {hex(tail_key)}"
    hdr_crc, tbl_crc, cnt, total_sz = struct.unpack_from("<HHII", blob, 0)
    assert hdr_crc == crc16(blob[2:0x20]), f"blob hdr_crc mismatch: {hex(hdr_crc)} vs {hex(crc16(blob[2:0x20]))}"
    assert tbl_crc == crc16(blob[0x20:0x20 + cnt * 0x210]), f"blob tbl_crc mismatch"
    assert total_sz == len(blob)
    entries = []
    for i in range(cnt):
        eoff = 0x20 + i * 0x210
        flag, idx, dcrc, off, sz, rsv = struct.unpack_from("<BBHIII", blob, eoff)
        name = blob[eoff + 0x10:eoff + 0x210].split(b"\x00")[0].decode("ascii")
        data = blob[off:off + sz]
        assert dcrc == crc16(data), f"blob entry {name} CRC mismatch"
        entries.append((i, eoff, flag, idx, dcrc, off, sz, name, data))
    return {"cnt": cnt, "entries": entries}


def verify_jl_fw_container(fw: bytes, label: str, hdr_key: int = None):
    """Simulate jl_fw::unpackage (0x424270) on jl_isd.fw (hdr_key=0xA80F) or update_.ufw (hdr_key=0xFFFF)."""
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
        flag = ent[0]
        idx, dcrc = struct.unpack_from("<HH", ent, 2)
        off, sz, rsz = struct.unpack_from("<III", ent, 8)
        name = ent[0x40:0x50].split(b"\x00")[0].decode("ascii")
        # In jl_isd.fw (jl_fw::unpackage @ 0x424bdd), dcrc is ALWAYS over stored fw[off:off+rsz].
        # In update_.ufw (hdr_key==0xFFFF), some members are encrypted and dcrc covers plaintext; flash.bin/ota.bin/tail.bin match directly.
        if key != 0xFFFF or name in ("flash.bin", "ota.bin", "tail.bin", "info.log"):
            check_len = sz if key == 0xFFFF else rsz
            calc = crc16(fw[off:off + check_len])
            assert dcrc == calc, f"{label}[{i}] {name} dcrc mismatch: {hex(dcrc)} vs {hex(calc)}"
        members[name] = (i, off, sz, rsz, fw[off:off + sz])
    return tail_key, members


def rebuild_jl_fw_with_flash(orig_fw: bytes, new_flash: bytes, hdr_key: int = None) -> bytes:
    """Replace member 0 (flash.bin) in jl_isd.fw or update_.ufw and recalculate all CRCs."""
    tail_key = decode_tail_key(orig_fw[-0x40:])
    key = tail_key if hdr_key is None else hdr_key
    fw = bytearray(orig_fw)
    hdr = bytearray(xcode_raw(fw[:0x40], key))
    _, _, _, cnt = struct.unpack_from("<HHIH", hdr, 0)

    ent0 = bytearray(xcode_raw(fw[0x40:0x90], key))
    name0 = ent0[0x40:0x50].split(b"\x00")[0].decode("ascii")
    off0, sz0, rsz0 = struct.unpack_from("<III", ent0, 8)
    assert name0 == "flash.bin" and sz0 == rsz0 == len(new_flash)

    # 1. Replace flash.bin payload
    fw[off0:off0 + sz0] = new_flash
    # 2. Update entry 0 data CRC and re-encrypt entry 0
    struct.pack_into("<H", ent0, 4, crc16(new_flash))
    fw[0x40:0x90] = xcode_raw(bytes(ent0), key)
    # 3. Update header table_crc and hdr_crc and re-encrypt header
    new_tcrc = crc16(bytes(fw[0x40:0x40 + cnt * 0x50]))
    struct.pack_into("<H", hdr, 2, new_tcrc)
    new_hcrc = crc16(bytes(hdr[2:0x40]))
    struct.pack_into("<H", hdr, 0, new_hcrc)
    fw[0:0x40] = xcode_raw(bytes(hdr), key)
    return bytes(fw)


def choose_shift_and_thresh(minutes: float):
    """Choose (shift, thresh) for (r0 >> shift) < thresh with thresh <= 4095."""
    target_seconds = minutes * 60.0
    target_ticks = round(ORIG_TICKS * (target_seconds / ORIG_SECONDS))
    for shift in range(2, 16):
        thresh = round(target_ticks / (1 << shift))
        if 1 <= thresh <= 4095:
            actual_ticks = thresh * (1 << shift)
            actual_sec = actual_ticks * (ORIG_SECONDS / ORIG_TICKS)
            return shift, thresh, actual_sec
    raise ValueError(f"Cannot encode {minutes} minutes")


def patch_app_code(code: bytes, minutes: float, also_patch_led: bool) -> bytes:
    table = pi32v2isa.load(ISA_TOML_PATH)
    shift, thresh, actual_sec = choose_shift_and_thresh(minutes)
    print(f"Target sleep: {minutes} min ({minutes*60:.0f}s) -> shift={shift} (r0 >> {shift}), thresh={thresh} -> est. {actual_sec:.1f}s ({actual_sec/60:.2f} min)")

    out = bytearray(code)

    # 1. Patch 0x1e924: r1 = r0 >> 2 -> r1 = r0 >> shift
    insn1, fields1, ln1 = pi32v2isa.decode(table, out, SLEEP_SHIFT_OFF)
    assert pi32v2isa.format(insn1, fields1) == "r1 = r0 >> 2", f"Unexpected insn at 0x1e924: {pi32v2isa.format(insn1, fields1)}"
    fields1["n"] = shift
    enc1 = pi32v2isa.encode(insn1, fields1)
    assert len(enc1) == ln1
    out[SLEEP_SHIFT_OFF:SLEEP_SHIFT_OFF + ln1] = enc1

    # 2. Patch 0x1e92a: if (r1 < 1605) goto -436 -> if (r1 < thresh) goto -436
    insn2, fields2, ln2 = pi32v2isa.decode(table, out, SLEEP_CMP_OFF)
    assert pi32v2isa.format(insn2, fields2) == "if (r1 < 1605) goto -436", f"Unexpected insn at 0x1e92a: {pi32v2isa.format(insn2, fields2)}"
    fields2["i"] = thresh
    enc2 = pi32v2isa.encode(insn2, fields2)
    assert len(enc2) == ln2
    out[SLEEP_CMP_OFF:SLEEP_CMP_OFF + ln2] = enc2

    # Verify decode back
    i1, f1, _ = pi32v2isa.decode(table, out, SLEEP_SHIFT_OFF)
    i2, f2, _ = pi32v2isa.decode(table, out, SLEEP_CMP_OFF)
    print(f"  0x{SLEEP_SHIFT_OFF:06x}: {code[SLEEP_SHIFT_OFF:SLEEP_SHIFT_OFF+ln1].hex()} -> {enc1.hex()}  ({pi32v2isa.format(i1, f1)})")
    print(f"  0x{SLEEP_CMP_OFF:06x}: {code[SLEEP_CMP_OFF:SLEEP_CMP_OFF+ln2].hex()} -> {enc2.hex()}  ({pi32v2isa.format(i2, f2)})")

    if also_patch_led:
        # Note h[r15+272] is u16 (max 65535 ticks -> ~106 min)
        if thresh * (1 << shift) > 65535:
            raise ValueError("LED idle counter h[r15+272] is 16-bit (max ~106 minutes)")
        insn3, fields3, ln3 = pi32v2isa.decode(table, out, LED_UEXTRA_OFF)
        assert pi32v2isa.format(insn3, fields3) == "r1 = uextra(r0, p:2, l:14)"
        fields3["n"] = shift
        fields3["m"] = 16 - shift
        enc3 = pi32v2isa.encode(insn3, fields3)
        assert len(enc3) == ln3
        out[LED_UEXTRA_OFF:LED_UEXTRA_OFF + ln3] = enc3

        insn4, fields4, ln4 = pi32v2isa.decode(table, out, LED_CMP_OFF)
        assert pi32v2isa.format(insn4, fields4) == "if (r1 < 1605) goto -584"
        fields4["i"] = thresh
        enc4 = pi32v2isa.encode(insn4, fields4)
        assert len(enc4) == ln4
        out[LED_CMP_OFF:LED_CMP_OFF + ln4] = enc4

        i3, f3, _ = pi32v2isa.decode(table, out, LED_UEXTRA_OFF)
        i4, f4, _ = pi32v2isa.decode(table, out, LED_CMP_OFF)
        print(f"  0x{LED_UEXTRA_OFF:06x}: {code[LED_UEXTRA_OFF:LED_UEXTRA_OFF+ln3].hex()} -> {enc3.hex()}  ({pi32v2isa.format(i3, f3)})")
        print(f"  0x{LED_CMP_OFF:06x}: {code[LED_CMP_OFF:LED_CMP_OFF+ln4].hex()} -> {enc4.hex()}  ({pi32v2isa.format(i4, f4)})")

    diffs = [i for i in range(len(code)) if code[i] != out[i]]
    print(f"  Total app_code.bin byte diffs: {len(diffs)}")
    return bytes(out)


def rebuild_all(orig_exe: bytes, new_app_code: bytes, show_pid: bool = False):
    # Extract original overlay & blob
    orig_uncomp_len = struct.unpack_from(">I", orig_exe, OVERLAY_OFF)[0]
    orig_blob = zlib.decompress(orig_exe[OVERLAY_OFF + 4:])
    assert len(orig_blob) == orig_uncomp_len

    pkg = unpack_jl_package_zip(orig_blob)
    by_name = {e[7]: e for e in pkg["entries"]}

    orig_isd = by_name["data\\jl_isd.fw"][8]
    orig_ufw = by_name["data\\update_.ufw"][8]
    orig_bt = by_name["data\\bt_update_.bin"][8]
    orig_cfg = by_name["data\\config.ini"][8]

    _, isd_members = verify_jl_fw_container(orig_isd, "orig jl_isd.fw")
    _, ufw_members = verify_jl_fw_container(orig_ufw, "orig update_.ufw", hdr_key=0xFFFF)
    orig_flash = isd_members["flash.bin"][4]
    assert orig_flash == ufw_members["flash.bin"][4]
    assert orig_bt == orig_flash[FLASH_APP_OFF:FLASH_APP_OFF + FLASH_APP_LEN]

    # 1. Decrypt app_area, splice new_app_code, recalculate all 4 app_area CRCs, re-encrypt
    area = bytearray(area_crypt(orig_flash[FLASH_APP_OFF:FLASH_APP_OFF + FLASH_APP_LEN], CHIP_KEY))
    assert len(new_app_code) == APP_CODE_LEN
    area[APP_CODE_OFF:APP_CODE_OFF + APP_CODE_LEN] = new_app_code

    # app.bin entry (0x20..0x40)
    struct.pack_into("<H", area, 0x22, crc16(bytes(area[APP_CODE_OFF:APP_CODE_OFF + APP_CODE_LEN])))
    struct.pack_into("<H", area, 0x20, crc16(bytes(area[0x22:0x40])))
    # app_area_head (0x00..0x20)
    struct.pack_into("<H", area, 0x02, crc16(bytes(area[0x20:APP_AREA_LEN])))
    struct.pack_into("<H", area, 0x00, crc16(bytes(area[0x02:0x20])))

    enc_area = area_crypt(bytes(area), CHIP_KEY)

    # 2. Rebuild flash.bin
    new_flash = bytearray(orig_flash)
    new_flash[FLASH_APP_OFF:FLASH_APP_OFF + FLASH_APP_LEN] = enc_area
    new_flash = bytes(new_flash)

    # 3. Rebuild jl_isd.fw, update_.ufw, and bt_update_.bin
    new_isd = rebuild_jl_fw_with_flash(orig_isd, new_flash)
    new_ufw = rebuild_jl_fw_with_flash(orig_ufw, new_flash, hdr_key=0xFFFF)
    new_bt = enc_area

    # Optional: enable FirmwarePid and DevicePid visibility in config.ini (same byte length!)
    new_cfg = orig_cfg
    if show_pid:
        cfg_txt = orig_cfg.decode("utf-8")
        for sec in ("[FirmwarePid]", "[DevicePid]"):
            idx = cfg_txt.index(sec)
            sub = cfg_txt[idx:]
            old = "visable=false"
            new = "visable=true "
            assert old in sub
            sub = sub.replace(old, new, 1)
            cfg_txt = cfg_txt[:idx] + sub
        new_cfg = cfg_txt.encode("utf-8")
        assert len(new_cfg) == len(orig_cfg), f"config.ini len changed: {len(new_cfg)} vs {len(orig_cfg)}"

    # 4. Rebuild embedded_blob.bin (JL_PACKAGE_ZIP) with updated file CRCs + tbl_crc + hdr_crc
    new_blob = bytearray(orig_blob)
    for name, payload in [
        ("data\\bt_update_.bin", new_bt),
        ("data\\config.ini", new_cfg),
        ("data\\jl_isd.fw", new_isd),
        ("data\\update_.ufw", new_ufw),
    ]:
        _, eoff, _, _, _, off, sz, _, _ = by_name[name]
        assert len(payload) == sz
        new_blob[off:off + sz] = payload
        struct.pack_into("<H", new_blob, eoff + 2, crc16(payload))

    cnt = pkg["cnt"]
    new_tbl_crc = crc16(bytes(new_blob[0x20:0x20 + cnt * 0x210]))
    struct.pack_into("<H", new_blob, 2, new_tbl_crc)
    new_hdr_crc = crc16(bytes(new_blob[2:0x20]))
    struct.pack_into("<H", new_blob, 0, new_hdr_crc)
    new_blob = bytes(new_blob)

    # 5. Compress overlay and attach after SecurityDir (0x516FA0)
    comp = zlib.compress(new_blob, 9)
    new_exe = orig_exe[:OVERLAY_OFF] + struct.pack(">I", len(new_blob)) + comp

    return {
        "app_area": bytes(area),
        "flash": new_flash,
        "jl_isd": new_isd,
        "update_ufw": new_ufw,
        "bt_update": new_bt,
        "blob": new_blob,
        "exe": new_exe,
    }


def verify_output_exe(exe_bytes: bytes, orig_exe: bytes):
    # 1. PE + Authenticode prefix untouched
    assert exe_bytes[:OVERLAY_OFF] == orig_exe[:OVERLAY_OFF], "PE/Authenticode prefix modified!"
    # 2. qUncompress
    uncomp_len = struct.unpack_from(">I", exe_bytes, OVERLAY_OFF)[0]
    blob = zlib.decompress(exe_bytes[OVERLAY_OFF + 4:])
    assert len(blob) == uncomp_len
    # 3. JL_PACKAGE_ZIP::unpackage
    pkg = unpack_jl_package_zip(blob)
    by_name = {e[7]: e[8] for e in pkg["entries"]}
    # 4. jl_fw::unpackage on both jl_isd.fw and update_.ufw
    k_isd, m_isd = verify_jl_fw_container(by_name["data\\jl_isd.fw"], "patched jl_isd.fw")
    k_ufw, m_ufw = verify_jl_fw_container(by_name["data\\update_.ufw"], "patched update_.ufw", hdr_key=0xFFFF)
    assert k_isd == CHIP_KEY and k_ufw == CHIP_KEY
    assert m_isd["flash.bin"][4] == m_ufw["flash.bin"][4]
    flash = m_isd["flash.bin"][4]
    assert by_name["data\\bt_update_.bin"] == flash[FLASH_APP_OFF:FLASH_APP_OFF + FLASH_APP_LEN]
    # 5. Verify app_area CRCs
    area = area_crypt(flash[FLASH_APP_OFF:FLASH_APP_OFF + FLASH_APP_LEN], CHIP_KEY)
    assert struct.unpack_from("<H", area, 0x00)[0] == crc16(area[0x02:0x20])
    assert struct.unpack_from("<H", area, 0x02)[0] == crc16(area[0x20:APP_AREA_LEN])
    assert struct.unpack_from("<H", area, 0x20)[0] == crc16(area[0x22:0x40])
    assert struct.unpack_from("<H", area, 0x22)[0] == crc16(area[APP_CODE_OFF:APP_CODE_OFF + APP_CODE_LEN])
    print("FULL END-TO-END VERIFICATION PASSED!")
    print(f"  PE+Authenticode prefix : IDENTICAL ({OVERLAY_OFF} bytes)")
    print(f"  Overlay zlib len       : {len(exe_bytes) - OVERLAY_OFF - 4} bytes (orig: {len(orig_exe) - OVERLAY_OFF - 4})")
    print(f"  blob hdr_crc / tbl_crc : {hex(struct.unpack_from('<H', blob, 0)[0])} / {hex(struct.unpack_from('<H', blob, 2)[0])}")
    print(f"  jl_isd.fw CRC16        : {hex(crc16(by_name['data\\jl_isd.fw']))}")
    print(f"  update_.ufw CRC16      : {hex(crc16(by_name['data\\update_.ufw']))}")
    print(f"  flash.bin CRC16        : {hex(crc16(flash))}")
    print(f"  app.bin code CRC16     : {hex(struct.unpack_from('<H', area, 0x22)[0])}")


def main():
    ap = argparse.ArgumentParser(description="Patch GameSir T3 Pro auto-sleep timer and rebuild official updater.")
    ap.add_argument("--minutes", type=float, default=30.0, help="Target auto-sleep timeout in minutes (default: 30)")
    ap.add_argument("--also-patch-led", action="store_true", help="Also extend wired RGB LED idle timeout to match")
    ap.add_argument("--show-pid", action="store_true", help="Show Firmware PID and Device PID in updater UI")
    ap.add_argument("--out-dir", default=None, help="Output directory")
    args = ap.parse_args()

    orig_exe = open(ORIG_EXE_PATH, "rb").read()
    orig_code = open(os.path.join(ARTIFACTS_DIR, "app_code.bin"), "rb").read()

    # Step 1: Strict 0-diff identity round-trip self-test!
    print("=== Step 1: 0-diff round-trip identity self-test ===")
    rt = rebuild_all(orig_exe, orig_code)
    assert rt["exe"] == orig_exe, "0-diff round-trip EXE did NOT match official EXE byte-for-byte!"
    print("  0-diff round-trip EXE matches official EXE 100% BYTE-FOR-BYTE!")

    # Step 2: Patch app_code.bin
    print("\n=== Step 2: Patching app_code.bin ===")
    patched_code = patch_app_code(orig_code, args.minutes, args.also_patch_led)

    # Step 3: Rebuild all layers and verify
    print("\n=== Step 3: Rebuilding & verifying all containers ===")
    res = rebuild_all(orig_exe, patched_code, show_pid=args.show_pid)
    verify_output_exe(res["exe"], orig_exe)

    # Step 4: Write outputs
    tag = f"{int(args.minutes)}min" if args.minutes == int(args.minutes) else f"{args.minutes}min"
    out_dir = args.out_dir or os.path.join(BASE_DIR, f"out_{tag}")
    os.makedirs(out_dir, exist_ok=True)
    exe_out = os.path.join(out_dir, ORIG_EXE_NAME)
    fw_out = os.path.join(out_dir, f"jl_isd_{tag}.fw")
    ufw_out = os.path.join(out_dir, f"update_{tag}.ufw")
    flash_out = os.path.join(out_dir, f"flash_{tag}.bin")
    with open(exe_out, "wb") as f:
        f.write(res["exe"])
    with open(fw_out, "wb") as f:
        f.write(res["jl_isd"])
    with open(ufw_out, "wb") as f:
        f.write(res["update_ufw"])
    with open(flash_out, "wb") as f:
        f.write(res["flash"])

    print(f"\nOutputs written to {out_dir}:")
    print(f"  Updater EXE : {exe_out}")
    print(f"  Standalone  : {fw_out}")
    print(f"  UFW         : {ufw_out}")
    print(f"  Flash       : {flash_out}")


if __name__ == "__main__":
    main()
