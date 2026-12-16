#!/usr/bin/env python3
"""
GameSir T3 Pro / Tarantula Pro (G560159 / AC695X BR23)
Stock Firmware Extractor & Disassembler / 原厂固件提取与反汇编工具

Extracts all container layers from the stock OEM v2.06 updater EXE into
`firmware/extracted/` for reverse engineering and secondary development:
  - embedded_blob.bin
  - jl_isd.fw / update_.ufw
  - flash.bin / app_area.bin / app_code.bin
  - app_disasm.txt (optional pi32v2 full disassembly, ~3 MB)

Usage:
  python firmware/extract_stock.py
  python firmware/extract_stock.py --no-disasm
"""

import argparse
import os
import struct
import sys
import zlib

FIRMWARE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, FIRMWARE_DIR)
import build_firmware as bf  # noqa: E402
import pi32v2isa  # noqa: E402


def main():
    ap = argparse.ArgumentParser(
        description="Extract stock GameSir T3 Pro / Tarantula Pro firmware layers / 提取原厂固件各层镜像"
    )
    ap.add_argument("--stock-exe", default=bf.DEFAULT_STOCK_EXE, help="Path to stock OEM EXE / 原厂升级器路径")
    ap.add_argument("--out-dir", default=os.path.join(FIRMWARE_DIR, "extracted"), help="Output directory / 输出目录")
    ap.add_argument("--no-disasm", action="store_true", help="Skip generating app_disasm.txt / 跳过全量反汇编")
    args = ap.parse_args()

    with open(args.stock_exe, "rb") as f:
        exe = f.read()

    uncomp_len = struct.unpack_from(">I", exe, bf.OVERLAY_OFF)[0]
    blob = zlib.decompress(exe[bf.OVERLAY_OFF + 4:])
    assert len(blob) == uncomp_len

    pkg = bf.unpack_jl_package_zip(blob)
    by_name = {e[7]: e[8] for e in pkg["entries"]}

    jl_isd = by_name["data\\jl_isd.fw"]
    update_ufw = by_name["data\\update_.ufw"]
    _, m_isd = bf.verify_jl_fw_container(jl_isd, "stock jl_isd.fw")
    flash = m_isd["flash.bin"][4]
    app_area = bf.area_crypt(flash[bf.FLASH_APP_OFF:bf.FLASH_APP_OFF + bf.FLASH_APP_LEN], bf.CHIP_KEY)
    app_code = app_area[bf.APP_CODE_OFF:bf.APP_CODE_OFF + bf.APP_CODE_LEN]

    os.makedirs(args.out_dir, exist_ok=True)
    artifacts = {
        "embedded_blob.bin": blob,
        "jl_isd.fw": jl_isd,
        "update_.ufw": update_ufw,
        "flash.bin": flash,
        "app_area.bin": app_area,
        "app_code.bin": app_code,
    }
    for name, data in artifacts.items():
        p = os.path.join(args.out_dir, name)
        with open(p, "wb") as f:
            f.write(data)
        print(f"  [OK] {name:<20s} {len(data):>10,} bytes -> {p}")

    if not args.no_disasm:
        print("  Generating pi32v2 disassembly (app_disasm.txt)...")
        isa = pi32v2isa.load(bf.ISA_TOML_PATH)
        dis_path = os.path.join(args.out_dir, "app_disasm.txt")
        with open(dis_path, "w", encoding="utf-8") as out:
            pc = 0
            while pc < len(app_code):
                va = bf.APP_CODE_VA + pc
                res = pi32v2isa.decode(isa, app_code, pc)
                if res is None:
                    out.write(f"{pc:06X} (VA {va:07X}) [{app_code[pc]:02X}          ] .byte 0x{app_code[pc]:02X}\n")
                    pc += 1
                else:
                    insn, vals, sz = res
                    raw = app_code[pc:pc + sz].hex()
                    out.write(f"{pc:06X} (VA {va:07X}) [{raw:<12s}] {pi32v2isa.format(insn, vals)}\n")
                    pc += sz
        print(f"  [OK] app_disasm.txt -> {dis_path}")


if __name__ == "__main__":
    main()
