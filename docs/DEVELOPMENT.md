**English | [简体中文](DEVELOPMENT_ZH.md)**

# GameSir T3 Pro / Tarantula Pro — Reverse Engineering & Firmware Development Guide

This document preserves the complete hardware, memory, container, firmware hook, and HID protocol specification discovered from reverse engineering the **GameSir T3 Pro / Tarantula Pro** (`G560159` / JieLi `AC695X` `BR23`) firmware and official updater.

Historical step-by-step discovery notes and changelogs are archived in [`archive/`](archive/).

---

## 1. Hardware & USB/HID Identifiers

| Item | Value |
|---|---|
| SoC / Core | **JieLi AC695X** (`BR23`, `pi32v2` ISA) |
| SPI Flash | 1 MB (`0xFF000`), JLFS v2, hardware XIP decryption (`JL_SFCENC`) |
| Firmware Entry | `VA = 0x1E000C0` (`app_area + 0xC0`) |
| USB VID | `0x3537` |
| USB PIDs | Wired USB: `0x1050` · 2.4G Dongle: `0x103E` |
| Vendor HID Channel | `UsagePage >= 0xFF00` (preferred `0xFFA0`), Report `0x07` OUT (32 B) / Report `0x06` IN (64 B) |
| ISP Update Mode | Wired USB + hold **`HOME + X + Y`** until **only the two middle channel LEDs light up**, then release |

---

## 2. 5-Layer Firmware Updater Container Format

Every layer checksum is **CRC-16/XMODEM** (`poly 0x1021`, `init 0x0000`). Modifying any byte without recalculating its upstream CRCs causes the updater or bootloader to reject the image:

1. **PE + Authenticode Overlay (`[0x000000 .. 0x516FA0)`)**
   - Stock updater PE + Microsoft Authenticode signature ends at `0x516FA0` (`SecurityDir.VA 0x515A20 + Size 0x1580`).
   - Overlay at `0x516FA0`: `BE_u32(uncompressed_len) + zlib.compress(embedded_blob.bin, 9)`.
   - Never touch `[0 .. 0x516FA0)` — Windows digital signature remains valid.
2. **`embedded_blob.bin` (`JL_PACKAGE_ZIP`, 1,763,328 bytes)**
   - Header (`0x20` B): `u16 hdr_crc`, `u16 tbl_crc`, `u32 count=6`, `u32 total_size`.
   - Entries (`6 × 0x210` B): `data\bt_update_.bin`, `data\config.ini`, `data\isd_config.ini`, `data\jl_isd.fw`, `data\update_.ufw`, `tail.bin`.
   - `data\config.ini` sets `[Firmware] value=jl_isd.fw`; `build_firmware.py` updates `jl_isd.fw`, `update_.ufw`, and `bt_update_.bin` in lockstep.
3. **`jl_isd.fw` & `update_.ufw` (`jl_fw`)**
   - `0x40` header + `8 × 0x50` directory entries LFSR-scrambled with `xcode_raw(..., key)` (`0xA80F` for `jl_isd.fw`, `0xFFFF` for `update_.ufw`).
   - Entry `[0]` is `flash.bin` (`0x67000` = `421,888` bytes).
4. **`flash.bin` & Hardware XIP (`JL_SFCENC`)**
   - `app_area.bin` lives at `flash[0x3020 .. 0x3020 + 0x63E38]` (`409,144` bytes), encrypted with 32-byte block LFSR (`seed0 = 0xA80F`, `seed_k = seed0 ^ (k * 8)`).
   - `uboot` maps `app_area` linearly to CPU virtual address **`VA = 0x1E00000 + area_off`** and enables transparent XIP decryption below `VM` (`0x0F6000`).
5. **`app_area.bin` Internal Layout**
   - `0x00000..0x00020`: `app_area_head` (`dcrc` over `0x00020..0x5B6C8`)
   - `0x00020..0x00040`: `app.bin` dir entry (`dcrc` over `0x000C0..0x5B358`)
   - `0x000C0..0x54E94`: `app_code.bin` (`.text` + `.rodata`, `VA = 0x1E000C0 + code_off`)
   - `0x54E94..0x5B358`: `.data` init image (copied to SRAM `0x0000..0x64C4` at boot — **never use as a code cave**)
   - `0x5B6C8..0x63E38`: Unused `tone/*.wtg` audio prompts from JieLi speaker SDK (controller has no speaker, 0 code references, 100% inside XIP window).

---

## 3. SRAM Layout, Global Struct `g`, and Hardware Map

### 3.1 SRAM Regions
- `.data`: `0x0000 .. 0x64C4` (includes `state2 = 0x4800 / 18432`)
- `.bss`: `0x6D40 .. 0x160E8`
  - Main global struct `g = 0x6EC0 (28352)` (`r15` in `0x18eee`, `r5` in `0x10272`)
- Stock heap 1 ends at `0x2BF00` (`179968`, interrupt vector table).
- **Custom static SRAM (`CUSTOM_RAM = 0x2BE80 / 179840`, 128 bytes)**: Carved out cleanly by patching heap end at `code+0x049B72` (`r5 = 179968 -> 179840`).

### 3.2 Key Offsets in `g` (`0x6EC0 / 28352`)

| Offset | Type | Meaning |
|---|---|---|
| `g + 10` | `u8` | Wireless connected flag |
| `g + 51` | `u8` | Sleep state (non-zero when sleeping) |
| `g + 59` | `u8` | Charging active flag |
| `g + 84` | `u8` | Light mode (`0`=off/standby, `1`=active, `2`=charging standby bar mode) |
| `g + 94` | `u8` | Battery percentage (`0..100%`) |
| `g + 95` | `u8` | Stock LED mode |
| `g + 148` | `u8` | USB wired mode flag |
| `g + 152` | `u8` | Wireless link stable flag (`0` while pairing/reconnecting) |
| `g + 187` | `u8` | 7-LED GPIO bitmask (4 blue LEDs = mask `0x6C`: bits `0x04, 0x08, 0x20, 0x40`) |
| `g + 272` | `u16` | Stock wired LED idle counter (superseded by 32-bit `CUSTOM_RAM+36`) |
| `g + 308` | `u16` | Deferred Flash VM write countdown (~16.225 ms/tick) |
| `g + 374` | `u16` | Low-battery red flash phase counter |
| `g + 660` | `u8` | Power-off / mode-switching flag |
| `g + 696` | `u8` | Wired RGB idle-off active flag |
| `g + 700` | `u32` | Wireless idle sleep counter (`~97.352 ms/tick`, `616` ticks ≈ 1 min) |
| `g + 712` | `u8` | Hardware full-charge flag (`1` = full) |
| `g + 776` | `u8` | Wireless active / pairing request flag |
| `g + 820` | `u8` | Stock low-battery top lightbar warning active (`b[g+836] <= 1725` ≈ `3.45 V`) |
| `g + 836` | `u32` | Smoothed battery ADC (`mV / 2`, e.g. `2075` = `4.150 V`) |
| `g + 844` | `u8` | Factory all-LED test flag |
| `g + 868` | `u8` | RGB refresh enable flag |
| `g + 1032` | `u8` | USB wired attached flag |
| `g + 2252` | `u8[32]` | HID TX reply buffer (`+0=0x5A`, `+1=len`, `+2..=cmd+payload`) |
| `g + 3852` | `u8[32]` | HID RX buffer (`+0=0x07`, `+1=len`, `+2..=cmd+payload`) |

### 3.3 Key Stock Firmware Symbols (`VA = 0x1E000C0 + code_off`)
- `syscfg_read = 0x048BD0`, `syscfg_write = 0x048CA8` (VM IDs `6,7,35..41` used by stock; **`VM ID 45`** used by custom fw)
- `flash_lock = 0x00B408`, `flash_unlock = 0x00B414`
- `save_vm_41 = 0x0100E4`, `rgb_fill_helper = 0x01013E`, `chg_lightbar_set = 0x0180BA`
- `is_wireless_conn = 0x00A802`, `hid_unknown_cont = 0x0105B0`, `hid_send_reply = 0x0111DA`

---

## 4. Custom Firmware v4.5 Architecture

### 4.1 Code Caves (`app_area.bin` `tone/*.wtg`)

| Slot | `area_off` | VA | Size | Status (v4.5) |
|---|---|---|---|---|
| **`tone/paired.wtg`** | `0x0616A8` | `0x1E616A8` | `2,080 B` | **In use: `1,652 B` used (`428 B` free)** |
| `tone/record.wtg` | `0x062E88` | `0x1E62E88` | `1,260 B` | Free for expansion |
| `tone/rtc.wtg` | `0x063378` | `0x1E63378` | `1,330 B` | Free for expansion |
| `tone/pc.wtg` | `0x0638B8` | `0x1E638B8` | `1,400 B` | Free for expansion |

### 4.2 All 12 Hook Sites (`app_code.bin` offsets)

| # | `code_off` | Len | Hook Symbol | Purpose |
|---|---|---|---|---|
| 1 | `0x049B72` | 6 B | *(inline)* | Shrink heap end `0x2BF00 -> 0x2BE80` (128 B static `CUSTOM_RAM`) |
| 2 | `0x007B90` | 4 B | `hook_boot_load` | Load & validate `VM ID 45` on boot (fallback to defaults) |
| 3 | `0x01A762` | 4 B | `hook_deferred_save` | Main-loop deferred `VM ID 45` write under `flash_lock` |
| 4 | `0x0105AA` | 6 B | `hook_hid_cmd` | Dispatch `0x06F1` (GET) & `0x06F2` (SET); fall back to stock for other cmds |
| 5a | `0x01E91E` | 18 B | `hook_sleep_tick` | Dynamic wireless auto-sleep timer (`0` = never) |
| 5b | `0x01E952` | 20 B | `hook_led_idle_tick` | Dynamic 32-bit wired RGB idle-off timer (`0` = never) |
| 5c | `0x01E718` | 6 B | `hook_led_idle_reset` | Reset 32-bit wired idle counter on input activity |
| 6 | `0x019240` | 8 B | `hook_batt_led_gauge` | 4-LED battery gauge with `±2%` hysteresis + 48-tick (`~1.56s`) debounce |
| 7 | `0x019FB0` | 8 B | `hook_chg_bar_check` | Toggle stock charging top lightbar blink (`flags` bit 2) |
| 8 | `0x0195E6` | 6 B | `hook_rgb_scale` | Stepless linear 0–100% RGB brightness scaler (`q8` multiplier) |
| 9 | `0x01A4C0` | 40 B | `hook_batt_pct_calc` | Dynamic full-charge ADC clamp (`3.90 V – 4.25 V`, default `4.15 V`) |
| 10 | `0x01C54C` | 8 B | `hook_low_batt_bar_check` | Toggle stock `<= 3.45 V` top lightbar red warning flash (`flags` bit 4) |

### 4.3 `CustomCfg` (`RAM 0x2BE80` & Flash `VM ID 45`, 24 Bytes)

| Offset | Type | Field | Default / Range |
|---|---|---|---|
| `+0` | `u16` | `magic` | `0x5433` (`"T3"`) |
| `+2` | `u8` | `version` | `1` |
| `+3` | `u8` | `flags` | `b0`: `batt_led_en`, `b1`: `batt_led_rev`, `b2`: `chg_bar_en`, `b3`: `rgb_full` (compat), `b4`: `low_bar_en`, `b5..b7`: reserved |
| `+4` | `u16` | `sleep_min` | `30` (`0` = never, `1..600`) |
| `+6` | `u16` | `led_idle_min` | `10` (`0` = never, `1..600`) |
| `+8..+11` | `u8[4]` | `pct_t1..pct_t4` | `10, 25, 50, 75` (strictly increasing `1..99`) |
| `+12` | `u8` | `chg_blink_div` | `12` (`1..100`) |
| `+13` | `u8` | `low_blink_div` | `6` (`1..100`) |
| `+14` | `u8` | `rgb_bright_p1` | `brightness% + 1` (`1..101`; `0` triggers legacy migration) |
| `+15` | `u8` | `full_volt_off` | `(clamp_mV - 3800) / 2` (`50..225` = `3.90..4.25 V`, default `175` = `4.15 V`) |
| `+16..+21` | `u8[6]` | `reserved[6]` | `0` (available for future config fields) |
| `+22` | `u16` | `cksum` | `djb2-16` over `[0..21]` (init `0x5A5A`) |

### 4.4 Custom HID Protocol (`0x06F1` / `0x06F2`)
- **GET (`0x06F1`)**: `[0x07, 0x04, 0x06, 0xF1, 0x00 ...]` (32 B OUT)
- **SET (`0x06F2`)**: `[0x07, 0x16, 0x06, 0xF2, sub_op, flags, sleep_min(le16), led_min(le16), t1, t2, t3, t4, 0x33, 0x54, chg_div, low_div, rgb_p1, full_v_off, ...]`
  - `sub_op`: `1` = apply & save Flash, `2` = RAM preview only, `3` = reset to defaults & save Flash
- **Reply (`0x06`, payload len `30` at `g+2252`)**: `[0x06, 30, 0x06, cmd_lo, CustomCfg[0..12], batt_pct, batt_adc(le16), status_bits, sleep_div4(le16), led_div4(le16), led_mask, chg_div, low_div, rgb_brightness(0..100), full_v_off, stock_led_mode, proto_desc]`
  - `status_bits`: `b0` charging, `b1` hw_full, `b2` wired, `b3` wireless_conn, `b4` led_idle_off, `b5` vm_dirty, `b6` chg_standby_bar, `b7` stock_low_batt_warn (`b[g+820] != 0`)

---

## 5. Proven Firmware Engineering Principles & Extension Guide

1. **Always pass a 0-diff identity round-trip first** (`build_firmware.py` asserts `rt["blob"] == orig_blob` on every build).
2. **Verify real hardware HID before protocol changes** (`python firmware/probe_hid.py` sends read-only `0x0602`).
3. **Never overwrite `.data` or seemingly unreferenced SDK code**; expand into unused `tone/*.wtg` slots (`record.wtg`, `rtc.wtg`, `pc.wtg`) and update their SDFILE CRCs.
4. **Always use `pi32v2isa.asm` + `ld.link` + decode round-trip**, never hand-assemble branches.
5. **Never write Flash inside USB/HID interrupts** — set `dirty = 1` + `h[g+308] = 45` so `hook_deferred_save` writes `VM ID 45` under `flash_lock`.
6. **Keep `firmware/build_firmware.py --verify-baseline` green** whenever modifying `cave_v45.s`, or update `V45_BASELINE_SHA256` intentionally when releasing a new firmware revision (`v4.6+`).
