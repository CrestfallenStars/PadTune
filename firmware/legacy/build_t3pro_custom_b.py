#!/usr/bin/env python3
"""
GameSir T3 Pro (G560159 / AC695X BR23) Option B Enhanced Custom Firmware Builder.

Builds a one-time enhanced firmware with:
  1. Dedicated 128-byte static SRAM struct at 0x2BE80 (shrinking heap end 0x2BF00 -> 0x2BE80)
  2. Flash VM persistence in unused VM ID 45 (boot load + deferred main-task save with flash lock)
  3. Live Vendor HID Config & Telemetry protocol (Report 0x07 OUT / 0x06 IN, Cmd 0x06F1 GET & 0x06F2 SET)
     - Works over BOTH Wired USB and 2.4G Wireless Dongle!
  4. Dynamic Wireless Auto-Sleep timeout (0 = never, 1..600 min)
  5. Dynamic Wired RGB Idle-Off timeout (0 = never, 1..600 min, 32-bit counter)
  6. 4 Blue Indicator LEDs Battery Percentage Gauge:
     - Toggleable ON/OFF (restores stock player LEDs when OFF)
     - Reversible drain direction (default right-to-left, flippable in GUI)
     - 4 customizable percentage thresholds (default 10% / 25% / 50% / 75%)
     - Charging: reached bars solid + current bar blinking (1Hz); Full charge = all 4 solid ON
     - Low battery (< T1): 1st LED fast blink (2Hz)
     - Preserves stock pairing/reconnect animations and sleep/idle-off LED blanking
  7. Toggleable Stock Charging Lightbar Blink (default OFF to avoid conflict with 4 blue LEDs)
  8. Toggleable Global RGB 50% Brightness Cap (Standard 50% vs Unlocked 100%)

Code cave: unused speaker audio prompt `tone/fm.wtg` at area+0x62A08 (VA 0x1E62A08, 1150 bytes),
hardware-decrypted via JL_SFCENC XIP, with all SDFILE/app_area/fw/zip CRCs updated and verified.
"""

import argparse
import os
import struct
import sys
import tempfile

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)
import build_t3pro_patch as bp  # noqa: E402

TOOLS_DIR = bp.TOOLS_DIR
sys.path.insert(0, TOOLS_DIR)
import pi32v2isa  # noqa: E402
from pi32v2isa import asm, elf, ld  # noqa: E402

# Address constants
APP_AREA_VA = 0x1E00000
APP_CODE_VA = 0x1E000C0  # area + 0xC0

CAVE_AREA_OFF = 0x62A08  # tone/fm.wtg start inside app_area.bin
CAVE_MAX_LEN = 0x47E     # 1150 bytes (exact size of fm.wtg)
CAVE_VA = APP_AREA_VA + CAVE_AREA_OFF  # 0x1E62A08

TONE_DIR_OFF = 0x5B6C8
TONE_DIR_LEN = 0x08770
FM_WTG_ENT_OFF = 0x5B9C8

# Static SRAM slot (128 bytes: 0x2BE80..0x2BEFF)
CUSTOM_RAM = 0x2BE80     # 179840

# External stock firmware symbols (VA = APP_CODE_VA + code_off)
STOCK_SYMS = {
    "syscfg_read":          APP_CODE_VA + 0x048BD0,
    "syscfg_write":         APP_CODE_VA + 0x048CA8,
    "flash_lock":           APP_CODE_VA + 0x00B408,
    "flash_unlock":         APP_CODE_VA + 0x00B414,
    "save_vm_41":           APP_CODE_VA + 0x0100E4,
    "scale_rgb_shift":      APP_CODE_VA + 0x01011C,
    "rgb_fill_helper":      APP_CODE_VA + 0x01013E,
    "chg_lightbar_set":     APP_CODE_VA + 0x0180BA,
    "is_wireless_conn":     APP_CODE_VA + 0x00A802,
    "hid_unknown_cont":     APP_CODE_VA + 0x0105B0,
    "hid_send_reply":       APP_CODE_VA + 0x0111DA,
    "chg_bar_stock_cont":   APP_CODE_VA + 0x019FB8,
    "led_merge_19240":      APP_CODE_VA + 0x019240,
}

# pi32v2 assembly for all Option B functions placed in CAVE_VA (0x1E62A08)
CAVE_ASM = r"""
.text

// ============================================================================
// Struct layout at CUSTOM_RAM = 179840 (0x2BE80):
//   +0  (u16) magic           = 0x5433 (21555)
//   +2  (u8)  version         = 1
//   +3  (u8)  flags           = b0:batt_led_en, b1:batt_led_rev, b2:chg_bar_en, b3:rgb_full
//   +4  (u16) sleep_min       = 0..600 (0=never)
//   +6  (u16) led_idle_min    = 0..600 (0=never)
//   +8  (u8)  pct_t1          = 1..96  (default 10)
//   +9  (u8)  pct_t2          = 2..97  (default 25)
//   +10 (u8)  pct_t3          = 3..98  (default 50)
//   +11 (u8)  pct_t4          = 4..99  (default 75)
//   +12..+21  reserved[10]    = 0
//   +22 (u16) cksum           = djb2-16 over bytes 0..21 (init 0x5A5A)
//   --- runtime (not saved to VM) ---
//   +24 (u8)  inited          = 1 once initialized
//   +25 (u8)  dirty           = 1 pending VM save
//   +26 (u16) blink_cnt       = incremented every even tick (~32.45ms)
//   +28 (u32) sleep_ticks_lim = sleep_min * 616
//   +32 (u32) led_ticks_lim   = led_idle_min * 616
//   +36 (u32) led_idle_cnt    = 32-bit wired LED idle counter
// ============================================================================

// ----------------------------------------------------------------------------
// custom_calc_cksum(r0 = ptr) -> r0 = u16 checksum of bytes [0..21]
// Leaf function, clobbers r0..r3 only.
// ----------------------------------------------------------------------------
.global custom_calc_cksum
custom_calc_cksum:
    r1 = 23130              // 0x5A5A
    r2 = 0
cksum_loop:
    r3 = b[r0+r2] (u)
    r1 = r1 * 33
    r1 += r3
    r1 = r1.l (u)
    r2 += 1
    if (r2 < 22) goto cksum_loop
    r0 = r1
    rts

// ----------------------------------------------------------------------------
// custom_clamp_and_recalc()
// Validates/clamps fields in CUSTOM_RAM, precomputes tick limits & cksum,
// sets inited = 1. Preserves r4..r15.
// ----------------------------------------------------------------------------
.global custom_clamp_and_recalc
custom_clamp_and_recalc:
    [--sp] = {rets, r4}
    r4 = 179840

    // magic & version
    r0 = 21555              // 0x5433
    h[r4+0] = r0
    r0 = 1
    b[r4+2] = r0

    // flags &= 0x0F
    r0 = b[r4+3] (u)
    r0 &= 15
    b[r4+3] = r0

    // clamp sleep_min <= 600
    r0 = h[r4+4] (u)
    r1 = 600
    if (r0 <= r1) goto sleep_min_ok
    r0 = r1
    h[r4+4] = r0
sleep_min_ok:
    r2 = 616
    r0 *= r2
    [r4+28] = r0

    // clamp led_idle_min <= 600
    r0 = h[r4+6] (u)
    if (r0 <= r1) goto led_min_ok
    r0 = r1
    h[r4+6] = r0
led_min_ok:
    r0 *= r2
    [r4+32] = r0

    // clamp pct_t1..t4 strictly increasing in [1..99]
    // loop i = 0..3: lo = (i==0 ? 1 : prev+1), hi = 96 + i
    r2 = 0                  // i = 0..3
    r3 = 1                  // lo = 1
clamp_t_loop:
    r0 = r2 + 8
    r1 = b[r4+r0] (u)
    if (r1 >= r3) goto ct_lo_ok
    r1 = r3
ct_lo_ok:
    r0 = r2 + 96            // hi = 96 + i
    if (r1 <= r0) goto ct_hi_ok
    r1 = r0
ct_hi_ok:
    r0 = r2 + 8
    b[r4+r0] = r1
    r3 = r1 + 1             // next lo = cur + 1
    r2 += 1
    if (r2 < 4) goto clamp_t_loop

    // update cksum and inited=1
    r0 = r4
    call custom_calc_cksum
    h[r4+22] = r0
    r0 = 1
    b[r4+24] = r0
    {pc, r4} = [sp++]

// ----------------------------------------------------------------------------
// custom_set_defaults()
// Writes default Option B config into CUSTOM_RAM (preserves runtime fields
// except recalculating tick limits and cksum). Preserves r4..r15.
// ----------------------------------------------------------------------------
.global custom_set_defaults
custom_set_defaults:
    [--sp] = {rets, r4}
    r4 = 179840
    r0 = 0
    [r4+12] = r0
    [r4+16] = r0
    h[r4+20] = r0
    r0 = 1                  // flags: batt_led_en=1, rev=0, chg_bar_en=0, rgb_full=0
    b[r4+3] = r0
    r0 = 30                 // wireless auto-sleep 30 min
    h[r4+4] = r0
    r0 = 10                 // wired RGB idle-off 10 min
    h[r4+6] = r0
    r0 = 10                 // T1 = 10%
    b[r4+8] = r0
    r0 = 25                 // T2 = 25%
    b[r4+9] = r0
    r0 = 50                 // T3 = 50%
    b[r4+10] = r0
    r0 = 75                 // T4 = 75%
    b[r4+11] = r0
    call custom_clamp_and_recalc
    {pc, r4} = [sp++]

// ----------------------------------------------------------------------------
// custom_load_from_vm()
// Clears CUSTOM_RAM[0..63], reads VM ID 45, validates or falls back to defaults.
// Preserves r4..r15.
// ----------------------------------------------------------------------------
.global custom_load_from_vm
custom_load_from_vm:
    [--sp] = {rets, r4}
    r4 = 179840
    r0 = 0
    r1 = 0
clr_ram_loop:
    [r4+r1] = r0
    r1 += 4
    if (r1 < 64) goto clr_ram_loop

    // syscfg_read(45, CUSTOM_RAM, 24)
    r0 = 45
    r1 = r4
    r2 = 24
    call syscfg_read

    // verify magic == 0x5433 and version == 1
    r0 = h[r4+0] (u)
    r1 = 21555
    if (r0 != r1) goto vm_invalid
    r0 = b[r4+2] (u)
    if (r0 != 1) goto vm_invalid

    // verify checksum
    r0 = r4
    call custom_calc_cksum
    r1 = h[r4+22] (u)
    if (r0 != r1) goto vm_invalid

    call custom_clamp_and_recalc
    r0 = r4
    {pc, r4} = [sp++]

vm_invalid:
    call custom_set_defaults
    r0 = r4
    {pc, r4} = [sp++]

// ----------------------------------------------------------------------------
// custom_ensure_init() -> r0 = CUSTOM_RAM (179840)
// Fast check: if b[CUSTOM_RAM+24] == 1, return r0=179840; else load from VM.
// Preserves r4..r15.
// ----------------------------------------------------------------------------
.global custom_ensure_init
custom_ensure_init:
    r0 = 179840
    r1 = b[r0+24] (u)
    if (r1 == 1) goto ensure_ok
    goto custom_load_from_vm
ensure_ok:
    rts

// ----------------------------------------------------------------------------
// HOOK 2 (at 0x007b90): replaces `call syscfg_read` (102, sp+90, 6)
// Runs stock syscfg_read first, preserves its return value, loads VM ID 45.
// ----------------------------------------------------------------------------
.global hook_boot_load
hook_boot_load:
    [--sp] = {rets, r4}
    call syscfg_read
    r4 = r0
    call custom_load_from_vm
    r0 = r4
    {pc, r4} = [sp++]

// ----------------------------------------------------------------------------
// HOOK 3 (at 0x01a762): replaces `call save_vm_41`
// Runs stock VM 41 save, then if custom.dirty != 0, saves VM ID 45 safely
// under flash_lock / flash_unlock.
// ----------------------------------------------------------------------------
.global hook_deferred_save
hook_deferred_save:
    [--sp] = {rets, r4}
    call save_vm_41
    r4 = 179840
    r0 = b[r4+25] (u)
    if (r0 == 0) goto save_done
    r0 = 0
    b[r4+25] = r0
    r0 = r4
    call custom_calc_cksum
    h[r4+22] = r0
    call flash_lock
    r0 = 45
    r1 = r4
    r2 = 24
    call syscfg_write
    call flash_unlock
save_done:
    {pc, r4} = [sp++]

// ----------------------------------------------------------------------------
// HOOK 5a (at 0x01e91e): dynamic wireless auto-sleep tick
// Returns r0 = 1 if should sleep now, 0 if stay awake. Preserves r4..r15.
// ----------------------------------------------------------------------------
.global hook_sleep_tick
hook_sleep_tick:
    [--sp] = {rets, r4}
    call custom_ensure_init
    r4 = r0
    r1 = [r4+28]            // sleep_ticks_lim
    r2 = 28352              // g
    if (r1 != 0) goto sleep_enabled
    r0 = 0
    [r2+700] = r0
    {pc, r4} = [sp++]
sleep_enabled:
    r0 = [r2+700]
    r0 += 1
    [r2+700] = r0
    if (r0 < r1) goto sleep_not_yet
    r0 = 1
    {pc, r4} = [sp++]
sleep_not_yet:
    r0 = 0
    {pc, r4} = [sp++]

// ----------------------------------------------------------------------------
// HOOK 5b (at 0x01e952): dynamic wired RGB idle-off tick (32-bit counter)
// Returns r0 = 1 if should turn RGB idle-off, 0 otherwise. Preserves r4..r15.
// ----------------------------------------------------------------------------
.global hook_led_idle_tick
hook_led_idle_tick:
    [--sp] = {rets, r4}
    call custom_ensure_init
    r4 = r0
    r1 = [r4+32]            // led_ticks_lim
    if (r1 != 0) goto led_idle_enabled
    r0 = 0
    [r4+36] = r0
    r2 = 28352
    r3 = 696
    b[r2+r3] = r0           // clear b[g+696] if set to Never
    {pc, r4} = [sp++]
led_idle_enabled:
    r0 = [r4+36]
    r0 += 1
    [r4+36] = r0
    if (r0 < r1) goto led_not_yet
    r0 = 1
    {pc, r4} = [sp++]
led_not_yet:
    r0 = 0
    {pc, r4} = [sp++]

// ----------------------------------------------------------------------------
// HOOK 5c (at 0x01e718): wired LED activity reset
// Replaces `r0 = 0; h[r15+272] = r0`. Also zeros CUSTOM_RAM+36.
// ----------------------------------------------------------------------------
.global hook_led_idle_reset
hook_led_idle_reset:
    r0 = 0
    h[r15+272] = r0
    r1 = 179840
    [r1+36] = r0
    rts

// ----------------------------------------------------------------------------
// HOOK 8 (at 0x0195e6): Global RGB 50% brightness cap toggle
// Input: r0 = RGB color (preserved!). Tail-calls scale_rgb_shift(r0, r1).
// ----------------------------------------------------------------------------
.global hook_rgb_scale
hook_rgb_scale:
    r2 = 179840
    r2 = b[r2+3] (u)
    r1 = 1
    if ((r2 & 8) == 0) goto rgb_do_scale
    r1 = 0
rgb_do_scale:
    goto scale_rgb_shift

// ----------------------------------------------------------------------------
// HOOK 7 (at 0x019fb0): Stock charging lightbar percentage blink toggle
// Entered ONLY when b[r15+84] == 2 (charging standby/dock).
// ----------------------------------------------------------------------------
.global hook_chg_bar_check
hook_chg_bar_check:
    call custom_ensure_init
    r0 = b[r0+3] (u)
    if ((r0 & 4) == 0) goto chg_bar_disabled
    // Stock enabled: execute displaced instructions and jump to 0x019fb8
    r0 = 712
    r0 = b[r15+r0] (u)
    goto chg_bar_stock_cont

chg_bar_disabled:
    // Clear top lightbar and all RGB slots cleanly, then merge at 0x019240
    r0 = 1
    r1 = 0
    call chg_lightbar_set
    r0 = 0
    r1 = 0
    r2 = 1
    r3 = 0
    call rgb_fill_helper
    goto led_merge_19240

// ----------------------------------------------------------------------------
// HOOK 6 (at 0x019240): 4-LED Battery Percentage Gauge
// Runs once per even tick (~32.45ms) AFTER stock LED SM and BEFORE GPIO out.
// Replaces `r0 = 868; r0 = b[r15+r0] (u)` and returns r0 = b[r15+868].
// Preserves r4..r15.
// ----------------------------------------------------------------------------
.global hook_batt_led_gauge
hook_batt_led_gauge:
    [--sp] = {rets, r7-r4}
    call custom_ensure_init
    r4 = r0                 // CUSTOM_RAM

    // blink_cnt++
    r0 = h[r4+26] (u)
    r0 += 1
    h[r4+26] = r0

    // check batt_led_en (flags bit 0)
    r0 = b[r4+3] (u)
    if ((r0 & 1) == 0) goto gauge_exit

    // check sleep (g+51), factory test (g+844), shutdown (g+660), wired idle-off (g+696)
    r0 = b[r15+51] (u)
    if (r0 != 0) goto gauge_exit
    r1 = 844
    r0 = b[r15+r1] (u)
    if (r0 != 0) goto gauge_exit
    r1 = 660
    r0 = b[r15+r1] (u)
    if (r0 != 0) goto gauge_exit
    r1 = 696
    r0 = b[r15+r1] (u)
    if (r0 != 0) goto gauge_exit

    // Determine chg = (b[g+59] != 0) || (b[g+84] == 2) -> r5
    r5 = b[r15+59] (u)
    r0 = b[r15+84] (u)
    if (r0 != 2) goto chg_flag_ok
    r5 = 1
chg_flag_ok:

    // Determine conn = (b[g+1032] != 0) || (is_wireless_conn() != 0) -> r6
    r1 = 1032
    r6 = b[r15+r1] (u)
    if (r6 != 0) goto conn_flag_ok
    call is_wireless_conn
    r6 = r0
conn_flag_ok:

    // If NOT connected:
    //   If pairing/reconnecting ((b[g+10]|b[g+776]) != 0 && b[g+152] == 0) -> yield to stock!
    //   Else if NOT charging -> off, yield to stock!
    if (r6 != 0) goto gauge_active
    r0 = b[r15+10] (u)
    r1 = 776
    r1 = b[r15+r1] (u)
    r0 |= r1
    if (r0 == 0) goto not_pairing
    r0 = b[r15+152] (u)
    if (r0 == 0) goto gauge_exit
not_pairing:
    if (r5 == 0) goto gauge_exit

gauge_active:
    // Compute r6 = solid_bars (0..4), r7 = blink_bar_idx (0..3, or -1 if none)
    // and r3 = blink_on (0 or 1)
    r0 = b[r15+94] (u)      // pct (0..100)
    r7 = -1
    r3 = 0

    if (r5 != 0) goto mode_charging

    // --- Discharging ---
    r1 = b[r4+8] (u)        // T1
    if (r0 >= r1) goto dis_ge_t1
    // pct < T1: 0 solid, LED 0 fast-blinks (~2Hz: bit 3 of blink_cnt)
    r6 = 0
    r7 = 0
    r2 = h[r4+26] (u)
    r2 = r2 >> 3
    r3 = r2 & 1
    goto build_mask

dis_ge_t1:
    r6 = 1
    r1 = b[r4+9] (u)        // T2
    if (r0 < r1) goto build_mask
    r6 = 2
    r1 = b[r4+10] (u)       // T3
    if (r0 < r1) goto build_mask
    r6 = 3
    r1 = b[r4+11] (u)       // T4
    if (r0 < r1) goto build_mask
    r6 = 4
    goto build_mask

mode_charging:
    // Check full charge flag b[g+712]
    r1 = 712
    r1 = b[r15+r1] (u)
    if (r1 == 0) goto chg_not_full
    r6 = 4
    goto build_mask

chg_not_full:
    // Actively charging: 1Hz smooth blink (bit 4 of blink_cnt)
    r2 = h[r4+26] (u)
    r2 = r2 >> 4
    r3 = r2 & 1

    r6 = 0
    r7 = 0
    r1 = b[r4+9] (u)        // T2
    if (r0 < r1) goto build_mask
    r6 = 1
    r7 = 1
    r1 = b[r4+10] (u)       // T3
    if (r0 < r1) goto build_mask
    r6 = 2
    r7 = 2
    r1 = b[r4+11] (u)       // T4
    if (r0 < r1) goto build_mask
    r6 = 3
    r7 = 3

build_mask:
    // Compact single-pass builder:
    //   r6 = solid_bars (0..4), r7 = blink_idx (0..3 or -1), r3 = blink_on (0/1)
    //   For i = 0..3: if (i < r6) || (i == r7 && r3 != 0), light bar i!
    //   Physical bit LUT packed in 32-bit constant:
    //     dir=0 (R->L drain): 0x40200804 (bar0=0x04, bar1=0x08, bar2=0x20, bar3=0x40)
    //     dir=1 (reversed)  : 0x04082040 (bar0=0x40, bar1=0x20, bar2=0x08, bar3=0x04)
    r5 = 1075841028         // 0x40200804
    r0 = b[r4+3] (u)
    if ((r0 & 2) == 0) goto lut_ok
    r5 = 67641408           // 0x04082040
lut_ok:
    r0 = 0                  // output mask
    r2 = 0                  // i = 0..3
bar_loop:
    if (r2 < r6) goto bar_on
    if (r2 != r7) goto bar_next
    if (r3 == 0) goto bar_next
bar_on:
    r1 = r5.b0 (u)
    r0 |= r1
bar_next:
    r5 = r5 >> 8
    r2 += 1
    if (r2 < 4) goto bar_loop

    // Preserve all non-4-blue-LED bits (~0x6C = 0x93)
    r1 = b[r15+187] (u)
    r1 &= 147               // 0x93
    r1 |= r0
    b[r15+187] = r1

gauge_exit:
    r0 = 868
    r0 = b[r15+r0] (u)
    {pc, r7-r4} = [sp++]

// ----------------------------------------------------------------------------
// custom_hid_handle(r0 = cmd, r1 = reply_payload_buf (sp+12), r2 = g)
// Handles 0x06F1 (GET) and 0x06F2 (SET), fills 21-byte payload at r1[0..20].
// Preserves r4..r15.
// ----------------------------------------------------------------------------
.global custom_hid_handle
custom_hid_handle:
    [--sp] = {rets, r7-r4}
    r5 = r1                 // out_buf = sp + 12
    r6 = r2                 // g = 28352
    r7 = r0                 // cmd (0x06F1 or 0x06F2)
    call custom_ensure_init
    r4 = r0                 // CUSTOM_RAM

    r0 = 1778               // 0x06F2 (SET)
    if (r7 != r0) goto pack_reply

    // --- SET 0x06F2 ---
    // RX payload starts at g + 3856:
    //   +0: sub_op (1=apply&save, 2=apply RAM only, 3=reset defaults&save)
    //   +1: flags
    //   +2..3: sleep_min (u16 LE)
    //   +4..5: led_idle_min (u16 LE)
    //   +6..9: pct_t1..t4
    //   +10..11: magic (0x33, 0x54)
    r3 = r6 + 3856
    r0 = b[r3+10] (u)
    if (r0 != 51) goto pack_reply     // 0x33
    r0 = b[r3+11] (u)
    if (r0 != 84) goto pack_reply     // 0x54

    r7 = b[r3+0] (u)        // sub_op
    if (r7 != 3) goto set_not_reset
    call custom_set_defaults
    goto set_mark_dirty

set_not_reset:
    if (r7 == 1) goto set_apply
    if (r7 != 2) goto pack_reply
set_apply:
    r0 = b[r3+1] (u)
    b[r4+3] = r0
    // sleep_min (unaligned safe byte loads)
    r0 = b[r3+2] (u)
    r1 = b[r3+3] (u)
    r1 = r1 << 8
    r0 |= r1
    h[r4+4] = r0
    // led_idle_min
    r0 = b[r3+4] (u)
    r1 = b[r3+5] (u)
    r1 = r1 << 8
    r0 |= r1
    h[r4+6] = r0
    // pct_t1..t4
    r0 = b[r3+6] (u)
    b[r4+8] = r0
    r0 = b[r3+7] (u)
    b[r4+9] = r0
    r0 = b[r3+8] (u)
    b[r4+10] = r0
    r0 = b[r3+9] (u)
    b[r4+11] = r0

    call custom_clamp_and_recalc

    // If led_idle_min == 0, wake up RGB idle-off immediately
    r0 = h[r4+6] (u)
    if (r0 != 0) goto check_save_flag
    r1 = 696
    b[r6+r1] = r0
    [r4+36] = r0

check_save_flag:
    if (r7 != 1) goto pack_reply

set_mark_dirty:
    r0 = 1
    b[r4+25] = r0           // dirty = 1
    r0 = 45                 // trigger deferred VM save in ~0.73s
    h[r6+308] = r0

pack_reply:
    // Copy config header bytes [0..11] -> out_buf[0..11] (12 bytes)
    //   out[0..1]: magic 0x5433
    //   out[2]:    version 1
    //   out[3]:    flags
    //   out[4..5]: sleep_min
    //   out[6..7]: led_idle_min
    //   out[8..11]: pct_t1..t4
    r0 = 0
copy_cfg_loop:
    r1 = b[r4+r0] (u)
    b[r5+r0] = r1
    r0 += 1
    if (r0 < 12) goto copy_cfg_loop

    // out[12]: batt_pct = b[g+94]
    r0 = b[r6+94] (u)
    b[r5+12] = r0

    // out[13..14]: batt_adc = [g+836] (u16 LE, mV/2)
    r0 = [r6+836]
    b[r5+13] = r0
    r1 = r0 >> 8
    b[r5+14] = r1

    // out[15]: status_bits
    //   b0: charging (g+59), b1: full (g+712), b2: wired (g+148),
    //   b3: wireless_conn (g+10), b4: rgb_idle_off (g+696),
    //   b5: dirty (cfg+25), b6: chg_standby (g+84 == 2)
    r2 = 0
    r0 = b[r6+59] (u)
    if (r0 == 0) goto st_b1
    r2 |= 1
st_b1:
    r1 = 712
    r0 = b[r6+r1] (u)
    if (r0 == 0) goto st_b2
    r2 |= 2
st_b2:
    r0 = b[r6+148] (u)
    if (r0 == 0) goto st_b3
    r2 |= 4
st_b3:
    r0 = b[r6+10] (u)
    if (r0 == 0) goto st_b4
    r2 |= 8
st_b4:
    r1 = 696
    r0 = b[r6+r1] (u)
    if (r0 == 0) goto st_b5
    r2 |= 16
st_b5:
    r0 = b[r4+25] (u)
    if (r0 == 0) goto st_b6
    r2 |= 32
st_b6:
    r0 = b[r6+84] (u)
    if (r0 != 2) goto st_done
    r2 |= 64
st_done:
    b[r5+15] = r2

    // out[16..17]: sleep_ticks_div4 = [g+700] >> 2 (u16 LE)
    r0 = [r6+700]
    r0 = r0 >> 2
    b[r5+16] = r0
    r1 = r0 >> 8
    b[r5+17] = r1

    // out[18..19]: led_ticks_div4 = [cfg+36] >> 2 (u16 LE)
    r0 = [r4+36]
    r0 = r0 >> 2
    b[r5+18] = r0
    r1 = r0 >> 8
    b[r5+19] = r1

    // out[20]: live led_mask = b[g+187]
    r0 = b[r6+187] (u)
    b[r5+20] = r0

    {pc, r7-r4} = [sp++]

// ----------------------------------------------------------------------------
// HOOK 4 (at 0x0105aa): HID unknown-cmd trampoline
// Live on entry from 0x01032a: r0 = cmd, r5 = g (28352), r10 = cmd_hi, r14 = cmd_lo,
// sp = 0x010272's frame (sp+9..sp+40 is 32B zeroed reply buffer).
// ----------------------------------------------------------------------------
.global hook_hid_cmd
hook_hid_cmd:
    r1 = 1777               // 0x06F1
    if (r0 == r1) goto hid_ours
    r1 = 1778               // 0x06F2
    if (r0 == r1) goto hid_ours
    // Not our command: execute displaced instructions and jump to stock 0x0105b0
    r0 = 4
    b[sp+9] = r0
    goto hid_unknown_cont

hid_ours:
    r1 = sp + 12
    r2 = r5
    call custom_hid_handle
    r4 = 24                 // reply len: 3 header bytes + 21 payload bytes
    goto hid_send_reply
"""


def assemble_cave(isa_tbl):
    """Assemble and link CAVE_ASM at CAVE_VA, returning (bytes, symbol_dict)."""
    obj_bytes = asm.assemble_source(CAVE_ASM, filename="option_b_cave.s", tab=isa_tbl)
    with tempfile.TemporaryDirectory() as td:
        obj_p = os.path.join(td, "cave.o")
        with open(obj_p, "wb") as f:
            f.write(obj_bytes)
        opts = ld.Options()
        opts.inputs = [("file", obj_p)]
        opts.ttext = CAVE_VA
        opts.defsyms = [(k, hex(v)) for k, v in STOCK_SYMS.items()]
        linker, elf_bytes = ld.link(opts)
        e = elf.read(elf_bytes)

        text_sec = None
        syms = {}
        for s in e.sections:
            if s.name == ".text":
                text_sec = s
        assert text_sec is not None and text_sec.addr == CAVE_VA, f"Bad .text: {text_sec}"

        # Extract global symbol addresses
        for sym in e.symbols:
            if sym.name:
                syms[sym.name] = sym.value

        code_bytes = bytes(text_sec.data)
        print(f"Assembled Option B code cave: {len(code_bytes)} / {CAVE_MAX_LEN} bytes "
              f"(VA 0x{CAVE_VA:08x}..0x{CAVE_VA + len(code_bytes):08x}, "
              f"{CAVE_MAX_LEN - len(code_bytes)} bytes free)")
        assert len(code_bytes) <= CAVE_MAX_LEN, (
            f"Code cave overflow: {len(code_bytes)} > {CAVE_MAX_LEN} bytes!"
        )
        return code_bytes, syms


def assemble_patch_snippet(isa_tbl, va: int, asm_text: str, syms: dict, expected_len: int) -> bytes:
    """Assemble and link a small patch snippet at exact VA, enforcing exact byte length."""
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
        _, elf_bytes = ld.link(opts)
        e = elf.read(elf_bytes)
        for s in e.sections:
            if s.name == ".text":
                data = bytes(s.data)
                assert len(data) <= expected_len, (
                    f"Patch at 0x{va:08x} too large: {len(data)} > {expected_len} bytes"
                )
                # Pad remaining even bytes with 2-byte nop (0x0000 in pi32v2? Let's encode actual nop!)
                if len(data) < expected_len:
                    rem = expected_len - len(data)
                    assert rem % 2 == 0
                    nop_src = ".text\n" + ("nop\n" * (rem // 2))
                    nop_obj = asm.assemble_source(nop_src, tab=isa_tbl)
                    nop_p = os.path.join(td, "nop.o")
                    with open(nop_p, "wb") as f:
                        f.write(nop_obj)
                    o2 = ld.Options()
                    o2.inputs = [("file", nop_p)]
                    o2.ttext = va + len(data)
                    _, e2b = ld.link(o2)
                    e2 = elf.read(e2b)
                    nops = [sec.data for sec in e2.sections if sec.name == ".text"][0]
                    assert len(nops) == rem
                    data += bytes(nops)
                return data
    raise RuntimeError("No .text section produced")


def disassemble_and_verify(isa_tbl, data: bytes, base_va: int, label: str, syms_by_va: dict):
    """Round-trip disassemble every single instruction, verifying zero decode failures."""
    print(f"\n--- Disassembly verification: {label} (VA 0x{base_va:08x}, {len(data)} bytes) ---")
    pc = 0
    count = 0
    while pc < len(data):
        va = base_va + pc
        if va in syms_by_va:
            print(f"  <{syms_by_va[va]}>:")
        res = pi32v2isa.decode(isa_tbl, data, pc)
        assert res is not None, f"Decode failed at VA 0x{va:08x} bytes={data[pc:pc+4].hex()}"
        insn, vals, sz = res
        txt = pi32v2isa.format(insn, vals)
        extra = ""
        if "call " in txt or "goto " in txt:
            try:
                rel = int(txt.split()[-1])
                tgt = va + sz + rel
                name = syms_by_va.get(tgt, "")
                extra = f"  ; -> 0x{tgt:08x}" + (f" <{name}>" if name else "")
            except ValueError:
                pass
        print(f"  0x{va:08x} ({sz}B) {data[pc:pc+sz].hex():<12} {txt:<34}{extra}")
        pc += sz
        count += 1
    assert pc == len(data), f"Length mismatch after decode: {pc} != {len(data)}"
    print(f"  [OK] {count} instructions decoded cleanly.")


def patch_app_area_option_b(orig_area: bytes, verbose: bool = True) -> bytes:
    isa_tbl = pi32v2isa.load(bp.ISA_TOML_PATH)

    # 1. Assemble and link code cave at CAVE_VA (0x1E62A08)
    cave_bytes, cave_syms = assemble_cave(isa_tbl)

    all_syms = dict(STOCK_SYMS)
    all_syms.update(cave_syms)
    all_syms.update({
        "sleep_do_sleep":      APP_CODE_VA + 0x01E930,
        "sleep_keep_awake":    APP_CODE_VA + 0x01E77C,
        "led_idle_do_off":     APP_CODE_VA + 0x01E966,
        "led_idle_keep_on":    APP_CODE_VA + 0x01E71E,
    })
    syms_by_va = {v: k for k, v in all_syms.items()}

    if verbose:
        disassemble_and_verify(isa_tbl, cave_bytes, CAVE_VA, "Option B Code Cave (fm.wtg)", syms_by_va)

    area = bytearray(orig_area)
    code = bytearray(area[bp.APP_CODE_OFF:bp.APP_CODE_OFF + bp.APP_CODE_LEN])

    # Helper to verify exact original instructions before applying each hook
    def apply_hook(name: str, code_off: int, byte_len: int, expect_insns: list, patch_asm: str):
        # Verify original disassembly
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
        assert len(patch_bytes) == byte_len
        code[code_off:code_off + byte_len] = patch_bytes
        disassemble_and_verify(isa_tbl, patch_bytes, va, f"Hook {name} (code+0x{code_off:06x})", syms_by_va)

    # Hook 1: Heap end shrink (0x2BF00 -> 0x2BE80, reserving 128B SRAM at 0x2BE80)
    apply_hook(
        "1. Heap end -> 0x2BE80",
        0x049B72, 6,
        ["r5 = 179968"],
        "r5 = 179840",
    )

    # Hook 2: Boot VM load (replaces call syscfg_read(102, sp+90, 6))
    apply_hook(
        "2. Boot VM load",
        0x007B90, 4,
        ["call 266300"],
        "call hook_boot_load",
    )

    # Hook 3: Deferred VM save (replaces call save_vm_41)
    apply_hook(
        "3. Deferred VM save",
        0x01A762, 4,
        ["call -42626"],
        "call hook_deferred_save",
    )

    # Hook 4: HID 0x06F1/0x06F2 command trampoline
    apply_hook(
        "4. HID cmd trampoline",
        0x0105AA, 6,
        ["r0 = 4", "b[sp+9] = r0"],
        "goto hook_hid_cmd",
    )

    # Hook 5a: Dynamic wireless auto-sleep timer (leaves 0x01e930..0x01e937 intact)
    apply_hook(
        "5a. Wireless sleep timer",
        0x01E91E, 18,
        ["r0 = [r15+700]", "r0 += 1", "r1 = r0 >> 2", "[r15+700] = r0", "if (r1 < 1605) goto -436"],
        """
        call hook_sleep_tick
        if (r0 != 0) goto sleep_do_sleep
        goto sleep_keep_awake
        """,
    )

    # Hook 5b: Dynamic wired RGB idle-off timer (leaves 0x01e966..0x01e97d intact)
    apply_hook(
        "5b. Wired LED idle timer",
        0x01E952, 20,
        ["r0 = h[r15+272] (u)", "r0 += 1", "r1 = uextra(r0, p:2, l:14)", "h[r15+272] = r0", "if (r1 < 1605) goto -584"],
        """
        call hook_led_idle_tick
        if (r0 != 0) goto led_idle_do_off
        goto led_idle_keep_on
        """,
    )

    # Hook 5c: Wired LED activity reset
    apply_hook(
        "5c. Wired LED activity reset",
        0x01E718, 6,
        ["r0 = 0", "h[r15+272] = r0"],
        "call hook_led_idle_reset",
    )

    # Hook 6: 4-LED Battery Percentage Gauge (replaces `r0 = 868; r0 = b[r15+r0] (u)`)
    apply_hook(
        "6. 4-LED Battery Gauge",
        0x019240, 8,
        ["r0 = 868", "r0 = b[r15+r0] (u)"],
        "call hook_batt_led_gauge",
    )

    # Hook 7: Stock charging lightbar blink toggle (replaces `r0 = 712; r0 = b[r15+r0] (u)`)
    apply_hook(
        "7. Charging lightbar toggle",
        0x019FB0, 8,
        ["r0 = 712", "r0 = b[r15+r0] (u)"],
        "goto hook_chg_bar_check",
    )

    # Hook 8: Global RGB 50% brightness cap toggle
    apply_hook(
        "8. RGB brightness cap toggle",
        0x0195E6, 6,
        ["r1 = 1", "call -38096"],
        "call hook_rgb_scale",
    )

    # Splice patched app_code.bin into area
    area[bp.APP_CODE_OFF:bp.APP_CODE_OFF + bp.APP_CODE_LEN] = code

    # Splice assembled code cave into tone/fm.wtg (pad remainder of fm.wtg with 0xFF)
    padded_cave = cave_bytes + b"\xFF" * (CAVE_MAX_LEN - len(cave_bytes))
    area[CAVE_AREA_OFF:CAVE_AREA_OFF + CAVE_MAX_LEN] = padded_cave

    # Update app.bin & app_area_head CRCs
    struct.pack_into("<H", area, 0x22, bp.crc16(bytes(area[bp.APP_CODE_OFF:bp.APP_CODE_OFF + bp.APP_CODE_LEN])))
    struct.pack_into("<H", area, 0x20, bp.crc16(bytes(area[0x22:0x40])))
    struct.pack_into("<H", area, 0x02, bp.crc16(bytes(area[0x20:bp.APP_AREA_LEN])))
    struct.pack_into("<H", area, 0x00, bp.crc16(bytes(area[0x02:0x20])))

    # Update tone/fm.wtg entry dcrc + crc, and tone directory dcrc + crc
    struct.pack_into("<H", area, FM_WTG_ENT_OFF + 2, bp.crc16(bytes(area[CAVE_AREA_OFF:CAVE_AREA_OFF + CAVE_MAX_LEN])))
    struct.pack_into("<H", area, FM_WTG_ENT_OFF + 0, bp.crc16(bytes(area[FM_WTG_ENT_OFF + 2:FM_WTG_ENT_OFF + 32])))
    struct.pack_into("<H", area, TONE_DIR_OFF + 2, bp.crc16(bytes(area[TONE_DIR_OFF + 0x20:TONE_DIR_OFF + TONE_DIR_LEN])))
    struct.pack_into("<H", area, TONE_DIR_OFF + 0, bp.crc16(bytes(area[TONE_DIR_OFF + 2:TONE_DIR_OFF + 32])))

    return bytes(area)


def rebuild_from_area(orig_exe: bytes, new_area: bytes, show_pid: bool = False):
    import zlib
    orig_uncomp_len = struct.unpack_from(">I", orig_exe, bp.OVERLAY_OFF)[0]
    orig_blob = zlib.decompress(orig_exe[bp.OVERLAY_OFF + 4:])
    assert len(orig_blob) == orig_uncomp_len

    pkg = bp.unpack_jl_package_zip(orig_blob)
    by_name = {e[7]: e for e in pkg["entries"]}

    orig_isd = by_name["data\\jl_isd.fw"][8]
    orig_ufw = by_name["data\\update_.ufw"][8]
    orig_cfg = by_name["data\\config.ini"][8]

    _, isd_members = bp.verify_jl_fw_container(orig_isd, "orig jl_isd.fw")
    orig_flash = isd_members["flash.bin"][4]

    enc_area = bp.area_crypt(new_area, bp.CHIP_KEY)
    assert len(enc_area) == bp.FLASH_APP_LEN

    new_flash = bytearray(orig_flash)
    new_flash[bp.FLASH_APP_OFF:bp.FLASH_APP_OFF + bp.FLASH_APP_LEN] = enc_area
    new_flash = bytes(new_flash)

    new_isd = bp.rebuild_jl_fw_with_flash(orig_isd, new_flash)
    new_ufw = bp.rebuild_jl_fw_with_flash(orig_ufw, new_flash, hdr_key=0xFFFF)
    new_bt = enc_area

    new_cfg = orig_cfg
    if show_pid:
        cfg_txt = orig_cfg.decode("utf-8")
        for sec in ("[FirmwarePid]", "[DevicePid]"):
            idx = cfg_txt.index(sec)
            sub = cfg_txt[idx:]
            sub = sub.replace("visable=false", "visable=true ", 1)
            cfg_txt = cfg_txt[:idx] + sub
        new_cfg = cfg_txt.encode("utf-8")
        assert len(new_cfg) == len(orig_cfg)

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
        struct.pack_into("<H", new_blob, eoff + 2, bp.crc16(payload))

    cnt = pkg["cnt"]
    struct.pack_into("<H", new_blob, 2, bp.crc16(bytes(new_blob[0x20:0x20 + cnt * 0x210])))
    struct.pack_into("<H", new_blob, 0, bp.crc16(bytes(new_blob[2:0x20])))
    new_blob = bytes(new_blob)

    comp = zlib.compress(new_blob, 9)
    new_exe = orig_exe[:bp.OVERLAY_OFF] + struct.pack(">I", len(new_blob)) + comp
    return {
        "area": new_area,
        "flash": new_flash,
        "jl_isd": new_isd,
        "update_ufw": new_ufw,
        "exe": new_exe,
    }


def verify_all_option_b(exe_bytes: bytes, orig_exe: bytes):
    bp.verify_output_exe(exe_bytes, orig_exe)
    import zlib
    blob = zlib.decompress(exe_bytes[bp.OVERLAY_OFF + 4:])
    pkg = bp.unpack_jl_package_zip(blob)
    by_name = {e[7]: e[8] for e in pkg["entries"]}
    _, m_isd = bp.verify_jl_fw_container(by_name["data\\jl_isd.fw"], "option_b jl_isd.fw")
    flash = m_isd["flash.bin"][4]
    area = bp.area_crypt(flash[bp.FLASH_APP_OFF:bp.FLASH_APP_OFF + bp.FLASH_APP_LEN], bp.CHIP_KEY)

    # Verify tone dir & fm.wtg CRCs
    assert struct.unpack_from("<H", area, FM_WTG_ENT_OFF)[0] == bp.crc16(area[FM_WTG_ENT_OFF + 2:FM_WTG_ENT_OFF + 32])
    assert struct.unpack_from("<H", area, FM_WTG_ENT_OFF + 2)[0] == bp.crc16(area[CAVE_AREA_OFF:CAVE_AREA_OFF + CAVE_MAX_LEN])
    assert struct.unpack_from("<H", area, TONE_DIR_OFF)[0] == bp.crc16(area[TONE_DIR_OFF + 2:TONE_DIR_OFF + 32])
    assert struct.unpack_from("<H", area, TONE_DIR_OFF + 2)[0] == bp.crc16(area[TONE_DIR_OFF + 0x20:TONE_DIR_OFF + TONE_DIR_LEN])
    print("  tone/fm.wtg & tone dir : CRCs 100% VALID!")


def main():
    ap = argparse.ArgumentParser(description="Build GameSir T3 Pro Option B Enhanced Custom Firmware.")
    ap.add_argument("--show-pid", action="store_true", help="Show Firmware/Device PID in updater UI")
    ap.add_argument("--out-dir", default=os.path.join(BASE_DIR, "out_option_b"), help="Output directory")
    ap.add_argument("--quiet", action="store_true", help="Skip printing full cave disassembly")
    args = ap.parse_args()

    orig_exe = open(bp.ORIG_EXE_PATH, "rb").read()
    orig_area = open(os.path.join(bp.ARTIFACTS_DIR, "app_area.bin"), "rb").read()

    # Step 1: 0-diff identity check
    print("=== Step 1: 0-diff identity self-test ===")
    rt = rebuild_from_area(orig_exe, orig_area)
    assert rt["exe"] == orig_exe, "0-diff round-trip failed!"
    print("  [OK] 0-diff round-trip matches official EXE byte-for-byte!")

    # Step 2: Assemble & patch Option B
    print("\n=== Step 2: Assembling & patching Option B firmware ===")
    new_area = patch_app_area_option_b(orig_area, verbose=not args.quiet)

    # Step 3: Rebuild & verify all containers
    print("\n=== Step 3: Rebuilding & verifying all containers ===")
    res = rebuild_from_area(orig_exe, new_area, show_pid=args.show_pid)
    verify_all_option_b(res["exe"], orig_exe)

    # Step 4: Write outputs
    os.makedirs(args.out_dir, exist_ok=True)
    exe_out = os.path.join(args.out_dir, bp.ORIG_EXE_NAME)
    fw_out = os.path.join(args.out_dir, "jl_isd_option_b.fw")
    ufw_out = os.path.join(args.out_dir, "update_option_b.ufw")
    flash_out = os.path.join(args.out_dir, "flash_option_b.bin")
    area_out = os.path.join(args.out_dir, "app_area_option_b.bin")
    with open(exe_out, "wb") as f: f.write(res["exe"])
    with open(fw_out, "wb") as f: f.write(res["jl_isd"])
    with open(ufw_out, "wb") as f: f.write(res["update_ufw"])
    with open(flash_out, "wb") as f: f.write(res["flash"])
    with open(area_out, "wb") as f: f.write(res["area"])

    print(f"\nOption B Enhanced Firmware written to: {args.out_dir}")
    print(f"  Updater EXE : {exe_out}")
    print(f"  Standalone  : {fw_out}")
    print(f"  UFW         : {ufw_out}")


if __name__ == "__main__":
    main()
