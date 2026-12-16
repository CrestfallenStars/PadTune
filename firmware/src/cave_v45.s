// ============================================================================
// GameSir T3 Pro / Tarantula Pro (G560159 / AC695X BR23)
// Custom Firmware v4.5 Code Cave Assembly (pi32v2 ISA)
//
// Placement: tone/paired.wtg (app_area + 0x0616A8, VA 0x1E616A8, max 2080 bytes)
//
// Memory & Flash Layout / 内存与 Flash 布局:
//   CUSTOM_RAM = 0x2BE80 (179840, 128 bytes: 0x2BE80..0x2BEFF, heap end shrunk from 0x2BF00)
//   VM ID      = 45 (24-byte persisted configuration)
//
// Persisted CustomCfg Struct (24 bytes, RAM 0x2BE80 & Flash VM ID 45):
//   +0  (u16) magic          = 0x5433 (21555, "T3")
//   +2  (u8)  version        = 1
//   +3  (u8)  flags          = b0: batt_led_en, b1: batt_led_rev, b2: chg_bar_en,
//                              b3: rgb_full (legacy compat), b4: low_bar_en
//   +4  (u16) sleep_min      = 0..600 (0 = never)
//   +6  (u16) led_idle_min   = 0..600 (0 = never)
//   +8  (u8)  pct_t1         = 1..96  (default 10)
//   +9  (u8)  pct_t2         = 2..97  (default 25)
//   +10 (u8)  pct_t3         = 3..98  (default 50)
//   +11 (u8)  pct_t4         = 4..99  (default 75)
//   +12 (u8)  chg_div        = 1..100 (default 12, charging blink divider)
//   +13 (u8)  low_div        = 1..100 (default 6, low-batt blink divider)
//   +14 (u8)  rgb_bright_p1  = brightness% + 1 (1..101; 0 -> legacy fallback 51/101)
//   +15 (u8)  full_volt_off  = (clamp_mV - 3800) / 2 (50..225 => 3.90V..4.25V; default 175 => 4.15V)
//   +16..+21  reserved[6]    = 0 (available for future features without breaking VM ID 45)
//   +22 (u16) cksum          = djb2-16 over bytes [0..21] (init 0x5A5A)
//
// Runtime State (not saved to Flash, RAM +24..+51):
//   +24 (u8)  inited         = 1 once initialized
//   +25 (u8)  dirty          = 1 pending deferred Flash VM save
//   +26 (u16) blink_cnt      = 4-LED blink phase counter
//   +28 (u32) sleep_ticks    = sleep_min * 616
//   +32 (u32) led_ticks      = led_idle_min * 616
//   +36 (u32) led_idle_cnt   = 32-bit wired RGB idle counter
//   +40 (u8)  blink_phase    = toggled 0/1 at blink divider
//   +42 (u16) rgb_scale_q8   = ((rgb_bright_p1 - 1) * 256 + 50) / 100  (0..256)
//   +44 (u16) adc_full_val   = 1900 + full_volt_off  (1950..2125 => 3.90V..4.25V)
//   +46 (u16) adc_span       = adc_full_val - 1665
//   +48 (u8)  hyst_inited    = 1 once hysteresis filter initialized
//   +49 (u8)  hyst_chg       = last charging state (0/1)
//   +50 (u8)  hyst_level     = current debounced 4-LED bar level (0..4)
//   +51 (u8)  hyst_db_cnt    = debounce confirmation counter (0..48 ticks, ~1.56s)
// ============================================================================

.text

// ----------------------------------------------------------------------------
// custom_calc_cksum(r0 = ptr) -> r0 = u16 djb2 checksum over bytes [0..21]
// ----------------------------------------------------------------------------
.global custom_calc_cksum
custom_calc_cksum:
    r1 = 23130              // 0x5A5A
    r2 = 0
cksum_loop:
    r3 = b[r0+r2] (u)
    r1 = r1 * 0x21
    r1 += r3
    r1 = r1.l (u)
    r2 += 1
    if (r2 < 22) goto cksum_loop
    r0 = r1
    rts

// ----------------------------------------------------------------------------
// custom_clamp_and_recalc()
// Validates/clamps all fields, handles v1/v2/v3/v4.1->v4.5 VM migration,
// computes runtime precalculated values & checksum, sets inited=1.
// ----------------------------------------------------------------------------
.global custom_clamp_and_recalc
custom_clamp_and_recalc:
    [--sp] = {rets, r4}
    r4 = 179840

    r0 = 21555              // 0x5433
    h[r4+0] = r0
    r0 = 1
    b[r4+2] = r0

    // flags &= 0x1F (bits 0..4: batt_led_en, rev, chg_bar_en, rgb_full, low_bar_en)
    r0 = b[r4+3] (u)
    r0 = r0 & 0x1F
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

    // clamp pct_t1..t4 strictly increasing within [1..99]
    r2 = 0
    r3 = 1
clamp_t_loop:
    r0 = r2 + 8
    r1 = b[r4+r0] (u)
    if (r1 >= r3) goto ct_lo_ok
    r1 = r3
ct_lo_ok:
    r0 = r2 + 96
    if (r1 <= r0) goto ct_hi_ok
    r1 = r0
ct_hi_ok:
    r0 = r2 + 8
    b[r4+r0] = r1
    r3 = r1 + 1
    r2 += 1
    if (r2 < 4) goto clamp_t_loop

    // chg_div: 0 -> default 12, clamp <= 100
    r0 = b[r4+12] (u)
    if (r0 != 0) goto chg_div_nz
    r0 = 12
chg_div_nz:
    r1 = 100
    if (r0 <= r1) goto chg_div_ok
    r0 = r1
chg_div_ok:
    b[r4+12] = r0

    // low_div: 0 -> default 6, clamp <= 100
    r0 = b[r4+13] (u)
    if (r0 != 0) goto low_div_nz
    r0 = 6
low_div_nz:
    if (r0 <= r1) goto low_div_ok
    r0 = r1
low_div_ok:
    b[r4+13] = r0

    // rgb_bright_p1: 0 -> legacy flags.b3 ? 101 : 51; clamp <= 101; sync flags.b3
    r0 = b[r4+14] (u)
    if (r0 != 0) goto rgb_nz
    r2 = b[r4+3] (u)
    r0 = 51
    if ((r2 & 8) == 0) goto rgb_clamp
    r0 = 101
    goto rgb_clamp
rgb_nz:
    r1 = 101
    if (r0 <= r1) goto rgb_clamp
    r0 = r1
rgb_clamp:
    b[r4+14] = r0
    r2 = b[r4+3] (u)
    r2 = r2 & 0x17          // clear bit 3 while preserving bits 0,1,2,4
    r1 = 101
    if (r0 != r1) goto rgb_sync_done
    r2 |= 8
rgb_sync_done:
    b[r4+3] = r2

    // rgb_scale_q8 = ((rgb_bright_p1 - 1) * 256 + 50) / 100
    r1 = r0 + -1
    r1 = r1 << 8
    r1 += 50
    r2 = 100
    r1 = r1 / r2 (u)
    h[r4+42] = r1

    // full_volt_off: 0 -> default 175 (4.15V), clamp [50..225] (3.90V..4.25V)
    r0 = b[r4+15] (u)
    if (r0 != 0) goto fv_nz
    r0 = 175
    goto fv_store
fv_nz:
    r1 = 50
    if (r0 >= r1) goto fv_lo_ok
    r0 = r1
fv_lo_ok:
    r1 = 225
    if (r0 <= r1) goto fv_store
    r0 = r1
fv_store:
    b[r4+15] = r0
    r1 = 1900
    r1 = r1 + r0
    h[r4+44] = r1
    r2 = 1665
    r1 = r1 - r2
    h[r4+46] = r1

    // recompute checksum, reset hysteresis runtime state, set inited=1
    r0 = r4
    call custom_calc_cksum
    h[r4+22] = r0
    r0 = 0
    b[r4+48] = r0
    b[r4+51] = r0
    r0 = 1
    b[r4+24] = r0
    {pc, r4} = [sp++]

// ----------------------------------------------------------------------------
// custom_set_defaults()
// ----------------------------------------------------------------------------
.global custom_set_defaults
custom_set_defaults:
    [--sp] = {rets, r4}
    r4 = 179840
    r0 = 0
    [r4+12] = r0
    [r4+16] = r0
    h[r4+20] = r0
    r0 = 1                  // flags: batt_led_en=1, rev=0, chg_bar_en=0, rgb_full=0, low_bar_en=0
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
// custom_load_from_vm() -> r0 = CUSTOM_RAM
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

    r0 = 45
    r1 = r4
    r2 = 24
    call syscfg_read

    r0 = h[r4+0] (u)
    r1 = 21555
    if (r0 != r1) goto vm_invalid
    r0 = b[r4+2] (u)
    if (r0 != 1) goto vm_invalid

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
// custom_ensure_init() -> r0 = CUSTOM_RAM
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
// HOOK 1b / 2 (code 0x007B90): Boot VM load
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
// HOOK 3 (code 0x01A762): Deferred Flash VM save under flash_lock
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
// HOOK 5a (code 0x01E91E): Dynamic wireless auto-sleep tick
// ----------------------------------------------------------------------------
.global hook_sleep_tick
hook_sleep_tick:
    [--sp] = {rets, r4}
    call custom_ensure_init
    r4 = r0
    r1 = [r4+28]
    r2 = 28352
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
// HOOK 5b (code 0x01E952): Dynamic wired RGB idle-off tick (32-bit counter)
// ----------------------------------------------------------------------------
.global hook_led_idle_tick
hook_led_idle_tick:
    [--sp] = {rets, r4}
    call custom_ensure_init
    r4 = r0
    r1 = [r4+32]
    if (r1 != 0) goto led_idle_enabled
    r0 = 0
    [r4+36] = r0
    r2 = 28352
    r3 = 696
    b[r2+r3] = r0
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
// HOOK 5c (code 0x01E718): Wired LED activity reset
// ----------------------------------------------------------------------------
.global hook_led_idle_reset
hook_led_idle_reset:
    r0 = 0
    h[r15+272] = r0
    r1 = 179840
    [r1+36] = r0
    rts

// ----------------------------------------------------------------------------
// HOOK 8 (code 0x0195E6): Global RGB linear 0..100% brightness scaler
// Input: r0 = packed 0x00RRGGBB; Output: r0 = scaled 0x00RRGGBB
// ----------------------------------------------------------------------------
.global hook_rgb_scale
hook_rgb_scale:
    r3 = 179840
    r1 = b[r3+24] (u)
    if (r1 == 1) goto rgb_use_q8
    r1 = 128
    goto rgb_scale_apply
rgb_use_q8:
    r1 = h[r3+42] (u)
rgb_scale_apply:
    r2 = r0.b0 (u)
    r2 *= r1
    r2 = r2 >> 8
    r2 = r2.b0 (u)
    r3 = uextra(r0, p:8, l:8)
    r3 *= r1
    r3 = r3 >> 8
    r3 = r3 << 8
    r3 = r3.l (u)
    r2 |= r3
    r0 = uextra(r0, p:16, l:8)
    r0 *= r1
    r0 = r0 >> 8
    r0 = r0 << 16
    r3 = 0xFF0000
    r0 &= r3
    r0 |= r2
    rts

// ----------------------------------------------------------------------------
// HOOK 9 (code 0x01A4C0): Dynamic full-charge ADC clamp percentage mapping
// Input: r2 = smoothed ADC (mV/2); Output: r0 = mapped pct (0..100)
// ----------------------------------------------------------------------------
.global hook_batt_pct_calc
hook_batt_pct_calc:
    [--sp] = {rets, r4}
    r4 = r0.l (u)
    call custom_ensure_init
    r1 = h[r0+44] (u)       // adc_full_val (1950..2125)
    if (r4 < r1) goto pct_below_max
    r4 = r1
pct_below_max:
    r2 = 1665
    if (r4 > r2) goto pct_above_min
    r4 = r2
pct_above_min:
    r4 = r4 - r2
    r4 = r4 * 0x64
    r1 = h[r0+46] (u)       // adc_span
    r0 = r4 / r1 (u)
    {pc, r4} = [sp++]

// ----------------------------------------------------------------------------
// HOOK 7 (code 0x019FB0): Stock charging lightbar percentage blink toggle
// ----------------------------------------------------------------------------
.global hook_chg_bar_check
hook_chg_bar_check:
    call custom_ensure_init
    r0 = b[r0+3] (u)
    if ((r0 & 4) == 0) goto chg_bar_disabled
    r0 = 712
    r0 = b[r15+r0] (u)
    goto chg_bar_stock_cont
chg_bar_disabled:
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
// HOOK 10 (code 0x01C54C): Stock low-battery top lightbar red-flash toggle
// Replaces `r0 = 820; r0 = b[r15+r0] (u)`.
// When low_bar_en (flags bit 4) == 0, clears phase h[g+374] and returns 0.
// ----------------------------------------------------------------------------
.global hook_low_batt_bar_check
hook_low_batt_bar_check:
    [--sp] = {rets, r4}
    call custom_ensure_init
    r1 = b[r0+3] (u)
    if ((r1 & 16) == 0) goto low_bar_suppress
    r0 = 820
    r0 = b[r15+r0] (u)
    {pc, r4} = [sp++]
low_bar_suppress:
    r0 = 0
    h[r15+374] = r0
    {pc, r4} = [sp++]

// ----------------------------------------------------------------------------
// HOOK 6 (code 0x019240): 4-LED Battery Percentage Gauge with ±2% Hysteresis
// & ~1.56s (48-tick) Debounce
// ----------------------------------------------------------------------------
.global hook_batt_led_gauge
hook_batt_led_gauge:
    [--sp] = {rets, r7-r4}
    call custom_ensure_init
    r4 = r0
    r0 = b[r4+3] (u)
    if ((r0 & 1) == 0) goto gauge_exit

    r0 = b[r15+51] (u)      // sleeping?
    if (r0 != 0) goto gauge_exit
    r1 = 844                // factory all-LED test?
    r0 = b[r15+r1] (u)
    if (r0 != 0) goto gauge_exit
    r1 = 660                // power-off / mode switch?
    r0 = b[r15+r1] (u)
    if (r0 != 0) goto gauge_exit
    r1 = 696                // wired RGB idle-off?
    r0 = b[r15+r1] (u)
    if (r0 != 0) goto gauge_exit

    // is_chg = (b[g+59] != 0 || b[g+84] == 2) ? 1 : 0
    r5 = b[r15+59] (u)
    if (r5 == 0) goto chk_state2
    r5 = 1
    goto chk_conn
chk_state2:
    r0 = b[r15+84] (u)
    if (r0 != 2) goto chk_conn
    r5 = 1
chk_conn:
    r1 = 1032
    r6 = b[r15+r1] (u)
    if (r6 != 0) goto usb_chk_done
    call is_wireless_conn
    r6 = r0
usb_chk_done:
    if (r6 != 0) goto conn_ok
    r0 = b[r15+10] (u)
    r1 = 776
    r1 = b[r15+r1] (u)
    r0 |= r1
    if (r0 == 0) goto chk_not_charging
    r0 = b[r15+152] (u)
    if (r0 == 0) goto gauge_exit
chk_not_charging:
    if (r5 == 0) goto gauge_exit
conn_ok:
    r0 = b[r15+94] (u)      // batt_pct
    if (r5 == 0) goto calc_raw_lvl
    r1 = 712
    r1 = b[r15+r1] (u)
    if (r1 == 0) goto calc_raw_lvl
    r6 = 4
    goto hyst_commit

calc_raw_lvl:
    r6 = 0
raw_lvl_loop:
    r1 = r6 + r5
    if (r1 < 4) goto raw_lvl_idx_ok
    r2 = 100
    goto raw_lvl_cmp
raw_lvl_idx_ok:
    r1 += 8
    r2 = b[r4+r1] (u)
raw_lvl_cmp:
    if (r0 < r2) goto raw_lvl_done
    r6 += 1
    if (r6 < 4) goto raw_lvl_loop

raw_lvl_done:
    // Hysteresis + 48-tick (~1.56s) debounce
    r1 = b[r4+48] (u)       // hyst_inited
    if (r1 == 0) goto hyst_commit
    r1 = b[r4+49] (u)       // hyst_chg
    if (r1 != r5) goto hyst_commit
    r7 = b[r4+50] (u)       // prev_lvl
    if (r6 == r7) goto hyst_hold_reset
    if (r6 > r7) goto hyst_check_up

    // Downward transition: require pct < threshold[prev_lvl - 1] - 2
    r2 = r7 + -1
    r1 = r2 + r5
    if (r1 < 4) goto hd_idx_ok
    r2 = 100
    goto hd_cmp
hd_idx_ok:
    r1 += 8
    r2 = b[r4+r1] (u)
hd_cmp:
    if (r2 <= 2) goto hd_no_sub
    r2 += -2
hd_no_sub:
    if (r0 >= r2) goto hyst_hold_reset
    goto hyst_debounce

hyst_check_up:
    // Upward transition: require pct >= threshold[prev_lvl] + 2
    r1 = r7 + r5
    if (r1 < 4) goto hu_idx_ok
    r2 = 100
    goto hu_cmp
hu_idx_ok:
    r1 += 8
    r2 = b[r4+r1] (u)
hu_cmp:
    r1 = 98
    if (r2 >= r1) goto hu_no_add
    r2 += 2
hu_no_add:
    if (r0 < r2) goto hyst_hold_reset

hyst_debounce:
    r1 = b[r4+51] (u)
    r1 += 1
    if (r1 >= 48) goto hyst_commit
    b[r4+51] = r1
    r6 = r7
    goto lvl_locked

hyst_hold_reset:
    r1 = 0
    b[r4+51] = r1
    r6 = r7
    goto lvl_locked

hyst_commit:
    r1 = 1
    b[r4+48] = r1
    b[r4+49] = r5
    b[r4+50] = r6
    r1 = 0
    b[r4+51] = r1

lvl_locked:
    // r6 = solid count (0..4), r7 = blink idx (-1 if none), r1 = blink divider
    r7 = -1
    r3 = 0
    if (r5 != 0) goto chg_blink_chk
    if (r6 != 0) goto build_mask
    r7 = 0
    r1 = b[r4+13] (u)       // low_div
    goto do_blink_tick
chg_blink_chk:
    if (r6 >= 4) goto build_mask
    r7 = r6
    r1 = b[r4+12] (u)       // chg_div
do_blink_tick:
    r1 = r1 << 2
    r2 = h[r4+26] (u)
    r2 += 1
    r3 = b[r4+40] (u)
    if (r2 < r1) goto blink_store
    r2 = 0
    r3 ^= 1
    b[r4+40] = r3
blink_store:
    h[r4+26] = r2

build_mask:
    // r5 = packed 4-byte LED bit positions:
    //   normal (right->left): 0x40200804 (1075841028)
    //   reversed (left->right): 0x04082040 (67641408)
    r5 = 1075841028
    r0 = b[r4+3] (u)
    if ((r0 & 2) == 0) goto dir_ok
    r5 = 67641408
dir_ok:
    r0 = 0
    r2 = 0
mask_loop:
    if (r2 < r6) goto mask_set_bit
    if (r2 != r7) goto mask_next
    if (r3 == 0) goto mask_next
mask_set_bit:
    r1 = r5.b0 (u)
    r0 |= r1
mask_next:
    r5 = r5 >> 8
    r2 += 1
    if (r2 < 4) goto mask_loop

    r1 = b[r15+187] (u)
    r1 = r1 & 0x93
    r1 |= r0
    b[r15+187] = r1

gauge_exit:
    r0 = 868
    r0 = b[r15+r0] (u)
    {pc, r7-r4} = [sp++]

// ----------------------------------------------------------------------------
// custom_hid_handle(r0 = cmd, r1 = g_ptr, r2 = tx_ptr)
// Handles 0x06F1 (GET) and 0x06F2 (SET: 1=apply+save, 2=preview, 3=reset).
// ----------------------------------------------------------------------------
.global custom_hid_handle
custom_hid_handle:
    [--sp] = {rets, r7-r4}
    r5 = r1                 // g_ptr
    r6 = r2                 // tx_ptr (g+2252)
    r7 = r0                 // cmd
    call custom_ensure_init
    r4 = r0                 // CUSTOM_RAM

    r0 = 1778               // 0x06F2 (SET)
    if (r7 != r0) goto build_reply

    r3 = r6 + 3856          // rx_payload = g + 3856
    r0 = b[r3+10] (u)
    if (r0 != 51) goto build_reply  // '3'
    r0 = b[r3+11] (u)
    if (r0 != 84) goto build_reply  // 'T'

    r7 = b[r3+0] (u)        // sub_op
    if (r7 != 3) goto chk_set_ops
    call custom_set_defaults
    goto mark_dirty_save

chk_set_ops:
    if (r7 == 1) goto parse_set_fields
    if (r7 != 2) goto build_reply

parse_set_fields:
    r0 = b[r3+1] (u)
    b[r4+3] = r0            // flags
    r0 = b[r3+2] (u)
    r1 = b[r3+3] (u)
    r1 = r1 << 8
    r0 |= r1
    h[r4+4] = r0            // sleep_min
    r0 = b[r3+4] (u)
    r1 = b[r3+5] (u)
    r1 = r1 << 8
    r0 |= r1
    h[r4+6] = r0            // led_idle_min
    r0 = b[r3+6] (u)
    b[r4+8] = r0            // t1
    r0 = b[r3+7] (u)
    b[r4+9] = r0            // t2
    r0 = b[r3+8] (u)
    b[r4+10] = r0           // t3
    r0 = b[r3+9] (u)
    b[r4+11] = r0           // t4

    r0 = b[r3+12] (u)
    if (r0 == 0) goto skip_chg_div
    b[r4+12] = r0
skip_chg_div:
    r0 = b[r3+13] (u)
    if (r0 == 0) goto skip_low_div
    b[r4+13] = r0
skip_low_div:
    r0 = b[r3+14] (u)
    if (r0 != 0) goto set_rgb_bright
    // Detect truncated packet (v1 client sends 0 after magic): fallback to flags.b3
    r1 = 3853
    r1 = b[r6+r1] (u)       // rx_len
    if (r1 >= 20) goto skip_rgb_bright
    r1 = b[r4+3] (u)
    r0 = 51
    if ((r1 & 8) == 0) goto set_rgb_bright
    r0 = 101
set_rgb_bright:
    b[r4+14] = r0
skip_rgb_bright:

    r0 = b[r3+15] (u)
    if (r0 == 0) goto skip_full_volt
    b[r4+15] = r0
skip_full_volt:
    call custom_clamp_and_recalc

    // If led_idle_min == 0, clear idle-off state immediately
    r0 = h[r4+6] (u)
    if (r0 != 0) goto chk_persist
    r1 = 696
    b[r6+r1] = r0
    [r4+36] = r0

chk_persist:
    if (r7 != 1) goto build_reply

mark_dirty_save:
    r0 = 1
    b[r4+25] = r0           // dirty = 1
    r0 = 45                 // deferred save countdown
    h[r6+308] = r0

build_reply:
    // Copy CUSTOM_RAM[0..11] -> tx[0..11]
    r0 = 0
copy_hdr_loop:
    r1 = b[r4+r0] (u)
    b[r5+r0] = r1
    r0 += 1
    if (r0 < 12) goto copy_hdr_loop

    r0 = b[r6+94] (u)
    b[r5+12] = r0           // batt_pct
    r0 = [r6+836]
    b[r5+13] = r0           // batt_adc_lo
    r1 = r0 >> 8
    b[r5+14] = r1           // batt_adc_hi

    // status_bits
    r2 = 0
    r0 = b[r6+59] (u)       // charging
    if (r0 == 0) goto sb_no_chg
    r2 |= 1
sb_no_chg:
    r1 = 712
    r0 = b[r6+r1] (u)       // full_charge
    if (r0 == 0) goto sb_no_full
    r2 |= 2
sb_no_full:
    r0 = b[r6+148] (u)      // usb_wired
    if (r0 == 0) goto sb_no_usb
    r2 |= 4
sb_no_usb:
    r0 = b[r6+10] (u)       // wireless_conn
    if (r0 == 0) goto sb_no_wl
    r2 |= 8
sb_no_wl:
    r1 = 696
    r0 = b[r6+r1] (u)       // led_idle_off
    if (r0 == 0) goto sb_no_idle
    r2 |= 16
sb_no_idle:
    r0 = b[r4+25] (u)       // dirty
    if (r0 == 0) goto sb_no_dirty
    r2 |= 32
sb_no_dirty:
    r0 = b[r6+84] (u)       // chg_bar_mode
    if (r0 != 2) goto sb_no_cbm
    r2 |= 64
sb_no_cbm:
    r1 = 820
    r0 = b[r6+r1] (u)       // stock low_batt_warn
    if (r0 == 0) goto sb_no_lbw
    r2 |= 128
sb_no_lbw:
    b[r5+15] = r2

    r0 = [r6+700]
    r0 = r0 >> 2
    b[r5+16] = r0
    r1 = r0 >> 8
    b[r5+17] = r1

    r0 = [r4+36]
    r0 = r0 >> 2
    b[r5+18] = r0
    r1 = r0 >> 8
    b[r5+19] = r1

    r0 = b[r6+187] (u)
    b[r5+20] = r0
    r0 = b[r4+12] (u)
    b[r5+21] = r0
    r0 = b[r4+13] (u)
    b[r5+22] = r0
    r0 = b[r4+14] (u)
    r0 += -1
    b[r5+23] = r0           // rgb_brightness (0..100)
    r0 = b[r4+15] (u)
    b[r5+24] = r0           // full_volt_off (50..225)
    r0 = b[r6+95] (u)
    b[r5+25] = r0           // stock_led_mode

    // fw_proto_ver / rgb_effect descriptor at +26
    r1 = 18432
    r0 = b[r1+0] (u)
    if (r0 != 1) goto proto_mode_other
    r0 = b[r1+2] (u)
    r0 = r0 & 0x1F
    r0 |= 128
    goto proto_store
proto_mode_other:
    r2 = b[r1+6] (u)
    r0 = r2 >> 5
    r0 = r0 & 0x7
    r2 = r2 & 0x10
    r0 |= r2
proto_store:
    b[r5+26] = r0
    {pc, r7-r4} = [sp++]

// ----------------------------------------------------------------------------
// HOOK 4 (code 0x0105AA): HID command trampoline
// ----------------------------------------------------------------------------
.global hook_hid_cmd
hook_hid_cmd:
    r1 = 1777               // 0x06F1
    if (r0 == r1) goto is_custom_cmd
    r1 = 1778               // 0x06F2
    if (r0 == r1) goto is_custom_cmd
    r0 = 4
    b[sp+9] = r0
    goto hid_unknown_cont

is_custom_cmd:
    r1 = sp + 12
    r2 = r5
    call custom_hid_handle
    r4 = 30                 // reply payload length = 30 bytes
    goto hid_send_reply
