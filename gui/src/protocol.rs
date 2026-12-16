//! GameSir T3 Pro (Tarantula Pro / G560159) Option B v3 custom HID protocol.
//!
//! Strictly matches the firmware (`build_t3pro_custom_b.py`) and Python reference
//! (`t3pro_control_gui.py`) byte-for-byte, with full backward compatibility for v1/v2 replies.

#[allow(dead_code)]
pub const GAMESIR_VID: u16 = 0x3537;
#[allow(dead_code)]
pub const DONGLE_PID: u16 = 0x103E;
#[allow(dead_code)]
pub const PREFERRED_USAGE_PAGE: u16 = 0xFFA0;
#[allow(dead_code)]
pub const MIN_VENDOR_USAGE_PAGE: u16 = 0xFF00;

pub const REPORT_ID_OUT: u8 = 0x07;
pub const REPORT_ID_IN: u8 = 0x06;

pub const CUSTOM_MAGIC: u16 = 0x5433;
pub const CUSTOM_VERSION: u8 = 1;

pub const CMD_HI: u8 = 0x06;
pub const CMD_GET: u8 = 0xF1;
pub const CMD_SET: u8 = 0xF2;

pub const SUB_OP_SAVE: u8 = 1;
pub const SUB_OP_PREVIEW: u8 = 2;
pub const SUB_OP_RESET: u8 = 3;

pub const FLAG_BATT_LED_EN: u8 = 0x01;
pub const FLAG_BATT_LED_REV: u8 = 0x02;
pub const FLAG_CHG_BAR_EN: u8 = 0x04;
pub const FLAG_RGB_FULL: u8 = 0x08;
pub const FLAG_LOW_BAR_EN: u8 = 0x10;
pub const FLAG_VALID_MASK: u8 =
    FLAG_BATT_LED_EN | FLAG_BATT_LED_REV | FLAG_CHG_BAR_EN | FLAG_RGB_FULL | FLAG_LOW_BAR_EN;

pub const STATUS_CHARGING: u8 = 0x01;
pub const STATUS_FULL: u8 = 0x02;
pub const STATUS_WIRED: u8 = 0x04;
pub const STATUS_WIRELESS_CONN: u8 = 0x08;
pub const STATUS_RGB_IDLE_OFF: u8 = 0x10;
pub const STATUS_DIRTY: u8 = 0x20;
pub const STATUS_CHG_STANDBY: u8 = 0x40;
pub const STATUS_LOW_BATT_WARN: u8 = 0x80;

/// 4 discrete indicator LED bitmasks in physical order (matches firmware & `t3pro_control_gui.py`).
pub const BLUE_LED_BITS: [u8; 4] = [0x04, 0x08, 0x20, 0x40];

/// ~0.097352 s per tick (`625.0 / 6420.0`).
pub const TICK_SEC: f64 = 625.0 / 6420.0;
pub const TICKS_PER_MIN: u32 = 616;

/// Each blink_div unit = 4 even-frame ticks (~32.45 ms * 4 ≈ 0.1298 s) per half-period.
/// Full blink cycle (ON + OFF) ≈ `div * 8 * 0.03245 s ≈ div * 0.2596 s`.
pub const BLINK_UNIT_CYCLE_SEC: f64 = 8.0 * 0.03245;
pub const MIN_BLINK_DIV: u8 = 1;
pub const MAX_BLINK_DIV: u8 = 100;
pub const DEFAULT_CHG_BLINK_DIV: u8 = 12;
pub const DEFAULT_LOW_BLINK_DIV: u8 = 6;

/// Global WS2812 RGB stepless brightness (`0..=100%`, stock default `50%`).
pub const DEFAULT_RGB_BRIGHTNESS: u8 = 50;

/// Dynamic software full-voltage clamp: `full_v_adc = FULL_V_BASE_ADC + full_v_off` (units `mV/2`).
/// `50..=225` => `1950..=2125` => `3.900 V .. 4.250 V`. Default `175` => `2075` => `4.150 V`.
pub const FULL_V_BASE_ADC: u16 = 1900;
pub const MIN_FULL_V_OFF: u8 = 50;
pub const MAX_FULL_V_OFF: u8 = 225;
pub const STOCK_FULL_V_OFF: u8 = 130; // 2030 -> 4.060 V
pub const DEFAULT_FULL_V_OFF: u8 = 175; // 2075 -> 4.150 V

pub const MAX_TIMEOUT_MIN: u16 = 600;

pub fn blink_cycle_sec(div: u8) -> f64 {
    (div.clamp(MIN_BLINK_DIV, MAX_BLINK_DIV) as f64) * BLINK_UNIT_CYCLE_SEC
}

pub fn full_v_off_to_mv(off: u8) -> u32 {
    let clamped = off.clamp(MIN_FULL_V_OFF, MAX_FULL_V_OFF) as u32;
    (FULL_V_BASE_ADC as u32 + clamped) * 2
}

pub fn full_v_off_to_volts(off: u8) -> f32 {
    (full_v_off_to_mv(off) as f32) / 1000.0
}

pub fn mv_to_full_v_off(mv: u32) -> u8 {
    let adc = (mv / 2).clamp(
        FULL_V_BASE_ADC as u32 + MIN_FULL_V_OFF as u32,
        FULL_V_BASE_ADC as u32 + MAX_FULL_V_OFF as u32,
    );
    (adc - FULL_V_BASE_ADC as u32) as u8
}

/// Host-OS battery snapshot read via Windows XInput (`XInputGetBatteryInformation`), if available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostOsBattery {
    pub slot: u8,
    pub battery_type: u8, // 1=Wired, 2=Alkaline, 3=NiMH, 0xFF=Unknown
    pub level: u8,        // 0=Empty, 1=Low, 2=Medium, 3=Full
}

impl HostOsBattery {
    pub fn approx_pct(&self) -> u8 {
        match self.level {
            0 => 10,
            1 => 35,
            2 => 70,
            _ => 100,
        }
    }

    pub fn level_label(&self, lang: crate::i18n::Lang) -> &'static str {
        match self.level {
            0 => lang.t("极低", "Critical"),
            1 => lang.t("偏低", "Low"),
            2 => lang.t("中等", "Medium"),
            _ => lang.t("满电", "Full"),
        }
    }

    pub fn type_label(&self, lang: crate::i18n::Lang) -> &'static str {
        match self.battery_type {
            1 => lang.t("有线", "Wired"),
            2 => lang.t("干电池", "Alkaline"),
            3 => lang.t("锂电/NiMH", "Li-ion/NiMH"),
            _ => lang.t("未知", "Unknown"),
        }
    }
}

/// Decoded firmware host-protocol battery report (sent by controller to PC/console host).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostProtoBattery {
    pub is_ds4_scale: bool,
    pub charging: bool,
    pub level: u8,     // DS4: 0..=11 (11=full); XInput/Switch: 0..=4 bars
    pub max_level: u8, // DS4: 10; XInput/Switch: 4
    pub approx_pct: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomState {
    pub magic: u16,
    pub version: u8,
    pub flags: u8,
    pub sleep_min: u16,
    pub led_idle_min: u16,
    pub pct_t1: u8,
    pub pct_t2: u8,
    pub pct_t3: u8,
    pub pct_t4: u8,
    pub batt_pct: u8,
    pub batt_adc: u16,
    pub status_bits: u8,
    pub sleep_ticks_div4: u16,
    pub led_ticks_div4: u16,
    pub led_mask: u8,
    pub chg_blink_div: u8,
    pub low_blink_div: u8,
    /// Global WS2812 RGB brightness (`0..=100%`).
    pub rgb_brightness: u8,
    /// Dynamic full-voltage clamp offset (`50..=225`, `full_v_adc = 1900 + off`).
    pub full_v_off: u8,
    /// Stock GameSir `0x0A01` host-reported battery (`b[g+95]`: `0..=100` discharging, `255` charging).
    pub host_vendor_pct: Option<u8>,
    /// Packed firmware `state2` host-protocol battery byte (`rx[30]`).
    pub host_proto_batt: Option<u8>,
    /// Detected Option B firmware reply tier (`1`=24B v1, `2`=26B v2, `3`=30B v3).
    pub fw_proto_ver: u8,
}

impl Default for CustomState {
    fn default() -> Self {
        Self {
            magic: CUSTOM_MAGIC,
            version: CUSTOM_VERSION,
            flags: FLAG_BATT_LED_EN,
            sleep_min: 30,
            led_idle_min: 10,
            pct_t1: 10,
            pct_t2: 25,
            pct_t3: 50,
            pct_t4: 75,
            batt_pct: 0,
            batt_adc: 0,
            status_bits: 0,
            sleep_ticks_div4: 0,
            led_ticks_div4: 0,
            led_mask: 0,
            chg_blink_div: DEFAULT_CHG_BLINK_DIV,
            low_blink_div: DEFAULT_LOW_BLINK_DIV,
            rgb_brightness: DEFAULT_RGB_BRIGHTNESS,
            full_v_off: DEFAULT_FULL_V_OFF,
            host_vendor_pct: None,
            host_proto_batt: None,
            fw_proto_ver: 3,
        }
    }
}

impl CustomState {
    pub fn batt_mv(&self) -> u32 {
        (self.batt_adc as u32) * 2
    }

    pub fn batt_volts(&self) -> f32 {
        (self.batt_mv() as f32) / 1000.0
    }

    #[allow(dead_code)]
    pub fn full_v_mv(&self) -> u32 {
        full_v_off_to_mv(self.full_v_off)
    }

    pub fn full_volts(&self) -> f32 {
        full_v_off_to_volts(self.full_v_off)
    }

    pub fn batt_led_en(&self) -> bool {
        (self.flags & FLAG_BATT_LED_EN) != 0
    }

    pub fn batt_led_rev(&self) -> bool {
        (self.flags & FLAG_BATT_LED_REV) != 0
    }

    pub fn chg_bar_en(&self) -> bool {
        (self.flags & FLAG_CHG_BAR_EN) != 0
    }

    pub fn low_bar_en(&self) -> bool {
        (self.flags & FLAG_LOW_BAR_EN) != 0
    }

    #[allow(dead_code)]
    pub fn rgb_full(&self) -> bool {
        self.rgb_brightness >= 100 || (self.flags & FLAG_RGB_FULL) != 0
    }

    pub fn charging(&self) -> bool {
        (self.status_bits & STATUS_CHARGING) != 0
    }

    pub fn full(&self) -> bool {
        (self.status_bits & STATUS_FULL) != 0
    }

    pub fn wired(&self) -> bool {
        (self.status_bits & STATUS_WIRED) != 0
    }

    pub fn wireless_conn(&self) -> bool {
        (self.status_bits & STATUS_WIRELESS_CONN) != 0
    }

    pub fn rgb_idle_off(&self) -> bool {
        (self.status_bits & STATUS_RGB_IDLE_OFF) != 0
    }

    pub fn dirty(&self) -> bool {
        (self.status_bits & STATUS_DIRTY) != 0
    }

    pub fn chg_standby(&self) -> bool {
        (self.status_bits & STATUS_CHG_STANDBY) != 0
    }

    pub fn low_batt_warn(&self) -> bool {
        (self.status_bits & STATUS_LOW_BATT_WARN) != 0
    }

    pub fn host_proto(&self) -> Option<HostProtoBattery> {
        let raw = self.host_proto_batt?;
        let is_ds4 = (raw & 0x80) != 0;
        let charging = (raw & 0x10) != 0;
        if is_ds4 {
            let level = (raw & 0x0F).min(11);
            let approx_pct = if level >= 10 { 100 } else { level * 10 };
            Some(HostProtoBattery {
                is_ds4_scale: true,
                charging,
                level,
                max_level: 10,
                approx_pct,
            })
        } else {
            let bars = (raw & 0x07).min(4);
            let approx_pct = bars * 25;
            Some(HostProtoBattery {
                is_ds4_scale: false,
                charging,
                level: bars,
                max_level: 4,
                approx_pct,
            })
        }
    }

    pub fn sleep_remaining_and_total_sec(&self) -> (f64, f64) {
        let total = (self.sleep_min as f64) * (TICKS_PER_MIN as f64) * TICK_SEC;
        let elapsed = ((self.sleep_ticks_div4 as f64) * 4.0) * TICK_SEC;
        ((total - elapsed).max(0.0), total)
    }

    pub fn led_idle_remaining_and_total_sec(&self) -> (f64, f64) {
        let total = (self.led_idle_min as f64) * (TICKS_PER_MIN as f64) * TICK_SEC;
        let elapsed = ((self.led_ticks_div4 as f64) * 4.0) * TICK_SEC;
        ((total - elapsed).max(0.0), total)
    }
}

/// Enforce monotonic threshold bounds matching `_collect_form` in `t3pro_control_gui.py`.
pub fn clamp_thresholds_monotonic(t1: u8, t2: u8, t3: u8, t4: u8) -> (u8, u8, u8, u8) {
    let t1 = t1.clamp(1, 96);
    let t2 = t2.clamp(t1 + 1, 97);
    let t3 = t3.clamp(t2 + 1, 98);
    let t4 = t4.clamp(t3 + 1, 99);
    (t1, t2, t3, t4)
}

/// Build 32+ byte Report ID `0x07` GET packet (`0x06F1`).
pub fn build_get_packet(out_len: usize) -> Vec<u8> {
    let mut pkt = vec![0u8; out_len.max(32)];
    pkt[0] = REPORT_ID_OUT;
    pkt[1] = 0x04;
    pkt[2] = CMD_HI;
    pkt[3] = CMD_GET;
    pkt
}

/// Build 32+ byte Report ID `0x07` SET packet (`0x06F2`, Option B v3).
///
/// Layout:
/// - `[0]`: `0x07` (Report ID)
/// - `[1]`: `20` (4 header bytes + 16 payload bytes)
/// - `[2]`: `0x06` (`CMD_HI`)
/// - `[3]`: `0xF2` (`CMD_SET`)
/// - `[4]`: `sub_op` (`1`=save, `2`=preview, `3`=reset)
/// - `[5]`: `flags` (bit3 synced to `rgb_brightness == 100`)
/// - `[6..8]`: `sleep_min.clamp(0, 600)` (LE u16)
/// - `[8..10]`: `led_idle_min.clamp(0, 600)` (LE u16)
/// - `[10..14]`: `t1..t4`
/// - `[14..16]`: `0x5433` (`CUSTOM_MAGIC`, LE u16 -> `[0x33, 0x54]`)
/// - `[16]`: `chg_blink_div.clamp(1, 100)`
/// - `[17]`: `low_blink_div.clamp(1, 100)`
/// - `[18]`: `rgb_bright_enc = rgb_brightness.min(100) + 1` (`1..=101`)
/// - `[19]`: `full_v_off.clamp(50, 225)` (`1950..=2125` -> `3.900V..4.250V`)
#[allow(clippy::too_many_arguments)]
pub fn build_set_packet(
    sub_op: u8,
    flags: u8,
    sleep_min: u16,
    led_idle_min: u16,
    t1: u8,
    t2: u8,
    t3: u8,
    t4: u8,
    chg_blink_div: u8,
    low_blink_div: u8,
    rgb_brightness: u8,
    full_v_off: u8,
    out_len: usize,
) -> Vec<u8> {
    let mut pkt = vec![0u8; out_len.max(32)];
    let rgb_pct = rgb_brightness.min(100);
    let mut clean_flags = flags & (FLAG_VALID_MASK & !FLAG_RGB_FULL);
    if rgb_pct >= 100 {
        clean_flags |= FLAG_RGB_FULL;
    }

    pkt[0] = REPORT_ID_OUT;
    pkt[1] = 20;
    pkt[2] = CMD_HI;
    pkt[3] = CMD_SET;

    pkt[4] = sub_op;
    pkt[5] = clean_flags;
    pkt[6..8].copy_from_slice(&sleep_min.min(MAX_TIMEOUT_MIN).to_le_bytes());
    pkt[8..10].copy_from_slice(&led_idle_min.min(MAX_TIMEOUT_MIN).to_le_bytes());
    pkt[10] = t1.clamp(1, 96);
    pkt[11] = t2.clamp(2, 97);
    pkt[12] = t3.clamp(3, 98);
    pkt[13] = t4.clamp(4, 99);
    pkt[14..16].copy_from_slice(&CUSTOM_MAGIC.to_le_bytes());
    pkt[16] = chg_blink_div.clamp(MIN_BLINK_DIV, MAX_BLINK_DIV);
    pkt[17] = low_blink_div.clamp(MIN_BLINK_DIV, MAX_BLINK_DIV);
    pkt[18] = rgb_pct + 1;
    pkt[19] = full_v_off.clamp(MIN_FULL_V_OFF, MAX_FULL_V_OFF);

    pkt
}

/// Returns true for idle zero packets (`06 00 00 00 ...`) that must be skipped during HID polling.
pub fn is_idle_zero_packet(rx: &[u8]) -> bool {
    rx.len() >= 4 && rx[0] == REPORT_ID_IN && rx[1] == 0 && rx[2] == 0 && rx[3] == 0
}

/// Returns true for stock firmware's unknown-command reply (`06 04 00 00 ...`).
pub fn is_stock_unknown_reply(rx: &[u8]) -> bool {
    rx.len() >= 4 && rx[0] == REPORT_ID_IN && rx[1] == 4 && rx[2] == 0 && rx[3] == 0
}

/// Parse 64-byte Report ID `0x06` reply from `0x06F1` or `0x06F2` (supports v1 24B, v2 26B, v3 30B).
pub fn parse_reply_packet(data: &[u8], expect_cmd_lo: u8) -> Option<CustomState> {
    if data.len() < 25 {
        return None;
    }
    if data[0] != REPORT_ID_IN || data[2] != CMD_HI || data[3] != expect_cmd_lo {
        return None;
    }

    let magic = u16::from_le_bytes([data[4], data[5]]);
    let version = data[6];
    if magic != CUSTOM_MAGIC || version != CUSTOM_VERSION {
        return None;
    }

    let flags = data[7];
    let sleep_min = u16::from_le_bytes([data[8], data[9]]);
    let led_idle_min = u16::from_le_bytes([data[10], data[11]]);
    let pct_t1 = data[12];
    let pct_t2 = data[13];
    let pct_t3 = data[14];
    let pct_t4 = data[15];
    let batt_pct = data[16];
    let batt_adc = u16::from_le_bytes([data[17], data[18]]);
    let status_bits = data[19];
    let sleep_ticks_div4 = u16::from_le_bytes([data[20], data[21]]);
    let led_ticks_div4 = u16::from_le_bytes([data[22], data[23]]);
    let led_mask = data[24];

    let (chg_blink_div, low_blink_div, fw_proto_ver) = if data[1] >= 30 && data.len() >= 31 {
        let chg = if data[25] == 0 { DEFAULT_CHG_BLINK_DIV } else { data[25] };
        let low = if data[26] == 0 { DEFAULT_LOW_BLINK_DIV } else { data[26] };
        (chg, low, 3u8)
    } else if data[1] >= 26 && data.len() >= 27 {
        let chg = if data[25] == 0 { DEFAULT_CHG_BLINK_DIV } else { data[25] };
        let low = if data[26] == 0 { DEFAULT_LOW_BLINK_DIV } else { data[26] };
        (chg, low, 2u8)
    } else {
        (4, 2, 1u8)
    };

    let (rgb_brightness, full_v_off, host_vendor_pct, host_proto_batt) = if fw_proto_ver >= 3 {
        let br = data[27].min(100);
        let fv = if data[28] == 0 {
            DEFAULT_FULL_V_OFF
        } else {
            data[28].clamp(MIN_FULL_V_OFF, MAX_FULL_V_OFF)
        };
        (br, fv, Some(data[29]), Some(data[30]))
    } else {
        let br = if (flags & FLAG_RGB_FULL) != 0 { 100 } else { 50 };
        (br, STOCK_FULL_V_OFF, None, None)
    };

    Some(CustomState {
        magic,
        version,
        flags,
        sleep_min,
        led_idle_min,
        pct_t1,
        pct_t2,
        pct_t3,
        pct_t4,
        batt_pct,
        batt_adc,
        status_bits,
        sleep_ticks_div4,
        led_ticks_div4,
        led_mask,
        chg_blink_div,
        low_blink_div,
        rgb_brightness,
        full_v_off,
        host_vendor_pct,
        host_proto_batt,
        fw_proto_ver,
    })
}

pub fn format_mmss(seconds: f64) -> String {
    let s = seconds.round().max(0.0) as u64;
    let m = s / 60;
    let sec = s % 60;
    let h = m / 60;
    let m_rem = m % 60;
    if h > 0 {
        format!("{h}:{m_rem:02}:{sec:02}")
    } else {
        format!("{m_rem:02}:{sec:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_packet_exact_bytes() {
        let gp = build_get_packet(32);
        assert_eq!(gp.len(), 32);
        assert_eq!(&gp[0..4], &[0x07, 0x04, 0x06, 0xF1]);
        assert!(gp[4..].iter().all(|&b| b == 0));
        assert_eq!(build_get_packet(16).len(), 32);
        assert_eq!(build_get_packet(64).len(), 64);
    }

    #[test]
    fn test_set_packet_v3_exact_bytes() {
        let sp = build_set_packet(1, 0x05, 45, 0, 12, 30, 55, 80, 16, 8, 75, 175, 32);
        assert_eq!(sp.len(), 32);
        assert_eq!(
            &sp[0..20],
            &[
                0x07, 20, 0x06, 0xF2, // Header
                1,    // sub_op
                0x05, // flags (rgb_brightness=75 -> bit3 clear)
                45, 0, // sleep_min = 45 (LE)
                0, 0,  // led_idle_min = 0 (LE)
                12, 30, 55, 80, // t1..t4
                0x33, 0x54, // magic = 0x5433 (LE)
                16, 8,  // chg_blink_div, low_blink_div
                76,     // rgb_bright_enc = 75 + 1
                175,    // full_v_off = 175 -> 2075 (4.150V)
            ]
        );
        assert!(sp[20..].iter().all(|&b| b == 0));

        // 100% brightness sets legacy bit3 without disturbing bit4 (FLAG_LOW_BAR_EN)
        let sp_full = build_set_packet(
            2,
            FLAG_BATT_LED_EN | FLAG_LOW_BAR_EN,
            30,
            10,
            10,
            25,
            50,
            75,
            12,
            6,
            100,
            130,
            32,
        );
        assert_eq!(sp_full[5], FLAG_BATT_LED_EN | FLAG_RGB_FULL | FLAG_LOW_BAR_EN);
        assert_eq!(sp_full[18], 101);
        assert_eq!(sp_full[19], 130);
    }

    #[test]
    fn test_set_packet_clamping() {
        let sp = build_set_packet(2, 0xFF, 9999, 601, 0, 0, 255, 255, 0, 255, 250, 10, 32);
        assert_eq!(sp[4], 2);
        assert_eq!(sp[5], FLAG_VALID_MASK); // 0x1F: b0..b4 valid, clamped 100% sets bit3
        assert_eq!(u16::from_le_bytes([sp[6], sp[7]]), 600);
        assert_eq!(u16::from_le_bytes([sp[8], sp[9]]), 600);
        assert_eq!(sp[10], 1);
        assert_eq!(sp[11], 2);
        assert_eq!(sp[12], 98);
        assert_eq!(sp[13], 99);
        assert_eq!(sp[16], MIN_BLINK_DIV);
        assert_eq!(sp[17], MAX_BLINK_DIV);
        assert_eq!(sp[18], 101); // 100% + 1
        assert_eq!(sp[19], MIN_FULL_V_OFF);

        assert_eq!(full_v_off_to_mv(130), 4060);
        assert_eq!(full_v_off_to_mv(175), 4150);
        assert_eq!(mv_to_full_v_off(4150), 175);
        assert_eq!(clamp_thresholds_monotonic(50, 40, 30, 20), (50, 51, 52, 53));
    }

    #[test]
    fn test_parse_reply_v3_and_backward_compat() {
        let mut rx = vec![0u8; 64];
        rx[0] = 0x06;
        rx[1] = 30;
        rx[2] = 0x06;
        rx[3] = 0xF1;
        rx[4..6].copy_from_slice(&0x5433u16.to_le_bytes());
        rx[6] = 1;
        rx[7] = FLAG_BATT_LED_EN | FLAG_LOW_BAR_EN;
        rx[8..10].copy_from_slice(&30u16.to_le_bytes());
        rx[10..12].copy_from_slice(&10u16.to_le_bytes());
        rx[12..16].copy_from_slice(&[10, 25, 50, 75]);
        rx[16] = 89;
        rx[17..19].copy_from_slice(&2030u16.to_le_bytes()); // 4060 mV
        rx[19] = STATUS_CHARGING | STATUS_WIRELESS_CONN | STATUS_LOW_BATT_WARN;
        rx[20..22].copy_from_slice(&150u16.to_le_bytes());
        rx[22..24].copy_from_slice(&0u16.to_le_bytes());
        rx[24] = 0x6C;
        rx[25] = 12;
        rx[26] = 6;
        rx[27] = 35; // rgb_brightness = 35%
        rx[28] = 175; // full_v_off = 175 -> 4.150 V
        rx[29] = 255; // host_vendor_pct = 255 (charging)
        rx[30] = 0x14; // XInput/Switch: charging=true, 4/4 bars

        let st = parse_reply_packet(&rx, CMD_GET).expect("valid v3 reply must parse");
        assert_eq!(st.fw_proto_ver, 3);
        assert!(st.low_bar_en());
        assert!(st.low_batt_warn());
        assert_eq!(st.rgb_brightness, 35);
        assert_eq!(st.full_v_off, 175);
        assert_eq!(st.full_v_mv(), 4150);
        assert_eq!(st.host_vendor_pct, Some(255));
        let hp = st.host_proto().expect("host proto decoded");
        assert!(!hp.is_ds4_scale);
        assert!(hp.charging);
        assert_eq!(hp.level, 4);
        assert_eq!(hp.approx_pct, 100);

        // DS4 scale decoding
        let mut ds4_rx = rx.clone();
        ds4_rx[30] = 0x80 | 0x10 | 9; // DS4 charging, 9/10
        let ds4_st = parse_reply_packet(&ds4_rx, CMD_GET).unwrap();
        let dp = ds4_st.host_proto().unwrap();
        assert!(dp.is_ds4_scale && dp.charging && dp.level == 9 && dp.approx_pct == 90);

        // v2 (26B) backward compatibility
        let mut v2_rx = rx.clone();
        v2_rx[1] = 26;
        v2_rx[7] = FLAG_BATT_LED_EN | FLAG_RGB_FULL;
        let v2_st = parse_reply_packet(&v2_rx, CMD_GET).unwrap();
        assert_eq!(v2_st.fw_proto_ver, 2);
        assert_eq!(v2_st.rgb_brightness, 100);
        assert_eq!(v2_st.full_v_off, STOCK_FULL_V_OFF);
        assert_eq!(v2_st.host_vendor_pct, None);

        // v1 (24B) backward compatibility
        let mut v1_rx = rx.clone();
        v1_rx[1] = 24;
        let v1_st = parse_reply_packet(&v1_rx, CMD_GET).unwrap();
        assert_eq!(v1_st.fw_proto_ver, 1);
        assert_eq!(v1_st.chg_blink_div, 4);
        assert_eq!(v1_st.low_blink_div, 2);
        assert_eq!(v1_st.rgb_brightness, 50);
    }

    #[test]
    fn test_stock_and_idle_packet_classification() {
        let mut stock_rx = vec![0u8; 64];
        stock_rx[0] = 0x06;
        stock_rx[1] = 0x04;
        assert!(is_stock_unknown_reply(&stock_rx));
        assert!(!is_idle_zero_packet(&stock_rx));

        let mut idle_rx = vec![0u8; 64];
        idle_rx[0] = 0x06;
        assert!(is_idle_zero_packet(&idle_rx));
        assert!(!is_stock_unknown_reply(&idle_rx));
    }
}
