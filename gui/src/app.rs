//! PadTune v4.6 — Bilingual (EN/ZH) responsive dark/light egui control tool
//! for GameSir T3 Pro / Tarantula Pro custom firmware.

use std::collections::VecDeque;
use std::sync::atomic::AtomicU8;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Button, Color32, CornerRadius, DragValue, FontFamily, FontId, Frame, Key, Label,
    Layout, Margin, Pos2, Rect, RichText, ScrollArea, Sense, Slider, Stroke, TextStyle, Ui, Vec2,
};

use crate::hid::ConnectedDevice;
use crate::i18n::{self, Lang};
use crate::protocol::{
    blink_cycle_sec, clamp_thresholds_monotonic, format_mmss, full_v_off_to_mv,
    full_v_off_to_volts, mv_to_full_v_off, CustomState, HostOsBattery, BLUE_LED_BITS,
    DEFAULT_CHG_BLINK_DIV, DEFAULT_FULL_V_OFF, DEFAULT_LOW_BLINK_DIV, DEFAULT_RGB_BRIGHTNESS,
    FLAG_BATT_LED_EN, FLAG_BATT_LED_REV, FLAG_CHG_BAR_EN, FLAG_LOW_BAR_EN, FLAG_RGB_FULL,
    FLAG_VALID_MASK, MAX_BLINK_DIV, MAX_FULL_V_OFF, MIN_BLINK_DIV, MIN_FULL_V_OFF,
};
use crate::tray::TrayHandle;
use crate::worker::{HidWorkerHandle, WorkerCmd, WorkerEvent};

const MAX_LOG_ENTRIES: usize = 300;
const DEFAULT_LED_COLOR: Color32 = Color32::from_rgb(245, 248, 255);
const ZOOM_STEPS: [f32; 6] = [0.85, 0.90, 1.00, 1.10, 1.20, 1.30];

const CARD_MARGIN_X: i8 = 14;
const CARD_MARGIN_Y: i8 = 12;
const SUBCARD_MARGIN_X: i8 = 11;
const SUBCARD_MARGIN_Y: i8 = 9;
const SCROLLBAR_RESERVE: f32 = 14.0;
const TWO_COL_MIN_WIDTH: f32 = 860.0;
const SINGLE_COL_MAX_WIDTH: f32 = 820.0;
const TWO_COL_MAX_WIDTH: f32 = 1180.0;

const LIVE_PREVIEW_DEBOUNCE: Duration = Duration::from_millis(160);
const RESET_CONFIRM_TIMEOUT: Duration = Duration::from_secs(4);

const LED_COLOR_PRESETS: [(&str, &str, Color32); 5] = [
    ("白", "White", Color32::from_rgb(245, 248, 255)),
    ("蓝", "Blue", Color32::from_rgb(59, 130, 246)),
    ("绿", "Green", Color32::from_rgb(52, 211, 153)),
    ("橙", "Amber", Color32::from_rgb(251, 191, 36)),
    ("青", "Cyan", Color32::from_rgb(56, 189, 248)),
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct FormConfig {
    sleep_min: u16,
    sleep_never: bool,
    led_idle_min: u16,
    led_never: bool,
    batt_led_en: bool,
    batt_led_rev: bool,
    t1: u8,
    t2: u8,
    t3: u8,
    t4: u8,
    chg_blink_div: u8,
    low_blink_div: u8,
    chg_bar_en: bool,
    low_bar_en: bool,
    rgb_brightness: u8,
    full_v_off: u8,
}

impl Default for FormConfig {
    fn default() -> Self {
        Self {
            sleep_min: 30,
            sleep_never: false,
            led_idle_min: 10,
            led_never: false,
            batt_led_en: true,
            batt_led_rev: false,
            t1: 10,
            t2: 25,
            t3: 50,
            t4: 75,
            chg_blink_div: DEFAULT_CHG_BLINK_DIV,
            low_blink_div: DEFAULT_LOW_BLINK_DIV,
            chg_bar_en: false,
            low_bar_en: false,
            rgb_brightness: DEFAULT_RGB_BRIGHTNESS,
            full_v_off: DEFAULT_FULL_V_OFF,
        }
    }
}

impl FormConfig {
    fn from_state(st: &CustomState) -> Self {
        Self {
            sleep_min: if st.sleep_min == 0 {
                30
            } else {
                st.sleep_min.clamp(1, 600)
            },
            sleep_never: st.sleep_min == 0,
            led_idle_min: if st.led_idle_min == 0 {
                10
            } else {
                st.led_idle_min.clamp(1, 600)
            },
            led_never: st.led_idle_min == 0,
            batt_led_en: st.batt_led_en(),
            batt_led_rev: st.batt_led_rev(),
            t1: st.pct_t1.clamp(1, 96),
            t2: st.pct_t2.clamp(2, 97),
            t3: st.pct_t3.clamp(3, 98),
            t4: st.pct_t4.clamp(4, 99),
            chg_blink_div: st.chg_blink_div.clamp(MIN_BLINK_DIV, MAX_BLINK_DIV),
            low_blink_div: st.low_blink_div.clamp(MIN_BLINK_DIV, MAX_BLINK_DIV),
            chg_bar_en: st.chg_bar_en(),
            low_bar_en: st.low_bar_en(),
            rgb_brightness: st.rgb_brightness.min(100),
            full_v_off: st.full_v_off.clamp(MIN_FULL_V_OFF, MAX_FULL_V_OFF),
        }
    }

    fn effective_flags(&self) -> u8 {
        let mut flags = 0u8;
        if self.batt_led_en {
            flags |= FLAG_BATT_LED_EN;
        }
        if self.batt_led_rev {
            flags |= FLAG_BATT_LED_REV;
        }
        if self.chg_bar_en {
            flags |= FLAG_CHG_BAR_EN;
        }
        if self.rgb_brightness >= 100 {
            flags |= FLAG_RGB_FULL;
        }
        if self.low_bar_en {
            flags |= FLAG_LOW_BAR_EN;
        }
        flags
    }

    fn effective_sleep_min(&self) -> u16 {
        if self.sleep_never {
            0
        } else {
            self.sleep_min.clamp(1, 600)
        }
    }

    fn effective_led_idle_min(&self) -> u16 {
        if self.led_never {
            0
        } else {
            self.led_idle_min.clamp(1, 600)
        }
    }

    fn matches_state(&self, st: &CustomState) -> bool {
        let (t1, t2, t3, t4) = clamp_thresholds_monotonic(self.t1, self.t2, self.t3, self.t4);
        self.effective_flags() == (st.flags & FLAG_VALID_MASK)
            && self.effective_sleep_min() == st.sleep_min
            && self.effective_led_idle_min() == st.led_idle_min
            && t1 == st.pct_t1
            && t2 == st.pct_t2
            && t3 == st.pct_t3
            && t4 == st.pct_t4
            && self.chg_blink_div.clamp(MIN_BLINK_DIV, MAX_BLINK_DIV) == st.chg_blink_div
            && self.low_blink_div.clamp(MIN_BLINK_DIV, MAX_BLINK_DIV) == st.low_blink_div
            && self.rgb_brightness.min(100) == st.rgb_brightness
            && self.full_v_off.clamp(MIN_FULL_V_OFF, MAX_FULL_V_OFF) == st.full_v_off
    }
}

struct Palette {
    panel_bg: Color32,
    header_bg: Color32,
    card_bg: Color32,
    subcard_bg: Color32,
    card_stroke: Color32,
    subtle_stroke: Color32,
    text_primary: Color32,
    text_secondary: Color32,
    text_muted: Color32,
    accent: Color32,
    accent_text: Color32,
    violet: Color32,
    indigo: Color32,
    success: Color32,
    info: Color32,
    warn: Color32,
    danger: Color32,
    led_tray_bg: Color32,
    led_tray_stroke: Color32,
    led_off_fill: Color32,
    led_off_stroke: Color32,
    badge_bg_alpha: u8,
}

impl Palette {
    fn for_theme(dark: bool) -> Self {
        if dark {
            Self {
                panel_bg: Color32::from_rgb(13, 18, 28),
                header_bg: Color32::from_rgb(19, 25, 38),
                card_bg: Color32::from_rgb(22, 29, 43),
                subcard_bg: Color32::from_rgb(16, 22, 33),
                card_stroke: Color32::from_rgb(42, 53, 74),
                subtle_stroke: Color32::from_rgb(34, 44, 62),
                text_primary: Color32::from_rgb(238, 243, 251),
                text_secondary: Color32::from_rgb(194, 206, 224),
                text_muted: Color32::from_rgb(140, 156, 180),
                accent: Color32::from_rgb(59, 130, 246),
                accent_text: Color32::WHITE,
                violet: Color32::from_rgb(167, 139, 250),
                indigo: Color32::from_rgb(129, 140, 248),
                success: Color32::from_rgb(52, 211, 153),
                info: Color32::from_rgb(56, 189, 248),
                warn: Color32::from_rgb(251, 191, 36),
                danger: Color32::from_rgb(248, 113, 113),
                led_tray_bg: Color32::from_rgb(10, 14, 22),
                led_tray_stroke: Color32::from_rgb(52, 66, 90),
                led_off_fill: Color32::from_rgb(36, 45, 62),
                led_off_stroke: Color32::from_rgb(68, 82, 106),
                badge_bg_alpha: 36,
            }
        } else {
            Self {
                panel_bg: Color32::from_rgb(241, 245, 251),
                header_bg: Color32::from_rgb(255, 255, 255),
                card_bg: Color32::from_rgb(255, 255, 255),
                subcard_bg: Color32::from_rgb(247, 249, 253),
                card_stroke: Color32::from_rgb(218, 226, 238),
                subtle_stroke: Color32::from_rgb(230, 236, 245),
                text_primary: Color32::from_rgb(15, 23, 42),
                text_secondary: Color32::from_rgb(51, 65, 85),
                text_muted: Color32::from_rgb(100, 116, 139),
                accent: Color32::from_rgb(37, 99, 235),
                accent_text: Color32::WHITE,
                violet: Color32::from_rgb(124, 58, 237),
                indigo: Color32::from_rgb(79, 70, 229),
                success: Color32::from_rgb(21, 128, 61),
                info: Color32::from_rgb(2, 132, 199),
                warn: Color32::from_rgb(180, 83, 9),
                danger: Color32::from_rgb(220, 38, 38),
                led_tray_bg: Color32::from_rgb(28, 36, 50),
                led_tray_stroke: Color32::from_rgb(71, 85, 105),
                led_off_fill: Color32::from_rgb(62, 72, 92),
                led_off_stroke: Color32::from_rgb(94, 108, 130),
                badge_bg_alpha: 26,
            }
        }
    }
}

pub struct T3ProApp {
    lang: Lang,
    lang_atomic: Arc<AtomicU8>,
    worker: HidWorkerHandle,
    _tray: TrayHandle,
    dark_mode: bool,
    led_color: Color32,
    /// Optional user toggle: debounced auto memory-preview while editing (off by default).
    live_preview_enabled: bool,
    /// User-selectable UI zoom factor (1.0 = 100%).
    ui_zoom: f32,
    applied_zoom: f32,
    connected: bool,
    busy: bool,
    status_label: String,
    device: Option<ConnectedDevice>,
    last_state: Option<CustomState>,
    host_os_batt: Option<HostOsBattery>,
    form: FormConfig,
    /// Snapshot used to detect user edits for optional debounced live preview.
    last_live_preview_form: FormConfig,
    live_preview_due: Option<Instant>,
    /// True after a memory-only preview (reminds user changes are not yet persisted to Flash).
    memory_preview_unflashed: bool,
    /// Two-step safety confirmation deadline for "Reset to Defaults".
    reset_confirm_until: Option<Instant>,
    /// Brief feedback timer when user copies logs.
    copied_feedback_until: Option<Instant>,
    /// Log panel collapsed by default to keep initial viewport clean & compact.
    log_expanded: bool,
    has_unread_error_log: bool,
    logs: VecDeque<String>,
    initial_connect_sent: bool,
    dwm_initialized: bool,
}

impl T3ProApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        loaded_font_name: Option<String>,
        lang: Lang,
        lang_atomic: Arc<AtomicU8>,
    ) -> Self {
        Self::new_with_ctx(&cc.egui_ctx, loaded_font_name, lang, lang_atomic)
    }

    fn new_with_ctx(
        ctx: &egui::Context,
        loaded_font_name: Option<String>,
        lang: Lang,
        lang_atomic: Arc<AtomicU8>,
    ) -> Self {
        let dark_mode = true;
        apply_theme(ctx, dark_mode);

        let worker = HidWorkerHandle::spawn(ctx.clone(), Arc::clone(&lang_atomic));
        let tray = TrayHandle::spawn(ctx.clone(), Arc::clone(&lang_atomic));
        let default_form = FormConfig::default();
        let mut app = Self {
            lang,
            lang_atomic,
            worker,
            _tray: tray,
            dark_mode,
            led_color: DEFAULT_LED_COLOR,
            live_preview_enabled: false,
            ui_zoom: 1.0,
            applied_zoom: 1.0,
            connected: false,
            busy: false,
            status_label: lang
                .t("正在自动连接手柄...", "Connecting to controller...")
                .to_string(),
            device: None,
            last_state: None,
            host_os_batt: None,
            last_live_preview_form: default_form.clone(),
            form: default_form,
            live_preview_due: None,
            memory_preview_unflashed: false,
            reset_confirm_until: None,
            copied_feedback_until: None,
            log_expanded: false,
            has_unread_error_log: false,
            logs: VecDeque::with_capacity(MAX_LOG_ENTRIES),
            initial_connect_sent: false,
            dwm_initialized: false,
        };

        if let Some(font) = loaded_font_name {
            app.push_log(match lang {
                Lang::Zh => format!("控制工具 v4.6 已启动 · 已加载中文字体：{font}"),
                Lang::En => format!("Toolkit v4.6 started · Loaded CJK font: {font}"),
            });
        } else {
            app.push_log(
                lang.t(
                    "控制工具 v4.6 已启动 · 未找到系统常见中文字体，使用内置默认字体。",
                    "Toolkit v4.6 started · Using built-in default fonts.",
                )
                .to_string(),
            );
        }

        app
    }

    fn toggle_language(&mut self, ctx: &egui::Context) {
        self.lang = self.lang.toggled();
        self.lang.store(&self.lang_atomic);
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(
            i18n::window_title(self.lang).to_string(),
        ));
        self._tray.refresh_tip();
        if let Some(dev) = &self.device {
            self.status_label = dev.description_for(self.lang);
        } else if !self.connected {
            self.status_label = self
                .lang
                .t("未连接（自动等待手柄接入...）", "Disconnected (waiting for controller...)")
                .to_string();
        }
    }

    fn push_log(&mut self, msg: String) {
        let lower = msg.to_ascii_lowercase();
        let is_err = msg.contains("失败")
            || msg.contains("断开")
            || msg.contains("错误")
            || lower.contains("failed")
            || lower.contains("disconnect")
            || lower.contains("error")
            || lower.contains("timeout")
            || lower.contains("unsupported");
        if is_err && !self.log_expanded {
            self.has_unread_error_log = true;
        }
        let ts = current_hms();
        if self.logs.len() >= MAX_LOG_ENTRIES {
            self.logs.pop_front();
        }
        self.logs.push_back(format!("[{ts}] {msg}"));
    }

    fn step_zoom(&mut self, delta: i32) {
        let cur_idx = ZOOM_STEPS
            .iter()
            .enumerate()
            .min_by(|(_, a), (_, b)| {
                (*a - self.ui_zoom)
                    .abs()
                    .total_cmp(&(*b - self.ui_zoom).abs())
            })
            .map(|(i, _)| i)
            .unwrap_or(2);
        let next_idx = (cur_idx as i32 + delta).clamp(0, (ZOOM_STEPS.len() - 1) as i32) as usize;
        self.ui_zoom = ZOOM_STEPS[next_idx];
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let mut do_save = false;
        let mut do_refresh = false;
        let mut zoom_delta = 0i32;
        let mut zoom_reset = false;

        ctx.input(|i| {
            if i.modifiers.command {
                if i.key_pressed(Key::S) {
                    do_save = true;
                }
                if i.key_pressed(Key::R) {
                    do_refresh = true;
                }
                if i.key_pressed(Key::Equals) || i.key_pressed(Key::Plus) {
                    zoom_delta = 1;
                }
                if i.key_pressed(Key::Minus) {
                    zoom_delta = -1;
                }
                if i.key_pressed(Key::Num0) {
                    zoom_reset = true;
                }
            }
        });

        if zoom_reset {
            self.ui_zoom = 1.0;
        } else if zoom_delta != 0 {
            self.step_zoom(zoom_delta);
        }

        if do_save && self.connected && !self.busy {
            self.trigger_apply(true, false);
        }
        if do_refresh && !self.busy {
            self.worker.send(WorkerCmd::Refresh);
        }
    }

    fn process_worker_events(&mut self) {
        for ev in self.worker.drain_events() {
            match ev {
                WorkerEvent::Busy(b) => {
                    self.busy = b;
                }
                WorkerEvent::Connected {
                    device,
                    state,
                    host_os_batt,
                } => {
                    let desc = device.description_for(self.lang);
                    let log_msg = match self.lang {
                        Lang::Zh => format!(
                            "连接成功并读取配置：{desc} [Option B v{}] (电池 {}% / {}mV, 满电钳位 {:.2}V, RGB {}%)",
                            state.fw_proto_ver,
                            state.batt_pct,
                            state.batt_mv(),
                            state.full_volts(),
                            state.rgb_brightness,
                        ),
                        Lang::En => format!(
                            "Connected & synced: {desc} [Option B v{}] (Batt {}% / {}mV, Clamp {:.2}V, RGB {}%)",
                            state.fw_proto_ver,
                            state.batt_pct,
                            state.batt_mv(),
                            state.full_volts(),
                            state.rgb_brightness,
                        ),
                    };
                    self.connected = true;
                    self.status_label = desc;
                    self.device = Some(device);
                    self.form = FormConfig::from_state(&state);
                    self.last_live_preview_form = self.form.clone();
                    self.live_preview_due = None;
                    self.memory_preview_unflashed = false;
                    self.last_state = Some(state);
                    self.host_os_batt = host_os_batt;
                    self.push_log(log_msg);
                }
                WorkerEvent::Disconnected { status_label, log } => {
                    self.connected = false;
                    self.device = None;
                    self.status_label = status_label;
                    self.live_preview_due = None;
                    self.reset_confirm_until = None;
                    if let Some(msg) = log {
                        self.push_log(msg);
                    }
                }
                WorkerEvent::Telemetry {
                    state,
                    host_os_batt,
                } => {
                    // IMPORTANT: Only update telemetry state; NEVER overwrite user's form edits!
                    self.last_state = Some(state);
                    self.host_os_batt = host_os_batt;
                }
                WorkerEvent::ConfigSynced {
                    state,
                    host_os_batt,
                    unflashed_preview,
                    log,
                } => {
                    self.memory_preview_unflashed = unflashed_preview;
                    self.form = FormConfig::from_state(&state);
                    self.last_live_preview_form = self.form.clone();
                    self.live_preview_due = None;
                    self.last_state = Some(state);
                    self.host_os_batt = host_os_batt;
                    self.push_log(log);
                }
                WorkerEvent::Log(msg) => {
                    self.push_log(msg);
                }
            }
        }
    }

    fn trigger_apply(&mut self, save: bool, silent_preview: bool) {
        if !self.connected {
            if !silent_preview {
                self.push_log(
                    self.lang
                        .t(
                            "请先连接已刷入增强版固件的手柄。",
                            "Connect a controller running custom firmware first.",
                        )
                        .to_string(),
                );
            }
            return;
        }
        let flags = self.form.effective_flags();
        let sleep_min = self.form.effective_sleep_min();
        let led_idle_min = self.form.effective_led_idle_min();
        let (t1, t2, t3, t4) =
            clamp_thresholds_monotonic(self.form.t1, self.form.t2, self.form.t3, self.form.t4);
        if !silent_preview {
            self.form.t1 = t1;
            self.form.t2 = t2;
            self.form.t3 = t3;
            self.form.t4 = t4;
        }

        let chg_blink_div = self.form.chg_blink_div.clamp(MIN_BLINK_DIV, MAX_BLINK_DIV);
        let low_blink_div = self.form.low_blink_div.clamp(MIN_BLINK_DIV, MAX_BLINK_DIV);
        let rgb_brightness = self.form.rgb_brightness.min(100);
        let full_v_off = self.form.full_v_off.clamp(MIN_FULL_V_OFF, MAX_FULL_V_OFF);
        self.form.chg_blink_div = chg_blink_div;
        self.form.low_blink_div = low_blink_div;
        self.form.rgb_brightness = rgb_brightness;
        self.form.full_v_off = full_v_off;

        if save {
            self.memory_preview_unflashed = false;
        } else if silent_preview {
            self.memory_preview_unflashed = true;
        }

        self.worker.send(WorkerCmd::Apply {
            save,
            silent_preview,
            flags,
            sleep_min,
            led_idle_min,
            t1,
            t2,
            t3,
            t4,
            chg_blink_div,
            low_blink_div,
            rgb_brightness,
            full_v_off,
        });
    }

    fn tick_live_preview(&mut self, ctx: &egui::Context) {
        if !self.live_preview_enabled || !self.connected {
            self.live_preview_due = None;
            return;
        }

        if self.form != self.last_live_preview_form {
            self.last_live_preview_form = self.form.clone();
            self.live_preview_due = Some(Instant::now() + LIVE_PREVIEW_DEBOUNCE);
        }

        if let Some(due) = self.live_preview_due {
            let now = Instant::now();
            if now >= due {
                if !self.busy {
                    self.live_preview_due = None;
                    self.trigger_apply(false, true);
                } else {
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
            } else {
                ctx.request_repaint_after(due.saturating_duration_since(now));
            }
        }
    }

    fn draw_header_bar(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette) {
        let lang = self.lang;
        let avail_w = ui.available_width();
        let compact = avail_w < 720.0;

        let draw_status_bounded = |ui: &mut Ui, app: &T3ProApp, max_w: f32| {
            let pill_reserve = if app.device.is_some() { 86.0 } else { 0.0 }
                + if app.last_state.is_some() { 38.0 } else { 0.0 };
            let label_max_w = (max_w - 24.0 - pill_reserve).max(60.0);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let dot_col = if app.busy {
                    p.warn
                } else if app.connected {
                    p.success
                } else {
                    p.danger
                };
                draw_status_dot(ui, dot_col, app.connected && !app.busy);

                // Bound label width explicitly so mode/fw pills are never pushed off-screen
                ui.allocate_ui_with_layout(
                    Vec2::new(label_max_w, 20.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.set_max_width(label_max_w);
                        ui.add(
                            Label::new(
                                RichText::new(&app.status_label)
                                    .size(13.5)
                                    .strong()
                                    .color(if app.connected {
                                        p.text_primary
                                    } else if app.busy {
                                        p.warn
                                    } else {
                                        p.danger
                                    }),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&app.status_label);
                    },
                );

                if let Some(dev) = &app.device {
                    draw_pill(ui, dev.mode_tag_for(lang), p.info, p.badge_bg_alpha);
                }
                if let Some(st) = &app.last_state {
                    let fw = format!("v{}", st.fw_proto_ver);
                    draw_pill(ui, &fw, p.text_muted, p.badge_bg_alpha);
                }
            });
        };

        let draw_zoom_box = |ui: &mut Ui, app: &mut T3ProApp| {
            Frame::NONE
                .fill(p.subcard_bg)
                .stroke(Stroke::new(1.0_f32, p.card_stroke))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(3, 1))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 1.0;
                        let can_dec = app.ui_zoom > ZOOM_STEPS[0] + 0.01;
                        let can_inc = app.ui_zoom < ZOOM_STEPS[ZOOM_STEPS.len() - 1] - 0.01;

                        if ui
                            .add_enabled(
                                can_dec,
                                Button::new(RichText::new("−").size(12.0).color(p.text_secondary))
                                    .frame(false)
                                    .min_size(Vec2::new(18.0, 20.0)),
                            )
                            .on_hover_text(lang.t("缩小界面 (Ctrl+-)", "Zoom Out (Ctrl+-)"))
                            .clicked()
                        {
                            app.step_zoom(-1);
                        }

                        let pct_txt = format!("{}%", (app.ui_zoom * 100.0).round() as i32);
                        if ui
                            .add(
                                Button::new(RichText::new(pct_txt).size(11.5).color(p.text_primary))
                                    .frame(false)
                                    .min_size(Vec2::new(38.0, 20.0)),
                            )
                            .on_hover_text(
                                lang.t("点击重置界面缩放为 100% (Ctrl+0)", "Reset Zoom to 100% (Ctrl+0)"),
                            )
                            .clicked()
                        {
                            app.ui_zoom = 1.0;
                        }

                        if ui
                            .add_enabled(
                                can_inc,
                                Button::new(RichText::new("+").size(12.0).color(p.text_secondary))
                                    .frame(false)
                                    .min_size(Vec2::new(18.0, 20.0)),
                            )
                            .on_hover_text(lang.t("放大界面 (Ctrl++)", "Zoom In (Ctrl++)"))
                            .clicked()
                        {
                            app.step_zoom(1);
                        }
                    });
                });
        };

        let draw_divider = |ui: &mut Ui| {
            let (sep_rect, _) = ui.allocate_exact_size(Vec2::new(6.0, 20.0), Sense::hover());
            ui.painter().line_segment(
                [
                    Pos2::new(sep_rect.center().x, sep_rect.top() + 3.0),
                    Pos2::new(sep_rect.center().x, sep_rect.bottom() - 3.0),
                ],
                Stroke::new(1.0_f32, p.card_stroke),
            );
        };

        if compact {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                draw_status_bounded(ui, self, avail_w);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(5.0, 5.0);
                    if ui
                        .add_enabled(!self.busy, toolbar_button(lang.t("重新连接", "Reconnect"), false, p))
                        .on_hover_text(lang.t(
                            "重新扫描并连接 GameSir T3 Pro / Tarantula Pro (2.4G / USB)",
                            "Rescan & connect GameSir T3 Pro / Tarantula Pro (2.4G / USB)",
                        ))
                        .clicked()
                    {
                        self.status_label =
                            lang.t("正在扫描设备...", "Scanning for devices...").to_string();
                        self.worker.send(WorkerCmd::Connect);
                    }
                    if ui
                        .add_enabled(!self.busy, toolbar_button(lang.t("刷新", "Refresh"), false, p))
                        .on_hover_text(lang.t(
                            "从手柄重新读取当前配置并同步到表单 (Ctrl+R)",
                            "Reload config from controller and sync form (Ctrl+R)",
                        ))
                        .clicked()
                    {
                        self.worker.send(WorkerCmd::Refresh);
                    }
                    draw_divider(ui);
                    draw_zoom_box(ui, self);
                    if ui
                        .add(toolbar_button(lang.t("EN", "中文"), false, p))
                        .on_hover_text(lang.t("Switch to English", "切换为简体中文"))
                        .clicked()
                    {
                        self.toggle_language(ctx);
                    }
                    if draw_theme_toggle_button(ui, self.dark_mode, self.lang, p)
                        .on_hover_text(lang.t("切换深色 / 浅色外观主题", "Toggle Dark / Light Theme"))
                        .clicked()
                    {
                        self.dark_mode = !self.dark_mode;
                        apply_theme(ctx, self.dark_mode);
                        apply_win32_dwm_attrs(self.dark_mode, i18n::window_title(self.lang));
                    }
                });
            });
        } else {
            ui.horizontal(|ui| {
                let controls_reserve = 352.0;
                let status_w = (avail_w - controls_reserve).max(160.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(status_w, 26.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.set_max_width(status_w);
                        draw_status_bounded(ui, self, status_w);
                    },
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    if draw_theme_toggle_button(ui, self.dark_mode, self.lang, p)
                        .on_hover_text(lang.t("切换深色 / 浅色外观主题", "Toggle Dark / Light Theme"))
                        .clicked()
                    {
                        self.dark_mode = !self.dark_mode;
                        apply_theme(ctx, self.dark_mode);
                        apply_win32_dwm_attrs(self.dark_mode, i18n::window_title(self.lang));
                    }
                    if ui
                        .add(toolbar_button(lang.t("EN", "中文"), false, p))
                        .on_hover_text(lang.t("Switch to English", "切换为简体中文"))
                        .clicked()
                    {
                        self.toggle_language(ctx);
                    }
                    draw_zoom_box(ui, self);
                    draw_divider(ui);
                    if ui
                        .add_enabled(!self.busy, toolbar_button(lang.t("刷新", "Refresh"), false, p))
                        .on_hover_text(lang.t(
                            "从手柄重新读取当前配置并同步到表单 (Ctrl+R)",
                            "Reload config from controller and sync form (Ctrl+R)",
                        ))
                        .clicked()
                    {
                        self.worker.send(WorkerCmd::Refresh);
                    }
                    if ui
                        .add_enabled(!self.busy, toolbar_button(lang.t("重新连接", "Reconnect"), false, p))
                        .on_hover_text(lang.t(
                            "重新扫描并连接 GameSir T3 Pro / Tarantula Pro (2.4G / USB)",
                            "Rescan & connect GameSir T3 Pro / Tarantula Pro (2.4G / USB)",
                        ))
                        .clicked()
                    {
                        self.status_label =
                            lang.t("正在扫描设备...", "Scanning for devices...").to_string();
                        self.worker.send(WorkerCmd::Connect);
                    }
                });
            });
        }
    }

    fn draw_telemetry_card(&mut self, ui: &mut Ui, p: &Palette, card_w: f32) -> Rect {
        let lang = self.lang;
        show_card(ui, p, card_w, |ui, inner_w| {
            // Card header (consistent with other cards; pills wrap cleanly on narrow widths)
            draw_card_header(
                ui,
                p.info,
                lang.t("实时状态遥测", "Live Telemetry"),
                if inner_w >= 460.0 {
                    Some(lang.t("1 秒自动刷新", "1s auto-poll"))
                } else {
                    None
                },
                Some(lang.t(
                    "每 1 秒从手柄自动读取实时电量、指示灯与倒计时状态，不会覆盖您正在编辑的参数。",
                    "Polls controller battery, indicator LEDs, and idle countdowns every 1s without overwriting unsaved form edits.",
                )),
                p,
            );
            if let Some(st) = &self.last_state {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                    let (link_txt, link_col) = if st.wired() {
                        (lang.t("有线模式", "Wired Mode"), p.info)
                    } else if st.wireless_conn() {
                        (lang.t("无线已连接", "Wireless Linked"), p.success)
                    } else {
                        (lang.t("无线待机/回连", "Wireless Standby"), p.warn)
                    };
                    draw_pill(ui, link_txt, link_col, p.badge_bg_alpha);

                    let (flash_txt, flash_col) = if st.dirty() {
                        (lang.t("Flash: 写入中...", "Flash: Writing..."), p.warn)
                    } else if self.memory_preview_unflashed {
                        (lang.t("内存预览 (未存 Flash)", "RAM Preview (Unsaved)"), p.warn)
                    } else {
                        (lang.t("Flash: 已同步", "Flash: Synced"), p.success)
                    };
                    draw_pill(ui, flash_txt, flash_col, p.badge_bg_alpha);
                });
            }

            ui.add_space(10.0);

            // Dual battery gauge subcards: side-by-side when wide enough, stacked when narrow
            let side_by_side = inner_w >= 540.0;
            if side_by_side {
                let gap = 10.0;
                let half_w = ((inner_w - gap) * 0.5).floor();
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    self.draw_hw_battery_subcard(ui, p, half_w);
                    self.draw_host_battery_subcard(ui, p, half_w);
                });
            } else {
                self.draw_hw_battery_subcard(ui, p, inner_w);
                ui.add_space(8.0);
                self.draw_host_battery_subcard(ui, p, inner_w);
            }

            ui.add_space(10.0);

            // Row 2: 4 glowing indicator LEDs mirror + LED display color picker (zero nested horizontal overflow)
            show_subcard(ui, p, inner_w, |ui, sub_inner_w| {
                let led_mask = self.last_state.as_ref().map(|s| s.led_mask).unwrap_or(0);
                let draw_color_controls = |ui: &mut Ui, led_color: &mut Color32| {
                    ui.label(RichText::new(lang.t("灯色:", "Color:")).size(11.5).color(p.text_muted));
                    for (name_zh, name_en, col) in LED_COLOR_PRESETS {
                        let name = lang.t(name_zh, name_en);
                        let selected = *led_color == col;
                        let swatch_size = Vec2::new(16.0, 16.0);
                        let (rect, resp) = ui.allocate_exact_size(swatch_size, Sense::click());
                        let painter = ui.painter_at(rect.expand(2.5));
                        let center = rect.center();
                        painter.circle_filled(center, 7.0, col);
                        painter.circle_stroke(
                            center,
                            if selected { 8.0 } else { 7.0 },
                            Stroke::new(
                                if selected { 2.0_f32 } else { 1.0_f32 },
                                if selected { p.accent } else { p.card_stroke },
                            ),
                        );
                        if resp
                            .on_hover_text(match lang {
                                Lang::Zh => format!("切换界面指示灯显示颜色：{name}"),
                                Lang::En => format!("LED preview color: {name}"),
                            })
                            .clicked()
                        {
                            *led_color = col;
                        }
                    }
                    ui.color_edit_button_srgba(led_color)
                        .on_hover_text(lang.t("自定义界面指示灯显示颜色", "Custom LED preview color"));
                };

                let mirror_title = lang.t("4 颗指示灯实时镜像", "4-LED Live Mirror");
                if sub_inner_w >= 540.0 {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.label(
                            RichText::new(mirror_title)
                                .size(12.5)
                                .strong()
                                .color(p.text_secondary),
                        );
                        draw_indicator_led_strip(ui, led_mask, self.led_color, 208.0, lang, p);
                        ui.add_space(4.0);
                        ui.spacing_mut().item_spacing.x = 5.0;
                        draw_color_controls(ui, &mut self.led_color);
                    });
                } else {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        if sub_inner_w >= 390.0 {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                ui.label(
                                    RichText::new(mirror_title)
                                        .size(12.5)
                                        .strong()
                                        .color(p.text_secondary),
                                );
                                let strip_w = (sub_inner_w - 160.0).clamp(132.0, 204.0);
                                draw_indicator_led_strip(ui, led_mask, self.led_color, strip_w, lang, p);
                            });
                        } else {
                            ui.label(
                                RichText::new(mirror_title)
                                    .size(12.5)
                                    .strong()
                                    .color(p.text_secondary),
                            );
                            let strip_w = sub_inner_w.clamp(128.0, 204.0);
                            draw_indicator_led_strip(ui, led_mask, self.led_color, strip_w, lang, p);
                        }
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(5.0, 4.0);
                            draw_color_controls(ui, &mut self.led_color);
                        });
                    });
                }
            });

            ui.add_space(8.0);

            // Row 3: Dual countdowns (responsive 2-col or stacked)
            let sleep_txt = match &self.last_state {
                None => lang.t("无线休眠倒计时：--:--", "Wireless Sleep: --:--").to_string(),
                Some(st) if st.sleep_min == 0 => {
                    lang.t("无线休眠倒计时：永不休眠", "Wireless Sleep: Never").to_string()
                }
                Some(st) if st.wired() => match lang {
                    Lang::Zh => format!("无线休眠：{} 分钟（当前有线模式）", st.sleep_min),
                    Lang::En => format!("Wireless Sleep: {} min (Wired mode)", st.sleep_min),
                },
                Some(st) => {
                    let (rem, total) = st.sleep_remaining_and_total_sec();
                    match lang {
                        Lang::Zh => format!(
                            "无线休眠倒计时：{} / {}",
                            format_mmss(rem),
                            format_mmss(total)
                        ),
                        Lang::En => format!(
                            "Wireless Sleep: {} / {}",
                            format_mmss(rem),
                            format_mmss(total)
                        ),
                    }
                }
            };

            let led_txt = match &self.last_state {
                None => lang
                    .t("有线 RGB 息灯倒计时：--:--", "Wired RGB Idle: --:--")
                    .to_string(),
                Some(st) if st.led_idle_min == 0 => {
                    lang.t("有线 RGB 息灯：永不息灯", "Wired RGB Idle: Never").to_string()
                }
                Some(st) if st.rgb_idle_off() => lang
                    .t(
                        "有线 RGB 息灯：已息灯（按任意键唤醒）",
                        "Wired RGB Idle: Off (press any key)",
                    )
                    .to_string(),
                Some(st) if !st.wired() => match lang {
                    Lang::Zh => format!("有线 RGB 息灯：{} 分钟（当前无线模式）", st.led_idle_min),
                    Lang::En => format!("Wired RGB Idle: {} min (Wireless mode)", st.led_idle_min),
                },
                Some(st) => {
                    let (rem, total) = st.led_idle_remaining_and_total_sec();
                    match lang {
                        Lang::Zh => format!(
                            "有线 RGB 息灯倒计时：{} / {}",
                            format_mmss(rem),
                            format_mmss(total)
                        ),
                        Lang::En => format!(
                            "Wired RGB Idle: {} / {}",
                            format_mmss(rem),
                            format_mmss(total)
                        ),
                    }
                }
            };

            let timer_box = |ui: &mut Ui, accent: Color32, text: &str, box_w: f32| {
                let inner_tw = (box_w - 20.0).max(80.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(box_w, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_min_width(box_w);
                        ui.set_max_width(box_w);
                        Frame::NONE
                            .fill(p.subcard_bg)
                            .stroke(Stroke::new(1.0_f32, p.subtle_stroke))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.set_min_width(inner_tw);
                                ui.set_max_width(inner_tw);
                                ui.horizontal(|ui| {
                                    draw_tiny_dot(ui, accent);
                                    ui.add(
                                        Label::new(
                                            RichText::new(text).size(12.0).color(p.text_secondary),
                                        )
                                        .wrap(),
                                    );
                                });
                            });
                    },
                );
            };

            if side_by_side {
                let gap = 10.0;
                let half_w = ((inner_w - gap) * 0.5).floor();
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    timer_box(ui, p.warn, &sleep_txt, half_w);
                    timer_box(ui, p.violet, &led_txt, half_w);
                });
            } else {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    timer_box(ui, p.warn, &sleep_txt, inner_w);
                    timer_box(ui, p.violet, &led_txt, inner_w);
                });
            }
        })
    }

    fn draw_hw_battery_subcard(&self, ui: &mut Ui, p: &Palette, sub_w: f32) {
        let lang = self.lang;
        let (pct, big_pct, detail_line, bar_color, badge_text, badge_color) =
            if let Some(st) = &self.last_state {
                let pct = st.batt_pct.min(100);
                let detail = match lang {
                    Lang::Zh => format!(
                        "{:.2} V ({} mV) · 满电钳位 {:.2} V",
                        st.batt_volts(),
                        st.batt_mv(),
                        st.full_volts()
                    ),
                    Lang::En => format!(
                        "{:.2} V ({} mV) · Full Clamp {:.2} V",
                        st.batt_volts(),
                        st.batt_mv(),
                        st.full_volts()
                    ),
                };
                let is_full = st.full() || ((st.charging() || st.chg_standby()) && pct >= 100);
                let (b_txt, b_col) = if is_full {
                    if st.full() {
                        (lang.t("硬件已充满", "HW Full"), p.success)
                    } else {
                        (lang.t("已达 100%", "100% Reached"), p.success)
                    }
                } else if st.chg_standby() {
                    (lang.t("待机充电中", "Standby Charging"), p.info)
                } else if st.charging() {
                    (lang.t("充电中", "Charging"), p.info)
                } else {
                    (lang.t("电池供电", "On Battery"), p.text_muted)
                };
                let bar_col = if is_full {
                    p.success
                } else if st.charging() || st.chg_standby() {
                    p.info
                } else if pct <= 20 {
                    p.danger
                } else if pct <= 45 {
                    p.warn
                } else {
                    p.success
                };
                (Some(pct), format!("{pct}%"), detail, bar_col, b_txt, b_col)
            } else {
                (
                    None,
                    "--%".to_string(),
                    lang.t("等待手柄遥测电压数据...", "Waiting for controller ADC telemetry...")
                        .to_string(),
                    p.text_muted,
                    lang.t("未连接", "Offline"),
                    p.text_muted,
                )
            };

        let ticks = Some([self.form.t1, self.form.t2, self.form.t3, self.form.t4]);

        show_subcard(ui, p, sub_w, |ui, sub_inner_w| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(lang.t("实机遥测电量 (ADC)", "Hardware Telemetry (ADC)"))
                        .size(12.0)
                        .strong()
                        .color(p.text_muted),
                );
                draw_pill(ui, badge_text, badge_color, p.badge_bg_alpha);
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(big_pct)
                        .size(21.0)
                        .strong()
                        .color(p.text_primary),
                );
                if let Some(st) = &self.last_state {
                    ui.label(
                        RichText::new(format!("{:.2} V", st.batt_volts()))
                            .size(13.0)
                            .strong()
                            .color(p.text_secondary),
                    );
                }
            });
            ui.add_space(5.0);
            draw_battery_bar(ui, sub_inner_w, pct, bar_color, ticks, p);
            ui.add_space(5.0);
            ui.add(Label::new(RichText::new(detail_line).size(11.0).color(p.text_muted)).wrap());
        });
    }

    fn draw_host_battery_subcard(&self, ui: &mut Ui, p: &Palette, sub_w: f32) {
        let lang = self.lang;
        let (host_pct, big_pct, host_text, host_bar_col, host_badge, host_badge_col) =
            match (&self.last_state, &self.host_os_batt) {
                (Some(st), os_batt) => {
                    let proto = st.host_proto();
                    let vendor = st.host_vendor_pct;

                    let pct_opt = vendor
                        .filter(|&v| v <= 100)
                        .or_else(|| proto.as_ref().map(|hp| hp.approx_pct))
                        .or_else(|| os_batt.as_ref().map(|ob| ob.approx_pct()));

                    let mut parts: Vec<String> = Vec::new();
                    if let Some(hp) = &proto {
                        if hp.is_ds4_scale {
                            if hp.level >= 11 {
                                parts.push(
                                    lang.t("协议: 满电 (11/10)", "Proto: Full (11/10)").to_string(),
                                );
                            } else {
                                parts.push(format!(
                                    "{}: {}% ({}/{})",
                                    lang.t("协议", "Proto"),
                                    hp.approx_pct,
                                    hp.level,
                                    hp.max_level
                                ));
                            }
                        } else {
                            parts.push(match lang {
                                Lang::Zh => format!("协议: {}% ({}/{} 格)", hp.approx_pct, hp.level, hp.max_level),
                                Lang::En => format!("Proto: {}% ({}/{} bars)", hp.approx_pct, hp.level, hp.max_level),
                            });
                        }
                    }
                    if let Some(v) = vendor {
                        if v == 255 {
                            parts.push(
                                lang.t("官软 0x0A01: 充电中", "Stock 0x0A01: Charging")
                                    .to_string(),
                            );
                        } else {
                            parts.push(format!("{}: {v}%", lang.t("官软 0x0A01", "Stock 0x0A01")));
                        }
                    }
                    if let Some(ob) = os_batt {
                        parts.push(format!(
                            "XInput #{}: {} ({})",
                            ob.slot + 1,
                            ob.level_label(lang),
                            ob.type_label(lang)
                        ));
                    }

                    let text = if parts.is_empty() {
                        if st.fw_proto_ver < 3 {
                            lang.t(
                                "需刷入 Option B v3+ 固件获取协议上报电量",
                                "Flash Option B v3+ firmware for protocol battery report",
                            )
                            .to_string()
                        } else {
                            lang.t("暂无主机上报数据", "No host report data yet").to_string()
                        }
                    } else {
                        parts.join(" · ")
                    };

                    let is_chg =
                        proto.as_ref().is_some_and(|hp| hp.charging) || vendor == Some(255);
                    let bar_col = match pct_opt {
                        Some(_) if is_chg => p.info,
                        Some(v) if v <= 25 => p.danger,
                        Some(v) if v <= 50 => p.warn,
                        Some(_) => p.indigo,
                        None => p.text_muted,
                    };
                    let (badge, bcol) = if os_batt.is_some() {
                        (lang.t("XInput + 协议", "XInput + Proto"), p.info)
                    } else if proto.is_some() {
                        (lang.t("主机协议上报", "Host Protocol"), p.info)
                    } else {
                        (lang.t("参考", "Ref"), p.text_muted)
                    };
                    let big = pct_opt
                        .map(|v| format!("{v}%"))
                        .unwrap_or_else(|| "--%".to_string());
                    (pct_opt, big, text, bar_col, badge, bcol)
                }
                (None, Some(ob)) => {
                    let pct = ob.approx_pct();
                    (
                        Some(pct),
                        format!("~{pct}%"),
                        format!(
                            "Windows XInput #{}: {} ({})",
                            ob.slot + 1,
                            ob.level_label(lang),
                            ob.type_label(lang)
                        ),
                        p.info,
                        "Windows XInput",
                        p.info,
                    )
                }
                (None, None) => (
                    None,
                    "--%".to_string(),
                    lang.t(
                        "连接后显示主机协议 / Windows XInput 上报电量",
                        "Host protocol / Windows XInput battery shown once connected",
                    )
                    .to_string(),
                    p.text_muted,
                    lang.t("参考", "Ref"),
                    p.text_muted,
                ),
            };

        show_subcard(ui, p, sub_w, |ui, sub_inner_w| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(lang.t("主机软件电量 (参考)", "Host OS Battery (Ref)"))
                        .size(12.0)
                        .strong()
                        .color(p.text_muted),
                );
                draw_pill(ui, host_badge, host_badge_col, p.badge_bg_alpha);
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(big_pct)
                        .size(21.0)
                        .strong()
                        .color(p.text_primary),
                );
            });
            ui.add_space(5.0);
            draw_battery_bar(ui, sub_inner_w, host_pct, host_bar_col, None, p);
            ui.add_space(5.0);
            ui.add(Label::new(RichText::new(host_text).size(11.0).color(p.text_muted)).wrap());
        });
    }

    fn draw_power_timers_card(&mut self, ui: &mut Ui, p: &Palette, card_w: f32) -> Rect {
        let lang = self.lang;
        show_card(ui, p, card_w, |ui, _inner_w| {
            draw_card_header(
                ui,
                p.warn,
                lang.t("休眠与息灯定时", "Power & Idle Timers"),
                None,
                Some(lang.t(
                    "控制无线无操作自动休眠时间，以及有线模式下 RGB 灯光自动熄灭时间（按任意键唤醒）。",
                    "Configure wireless auto-sleep timeout and wired RGB idle-off timeout (wakes on any input).",
                )),
                p,
            );
            ui.add_space(10.0);

            // Wireless auto-sleep
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                ui.label(
                    RichText::new(lang.t("无线自动休眠", "Wireless Auto-Sleep"))
                        .strong()
                        .size(12.5)
                        .color(p.text_secondary),
                );
                ui.add_enabled(
                    !self.form.sleep_never,
                    DragValue::new(&mut self.form.sleep_min)
                        .range(1..=600)
                        .speed(1)
                        .suffix(lang.t(" 分钟", " min")),
                );
                ui.checkbox(&mut self.form.sleep_never, lang.t("永不休眠", "Never"));

                for (lbl_zh, lbl_en, mins) in [
                    ("10分", "10m", 10u16),
                    ("30分", "30m", 30),
                    ("60分", "60m", 60),
                    ("永不", "Never", 0),
                ] {
                    let active = if mins == 0 {
                        self.form.sleep_never
                    } else {
                        !self.form.sleep_never && self.form.sleep_min == mins
                    };
                    if preset_button(ui, lang.t(lbl_zh, lbl_en), active, p).clicked() {
                        if mins == 0 {
                            self.form.sleep_never = true;
                        } else {
                            self.form.sleep_never = false;
                            self.form.sleep_min = mins;
                        }
                    }
                }
            });

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);

            // Wired RGB idle
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                ui.label(
                    RichText::new(lang.t("有线 RGB 息灯", "Wired RGB Idle-Off"))
                        .strong()
                        .size(12.5)
                        .color(p.text_secondary),
                );
                ui.add_enabled(
                    !self.form.led_never,
                    DragValue::new(&mut self.form.led_idle_min)
                        .range(1..=600)
                        .speed(1)
                        .suffix(lang.t(" 分钟", " min")),
                );
                ui.checkbox(&mut self.form.led_never, lang.t("永不息灯", "Never"));

                for (lbl_zh, lbl_en, mins) in [
                    ("10分", "10m", 10u16),
                    ("30分", "30m", 30),
                    ("永不", "Never", 0),
                ] {
                    let active = if mins == 0 {
                        self.form.led_never
                    } else {
                        !self.form.led_never && self.form.led_idle_min == mins
                    };
                    if preset_button(ui, lang.t(lbl_zh, lbl_en), active, p).clicked() {
                        if mins == 0 {
                            self.form.led_never = true;
                        } else {
                            self.form.led_never = false;
                            self.form.led_idle_min = mins;
                        }
                    }
                }
            });
        })
    }

    fn draw_battery_gauge_card(&mut self, ui: &mut Ui, p: &Palette, card_w: f32) -> Rect {
        let lang = self.lang;
        show_card(ui, p, card_w, |ui, inner_w| {
            draw_card_header(
                ui,
                p.success,
                lang.t("4 颗指示灯电量与钳位控制", "4-LED Battery Gauge & Clamp"),
                None,
                Some(lang.t(
                    "自定义 4 颗电量指示灯的格数阈值、掉电方向、充/低电闪烁速度，以及软件满电 100% 的电压上限。\n固件内置 ±2% 滞回与约 1.5 秒消抖防抖，防止电量在阈值边缘浮动时指示灯反复跳变（调整阈值后即时生效）。",
                    "Customize 4-LED percentage thresholds, drain direction, blink dividers, and 100% software voltage clamp.\nFirmware applies ±2% hysteresis + ~1.5s debounce to prevent flicker near thresholds.",
                )),
                p,
            );
            ui.add_space(10.0);

            ui.horizontal_wrapped(|ui| {
                ui.checkbox(
                    &mut self.form.batt_led_en,
                    lang.t("启用 4 颗指示灯电量显示", "Enable 4-LED Battery Percentage Gauge"),
                );
                draw_help_badge(
                    ui,
                    lang.t(
                        "关闭后恢复原厂通道指示灯逻辑，不再显示电量格数。",
                        "When unchecked, restores stock channel indicator LEDs.",
                    ),
                    p,
                );
            });
            ui.add_space(6.0);

            ui.add_enabled_ui(self.form.batt_led_en, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 4.0);
                    ui.label(RichText::new(lang.t("掉电方向:", "Drain Dir:")).color(p.text_muted));
                    ui.radio_value(
                        &mut self.form.batt_led_rev,
                        false,
                        lang.t("右 → 左掉电（默认）", "Right → Left (Default)"),
                    );
                    ui.radio_value(
                        &mut self.form.batt_led_rev,
                        true,
                        lang.t("左 → 右掉电（反转）", "Left → Right (Reversed)"),
                    );
                });

                ui.add_space(8.0);

                let current_pct = self.last_state.as_ref().map(|s| s.batt_pct.min(100));
                draw_threshold_preview_bar(
                    ui,
                    inner_w,
                    self.form.t1,
                    self.form.t2,
                    self.form.t3,
                    self.form.t4,
                    current_pct,
                    lang,
                    p,
                );
                ui.add_space(6.0);

                // Threshold inputs: flat wrapped or clean 2x2 grid on narrow widths (no nested horizontal overflow)
                if inner_w >= 490.0 {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                        ui.label(RichText::new(lang.t("百分比阈值:", "Thresholds:")).color(p.text_muted));
                        ui.label(RichText::new(lang.t("低电闪 <", "Low <")).size(12.0).color(p.danger));
                        ui.add(
                            DragValue::new(&mut self.form.t1)
                                .range(1..=96)
                                .speed(1)
                                .suffix("%"),
                        );
                        ui.label(RichText::new(lang.t("2格 ≥", "2-LED ≥")).size(12.0).color(p.warn));
                        ui.add(
                            DragValue::new(&mut self.form.t2)
                                .range(2..=97)
                                .speed(1)
                                .suffix("%"),
                        );
                        ui.label(RichText::new(lang.t("3格 ≥", "3-LED ≥")).size(12.0).color(p.info));
                        ui.add(
                            DragValue::new(&mut self.form.t3)
                                .range(3..=98)
                                .speed(1)
                                .suffix("%"),
                        );
                        ui.label(RichText::new(lang.t("4格 ≥", "4-LED ≥")).size(12.0).color(p.success));
                        ui.add(
                            DragValue::new(&mut self.form.t4)
                                .range(4..=99)
                                .speed(1)
                                .suffix("%"),
                        );
                    });
                } else {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 5.0;
                        ui.label(
                            RichText::new(lang.t("百分比阈值:", "Thresholds:"))
                                .size(12.0)
                                .color(p.text_muted),
                        );
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
                            ui.label(RichText::new(lang.t("低电闪 <", "Low <")).size(12.0).color(p.danger));
                            ui.add(
                                DragValue::new(&mut self.form.t1)
                                    .range(1..=96)
                                    .speed(1)
                                    .suffix("%"),
                            );
                            ui.label(RichText::new(lang.t("2格 ≥", "2-LED ≥")).size(12.0).color(p.warn));
                            ui.add(
                                DragValue::new(&mut self.form.t2)
                                    .range(2..=97)
                                    .speed(1)
                                    .suffix("%"),
                            );
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
                            ui.label(RichText::new(lang.t("3格 ≥", "3-LED ≥")).size(12.0).color(p.info));
                            ui.add(
                                DragValue::new(&mut self.form.t3)
                                    .range(3..=98)
                                    .speed(1)
                                    .suffix("%"),
                            );
                            ui.label(RichText::new(lang.t("4格 ≥", "4-LED ≥")).size(12.0).color(p.success));
                            ui.add(
                                DragValue::new(&mut self.form.t4)
                                    .range(4..=99)
                                    .speed(1)
                                    .suffix("%"),
                            );
                        });
                    });
                }

                if !(self.form.t1 < self.form.t2
                    && self.form.t2 < self.form.t3
                    && self.form.t3 < self.form.t4)
                {
                    ui.add_space(4.0);
                    ui.add(
                        Label::new(
                            RichText::new(lang.t(
                                "提示：阈值应严格递增（应用时会自动钳位为递增顺序）。",
                                "Note: Thresholds must strictly increase (auto-clamped on apply).",
                            ))
                            .size(11.5)
                            .color(p.warn),
                        )
                        .wrap(),
                    );
                }

                ui.add_space(10.0);

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
                    ui.label(
                        RichText::new(lang.t("充电闪烁分频", "Charge Blink Div"))
                            .strong()
                            .size(12.5)
                            .color(p.text_secondary),
                    );
                    ui.add(
                        DragValue::new(&mut self.form.chg_blink_div)
                            .range(MIN_BLINK_DIV..=MAX_BLINK_DIV)
                            .speed(0.5),
                    );
                    let chg_sec = blink_cycle_sec(self.form.chg_blink_div);
                    let chg_hz = 1.0 / chg_sec;
                    ui.label(
                        RichText::new(match lang {
                            Lang::Zh => format!("≈ {chg_sec:.1}s/次 ({chg_hz:.2} Hz)"),
                            Lang::En => format!("≈ {chg_sec:.1}s ({chg_hz:.2} Hz)"),
                        })
                        .size(11.5)
                        .color(p.text_muted),
                    );
                    for (lbl_zh, lbl_en, div) in [
                        ("原速", "Stock", 4u8),
                        ("较慢", "Slow", 8),
                        ("舒缓", "Gentle", 12),
                        ("很慢", "Slower", 16),
                        ("极慢", "Slowest", 24),
                    ] {
                        let active = self.form.chg_blink_div == div;
                        if preset_button(ui, lang.t(lbl_zh, lbl_en), active, p).clicked() {
                            self.form.chg_blink_div = div;
                        }
                    }
                });

                ui.add_space(8.0);

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
                    ui.label(
                        RichText::new(lang.t("低电闪烁分频", "Low-Batt Blink Div"))
                            .strong()
                            .size(12.5)
                            .color(p.text_secondary),
                    );
                    ui.add(
                        DragValue::new(&mut self.form.low_blink_div)
                            .range(MIN_BLINK_DIV..=MAX_BLINK_DIV)
                            .speed(0.5),
                    );
                    let low_sec = blink_cycle_sec(self.form.low_blink_div);
                    let low_hz = 1.0 / low_sec;
                    ui.label(
                        RichText::new(match lang {
                            Lang::Zh => format!("≈ {low_sec:.1}s/次 ({low_hz:.2} Hz)"),
                            Lang::En => format!("≈ {low_sec:.1}s ({low_hz:.2} Hz)"),
                        })
                        .size(11.5)
                        .color(p.text_muted),
                    );
                    for (lbl_zh, lbl_en, div) in [
                        ("原速", "Stock", 2u8),
                        ("适中", "Med", 4),
                        ("舒缓", "Gentle", 6),
                        ("较慢", "Slow", 10),
                        ("很慢", "Slower", 16),
                    ] {
                        let active = self.form.low_blink_div == div;
                        if preset_button(ui, lang.t(lbl_zh, lbl_en), active, p).clicked() {
                            self.form.low_blink_div = div;
                        }
                    }
                });
            });

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
                ui.label(
                    RichText::new(lang.t("满电钳位电压", "Full-Charge Clamp"))
                        .strong()
                        .size(12.5)
                        .color(p.text_secondary),
                );
                draw_help_badge(
                    ui,
                    lang.t(
                        "满电钳位电压决定软件电量映射达到 100% 的上限（默认 4.15 V，比原厂 4.06 V 更晚到达 100%）。\n充电时按软件百分比映射当前格闪烁，达到 100% 或触发硬件满电标记时 4 颗常亮不闪。",
                        "Sets the voltage mapped to 100% (default 4.15 V vs stock 4.06 V).\nWhile charging, all 4 LEDs go solid when either 100% or the hardware full-charge flag is reached.",
                    ),
                    p,
                );
                let mut mv = full_v_off_to_mv(self.form.full_v_off);
                let resp = ui.add(
                    DragValue::new(&mut mv)
                        .range(3900..=4250)
                        .speed(2)
                        .suffix(" mV"),
                );
                if resp.changed() {
                    self.form.full_v_off = mv_to_full_v_off(mv);
                }
                ui.label(
                    RichText::new(format!(
                        "{:.2} V = 100%",
                        full_v_off_to_volts(self.form.full_v_off)
                    ))
                    .size(11.5)
                    .color(p.text_muted),
                );
                for (lbl_zh, lbl_en, off) in [
                    ("4.06V 原厂", "4.06V Stock", 130u8),
                    ("4.12V", "4.12V", 160),
                    ("4.15V 推荐", "4.15V Rec", 175),
                    ("4.18V", "4.18V", 190),
                    ("4.20V", "4.20V", 200),
                ] {
                    let active = self.form.full_v_off == off;
                    if preset_button(ui, lang.t(lbl_zh, lbl_en), active, p).clicked() {
                        self.form.full_v_off = off;
                    }
                }
            });
        })
    }

    fn draw_rgb_card(&mut self, ui: &mut Ui, p: &Palette, card_w: f32) -> Rect {
        let lang = self.lang;
        show_card(ui, p, card_w, |ui, inner_w| {
            draw_card_header(
                ui,
                p.violet,
                lang.t("顶部灯带与全局 RGB 亮度", "Lightbar & Global RGB Brightness"),
                None,
                Some(lang.t(
                    "实时无级调节全部 13 颗 WS2812 RGB（含顶部灯带与按键/摇杆灯）；4 颗电量指示灯为独立开关 GPIO，不受全局 RGB 亮度影响。",
                    "Steplessly dims all 13 WS2812 RGB LEDs (top lightbar, sticks, face buttons). The 4 battery indicator LEDs are direct GPIOs and stay unaffected.",
                )),
                p,
            );
            ui.add_space(10.0);

            ui.horizontal_wrapped(|ui| {
                ui.checkbox(
                    &mut self.form.chg_bar_en,
                    lang.t(
                        "充电时启用原厂顶部灯带百分比闪烁",
                        "Enable stock top lightbar charging animation",
                    ),
                );
                draw_help_badge(
                    ui,
                    lang.t(
                        "默认关闭，避免充电时顶部灯带闪烁与 4 颗指示灯冲突。",
                        "Off by default to avoid conflicting with the 4-LED battery gauge while charging.",
                    ),
                    p,
                );
            });

            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                ui.checkbox(
                    &mut self.form.low_bar_en,
                    lang.t(
                        "低电量时启用原厂顶部灯带红灯警示闪烁",
                        "Enable stock top lightbar red low-battery flash",
                    ),
                );
                draw_help_badge(
                    ui,
                    lang.t(
                        "默认关闭。原厂固件在电池放电电压 ≤ 3.45 V 时会周期性红灯双闪顶部灯带，触发偏早且持续闪烁；关闭后由 4 颗电量指示灯按自定义低电阈值提示，不影响 3.33 V 硬件低电保护关机。",
                        "Off by default. Stock firmware flashes the top bar red every ~20s once voltage drops ≤ 3.45 V; keeping this off suppresses the red flash while preserving 3.33 V hardware cutoff.",
                    ),
                    p,
                );
                if let Some(st) = &self.last_state {
                    if st.low_batt_warn() {
                        if st.low_bar_en() {
                            draw_pill(
                                ui,
                                lang.t("低电警示触发中", "Low-Batt Flash Active"),
                                p.danger,
                                p.badge_bg_alpha,
                            );
                        } else {
                            draw_pill(
                                ui,
                                lang.t("原厂低电已触发 · 已屏蔽", "Stock Low-Batt · Suppressed"),
                                p.warn,
                                p.badge_bg_alpha,
                            );
                        }
                    }
                }
            });

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 4.0);
                ui.label(
                    RichText::new(lang.t("全局 RGB 亮度", "Global RGB Brightness"))
                        .strong()
                        .size(12.5)
                        .color(p.text_secondary),
                );
                let pct_badge = format!("{}%", self.form.rgb_brightness);
                draw_pill(ui, &pct_badge, p.violet, p.badge_bg_alpha);

                let prev_live = self.live_preview_enabled;
                ui.checkbox(
                    &mut self.live_preview_enabled,
                    lang.t("调节时自动实时预览", "Live RAM preview while editing"),
                )
                .on_hover_text(lang.t(
                    "可选开关（默认关闭）：开启后调整参数会自动以 160ms 防抖发送内存预览（不写 Flash），方便边拖边看灯光效果。",
                    "Optional (off by default): debounces edits by 160ms and previews in RAM without writing Flash.",
                ));
                if !prev_live && self.live_preview_enabled {
                    self.last_live_preview_form = self.form.clone();
                    self.live_preview_due = None;
                }
            });

            ui.add_space(6.0);

            // Responsive slider strictly bounded to explicit inner_w
            ui.horizontal(|ui| {
                let slider_w = (inner_w - 72.0).clamp(90.0, 520.0);
                ui.spacing_mut().slider_width = slider_w;
                ui.add(
                    Slider::new(&mut self.form.rgb_brightness, 0..=100)
                        .suffix("%")
                        .clamping(egui::SliderClamping::Always),
                );
            });

            ui.add_space(6.0);

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
                for (lbl_zh, lbl_en, pct) in [
                    ("关闭", "Off", 0u8),
                    ("10%", "10%", 10),
                    ("25%", "25%", 25),
                    ("50% 原厂", "50% Stock", 50),
                    ("75%", "75%", 75),
                    ("100% 全亮", "100% Max", 100),
                ] {
                    let active = self.form.rgb_brightness == pct;
                    if preset_button(ui, lang.t(lbl_zh, lbl_en), active, p).clicked() {
                        self.form.rgb_brightness = pct;
                    }
                }
            });
        })
    }

    fn draw_log_panel(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, card_w: f32) -> Rect {
        let lang = self.lang;
        let now = Instant::now();
        let copied_active = self.copied_feedback_until.is_some_and(|t| now < t);
        if copied_active {
            ctx.request_repaint_after(Duration::from_millis(250));
        } else {
            self.copied_feedback_until = None;
        }

        show_card(ui, p, card_w, |ui, inner_w| {
            ui.horizontal(|ui| {
                let arrow = if self.log_expanded { "▾" } else { "▸" };
                let title = match lang {
                    Lang::Zh => format!("{arrow} 通信日志 ({})", self.logs.len()),
                    Lang::En => format!("{arrow} Communication Log ({})", self.logs.len()),
                };
                if ui
                    .add(
                        Button::new(
                            RichText::new(title)
                                .size(13.0)
                                .strong()
                                .color(p.text_primary),
                        )
                        .frame(false),
                    )
                    .clicked()
                {
                    self.log_expanded = !self.log_expanded;
                    if self.log_expanded {
                        self.has_unread_error_log = false;
                    }
                }

                if self.has_unread_error_log && !self.log_expanded {
                    draw_tiny_dot(ui, p.danger);
                }

                if !self.log_expanded && inner_w >= 380.0 {
                    if let Some(last) = self.logs.back() {
                        let preview_w = (inner_w - 235.0).max(0.0);
                        if preview_w > 60.0 {
                            ui.allocate_ui_with_layout(
                                Vec2::new(preview_w, 20.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_max_width(preview_w);
                                    ui.add(
                                        Label::new(
                                            RichText::new(last)
                                                .size(11.5)
                                                .color(log_line_color(last, p)),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(last);
                                },
                            );
                        }
                    }
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(!self.logs.is_empty(), Button::new(lang.t("清空", "Clear")).small())
                        .clicked()
                    {
                        self.logs.clear();
                        self.has_unread_error_log = false;
                    }
                    let copy_label = if copied_active {
                        lang.t("已复制", "Copied")
                    } else {
                        lang.t("复制", "Copy")
                    };
                    if ui
                        .add_enabled(!self.logs.is_empty(), Button::new(copy_label).small())
                        .on_hover_text(lang.t("复制全部日志到剪贴板", "Copy all logs to clipboard"))
                        .clicked()
                    {
                        let all = self.logs.iter().cloned().collect::<Vec<_>>().join("\n");
                        ctx.copy_text(all);
                        self.copied_feedback_until = Some(Instant::now() + Duration::from_secs(2));
                    }
                });
            });

            if self.log_expanded {
                ui.add_space(8.0);
                let dynamic_max_h = (ctx.screen_rect().height() * 0.28).clamp(110.0, 260.0);
                let box_inner_w = (inner_w - 16.0).max(120.0);
                Frame::NONE
                    .fill(p.subcard_bg)
                    .stroke(Stroke::new(1.0_f32, p.subtle_stroke))
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        ui.set_min_width(box_inner_w);
                        ui.set_max_width(box_inner_w);
                        ScrollArea::vertical()
                            .min_scrolled_height(95.0)
                            .max_height(dynamic_max_h)
                            .stick_to_bottom(true)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.set_max_width((box_inner_w - 14.0).max(100.0));
                                for line in &self.logs {
                                    ui.add(
                                        Label::new(
                                            RichText::new(line)
                                                .monospace()
                                                .size(11.5)
                                                .color(log_line_color(line, p)),
                                        )
                                        .wrap(),
                                    );
                                }
                            });
                    });
            }
        })
    }

    fn draw_footer_action_bar(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette) {
        let lang = self.lang;
        let can_send = self.connected && !self.busy;
        let has_unsaved = self
            .last_state
            .as_ref()
            .is_some_and(|st| !self.form.matches_state(st));

        let reset_confirm_rem = if let Some(deadline) = self.reset_confirm_until {
            let now = Instant::now();
            if now >= deadline {
                self.reset_confirm_until = None;
                None
            } else {
                ctx.request_repaint_after(Duration::from_millis(200));
                Some(deadline.saturating_duration_since(now).as_secs() + 1)
            }
        } else {
            None
        };

        let draw_primary_actions = |ui: &mut Ui, app: &mut T3ProApp| {
            let save_btn = Button::new(
                RichText::new(lang.t("应用并保存到手柄 Flash", "Apply & Save to Flash"))
                    .strong()
                    .color(p.accent_text),
            )
            .fill(if can_send {
                p.accent
            } else {
                p.accent.gamma_multiply(0.45)
            })
            .corner_radius(CornerRadius::same(7))
            .min_size(Vec2::new(158.0, 32.0));

            if ui
                .add_enabled(can_send, save_btn)
                .on_hover_text(lang.t(
                    "将当前所有参数应用并永久写入手柄 Flash (Ctrl+S)",
                    "Apply all settings and persist to controller Flash (Ctrl+S)",
                ))
                .clicked()
            {
                app.reset_confirm_until = None;
                app.trigger_apply(true, false);
            }

            let preview_btn = Button::new(lang.t("仅内存实时预览", "Preview in RAM"))
                .corner_radius(CornerRadius::same(7))
                .min_size(Vec2::new(118.0, 32.0));
            if ui
                .add_enabled(can_send, preview_btn)
                .on_hover_text(lang.t(
                    "立即在手柄内存中生效，不写入 Flash，断电后恢复",
                    "Apply immediately in RAM without writing Flash (reverts on power cycle)",
                ))
                .clicked()
            {
                app.reset_confirm_until = None;
                app.trigger_apply(false, false);
            }

            if has_unsaved {
                draw_pill(ui, lang.t("有未应用修改", "Unsaved Edits"), p.warn, p.badge_bg_alpha);
                if let Some(st) = app.last_state.clone() {
                    if ui
                        .add(
                            Button::new(
                                RichText::new(lang.t("还原", "Revert"))
                                    .size(12.0)
                                    .color(p.text_secondary),
                            )
                            .corner_radius(CornerRadius::same(6))
                            .min_size(Vec2::new(46.0, 28.0)),
                        )
                        .on_hover_text(lang.t(
                            "放弃当前未应用的修改，还原为手柄当前配置",
                            "Discard unsaved edits and restore current controller values",
                        ))
                        .clicked()
                    {
                        app.form = FormConfig::from_state(&st);
                        app.last_live_preview_form = app.form.clone();
                        app.live_preview_due = None;
                    }
                }
            } else if app.memory_preview_unflashed && app.connected {
                draw_pill(
                    ui,
                    lang.t("仅内存预览，尚未保存 Flash", "RAM preview only (unsaved)"),
                    p.info,
                    p.badge_bg_alpha,
                );
            }
        };

        let draw_reset_controls = |ui: &mut Ui, app: &mut T3ProApp| {
            if let Some(rem_secs) = reset_confirm_rem {
                let confirm_txt = match lang {
                    Lang::Zh => format!("确认恢复默认? ({rem_secs}s)"),
                    Lang::En => format!("Confirm Reset? ({rem_secs}s)"),
                };
                let confirm_btn = Button::new(RichText::new(confirm_txt).strong().color(Color32::WHITE))
                    .fill(p.danger)
                    .corner_radius(CornerRadius::same(7))
                    .min_size(Vec2::new(140.0, 32.0));

                if ui.add_enabled(can_send, confirm_btn).clicked() {
                    app.reset_confirm_until = None;
                    app.worker.send(WorkerCmd::ResetDefaults);
                }

                if ui
                    .add(
                        Button::new(lang.t("取消", "Cancel"))
                            .corner_radius(CornerRadius::same(7))
                            .min_size(Vec2::new(46.0, 32.0)),
                    )
                    .clicked()
                {
                    app.reset_confirm_until = None;
                }
            } else {
                let reset_btn = Button::new(
                    RichText::new(lang.t("恢复增强版默认", "Reset Defaults")).color(p.danger),
                )
                .corner_radius(CornerRadius::same(7))
                .min_size(Vec2::new(112.0, 32.0));
                if ui
                    .add_enabled(can_send, reset_btn)
                    .on_hover_text(lang.t(
                        "将固件配置重置为增强版默认值（需二次点击确认）",
                        "Reset controller settings to custom firmware defaults (click twice to confirm)",
                    ))
                    .clicked()
                {
                    app.reset_confirm_until = Some(Instant::now() + RESET_CONFIRM_TIMEOUT);
                }
            }
        };

        let wide_threshold = if has_unsaved
            || reset_confirm_rem.is_some()
            || (self.memory_preview_unflashed && self.connected)
        {
            810.0
        } else {
            660.0
        };

        if ui.available_width() >= wide_threshold {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                draw_primary_actions(ui, self);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                    draw_reset_controls(ui, self);
                });
            });
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                draw_primary_actions(ui, self);
                draw_reset_controls(ui, self);
            });
        }
    }

    /// Core frame render shared by `eframe::App::update` and headless layout verification tests.
    /// Returns the bounding rectangles of all top-level cards rendered this frame.
    fn render_ui(&mut self, ctx: &egui::Context) -> Vec<Rect> {
        if !self.initial_connect_sent {
            self.initial_connect_sent = true;
            self.worker.send(WorkerCmd::Connect);
        }
        if !self.dwm_initialized {
            self.dwm_initialized = true;
            apply_win32_dwm_attrs(self.dark_mode, i18n::window_title(self.lang));
        }

        self.handle_shortcuts(ctx);
        if (self.ui_zoom - self.applied_zoom).abs() > 0.001 {
            ctx.set_zoom_factor(self.ui_zoom);
            self.applied_zoom = self.ui_zoom;
        }

        self.process_worker_events();
        let palette = Palette::for_theme(self.dark_mode);
        let has_unsaved = self
            .last_state
            .as_ref()
            .is_some_and(|st| !self.form.matches_state(st));

        // 1. Fixed Header Bar
        egui::TopBottomPanel::top("header_bar")
            .frame(
                Frame::NONE
                    .fill(palette.header_bg)
                    .stroke(Stroke::new(1.0_f32, palette.card_stroke))
                    .inner_margin(Margin::symmetric(14, 9)),
            )
            .show(ctx, |ui| {
                self.draw_header_bar(ui, ctx, &palette);
            });

        // 2. Fixed Footer Action Bar
        let footer_stroke = if has_unsaved {
            Stroke::new(1.5_f32, palette.warn)
        } else {
            Stroke::new(1.0_f32, palette.card_stroke)
        };
        egui::TopBottomPanel::bottom("action_footer")
            .frame(
                Frame::NONE
                    .fill(palette.header_bg)
                    .stroke(footer_stroke)
                    .inner_margin(Margin::symmetric(14, 9)),
            )
            .show(ctx, |ui| {
                self.draw_footer_action_bar(ui, ctx, &palette);
            });

        // 3. Scrollable Responsive Central Content Area (Explicit Top-Down Width Budget)
        let mut card_rects = Vec::with_capacity(5);
        egui::CentralPanel::default()
            .frame(
                Frame::NONE
                    .fill(palette.panel_bg)
                    .inner_margin(Margin::symmetric(12, 12)),
            )
            .show(ctx, |ui| {
                // CRITICAL: Read true viewport width BEFORE entering ScrollArea so shrinking the
                // window immediately and synchronously resizes every inner card with zero lag/clipping.
                let viewport_w = ui.available_width();
                let usable_w = (viewport_w - SCROLLBAR_RESERVE).max(220.0);
                let use_two_col = usable_w >= TWO_COL_MIN_WIDTH;
                let max_w = if use_two_col {
                    TWO_COL_MAX_WIDTH
                } else {
                    SINGLE_COL_MAX_WIDTH
                };
                let content_w = usable_w.min(max_w).floor();
                let side_pad = ((usable_w - content_w) * 0.5).max(0.0).floor();

                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            if side_pad > 0.5 {
                                ui.add_space(side_pad);
                            }
                            ui.allocate_ui_with_layout(
                                Vec2::new(content_w, 0.0),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    ui.set_min_width(content_w);
                                    ui.set_max_width(content_w);

                                    card_rects.push(self.draw_telemetry_card(ui, &palette, content_w));
                                    ui.add_space(10.0);

                                    if use_two_col {
                                        let gap = 12.0;
                                        let col_w = ((content_w - gap) * 0.5).floor();
                                        ui.horizontal_top(|ui| {
                                            ui.spacing_mut().item_spacing.x = gap;
                                            ui.allocate_ui_with_layout(
                                                Vec2::new(col_w, 0.0),
                                                Layout::top_down(Align::Min),
                                                |ui| {
                                                    ui.set_min_width(col_w);
                                                    ui.set_max_width(col_w);
                                                    card_rects.push(
                                                        self.draw_power_timers_card(
                                                            ui, &palette, col_w,
                                                        ),
                                                    );
                                                    ui.add_space(10.0);
                                                    card_rects.push(
                                                        self.draw_rgb_card(ui, &palette, col_w),
                                                    );
                                                },
                                            );
                                            ui.allocate_ui_with_layout(
                                                Vec2::new(col_w, 0.0),
                                                Layout::top_down(Align::Min),
                                                |ui| {
                                                    ui.set_min_width(col_w);
                                                    ui.set_max_width(col_w);
                                                    card_rects.push(
                                                        self.draw_battery_gauge_card(
                                                            ui, &palette, col_w,
                                                        ),
                                                    );
                                                },
                                            );
                                        });
                                    } else {
                                        card_rects.push(
                                            self.draw_power_timers_card(ui, &palette, content_w),
                                        );
                                        ui.add_space(10.0);
                                        card_rects.push(
                                            self.draw_battery_gauge_card(ui, &palette, content_w),
                                        );
                                        ui.add_space(10.0);
                                        card_rects.push(
                                            self.draw_rgb_card(ui, &palette, content_w),
                                        );
                                    }

                                    ui.add_space(10.0);
                                    card_rects.push(
                                        self.draw_log_panel(ui, ctx, &palette, content_w),
                                    );
                                    ui.add_space(4.0);
                                },
                            );
                        });
                    });
            });

        self.tick_live_preview(ctx);
        card_rects
    }
}

impl eframe::App for T3ProApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let _ = self.render_ui(ctx);
    }
}

fn card_frame(p: &Palette) -> Frame {
    Frame::NONE
        .fill(p.card_bg)
        .stroke(Stroke::new(1.0_f32, p.card_stroke))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(CARD_MARGIN_X, CARD_MARGIN_Y))
}

fn subcard_frame(p: &Palette) -> Frame {
    Frame::NONE
        .fill(p.subcard_bg)
        .stroke(Stroke::new(1.0_f32, p.subtle_stroke))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(SUBCARD_MARGIN_X, SUBCARD_MARGIN_Y))
}

/// Render a card whose total outer width is strictly locked to `outer_w` with isolated top-down layout.
fn show_card(
    ui: &mut Ui,
    p: &Palette,
    outer_w: f32,
    add_contents: impl FnOnce(&mut Ui, f32),
) -> Rect {
    let inner_w = (outer_w - (CARD_MARGIN_X as f32) * 2.0).max(160.0);
    ui.allocate_ui_with_layout(
        Vec2::new(outer_w, 0.0),
        Layout::top_down(Align::Min),
        |ui| {
            ui.set_min_width(outer_w);
            ui.set_max_width(outer_w);
            card_frame(p)
                .show(ui, |ui| {
                    ui.set_min_width(inner_w);
                    ui.set_max_width(inner_w);
                    add_contents(ui, inner_w);
                })
                .response
                .rect
        },
    )
    .inner
}

/// Render a recessed subcard whose total outer width is strictly locked to `outer_w` with isolated top-down layout.
fn show_subcard(
    ui: &mut Ui,
    p: &Palette,
    outer_w: f32,
    add_contents: impl FnOnce(&mut Ui, f32),
) -> Rect {
    let inner_w = (outer_w - (SUBCARD_MARGIN_X as f32) * 2.0).max(120.0);
    ui.allocate_ui_with_layout(
        Vec2::new(outer_w, 0.0),
        Layout::top_down(Align::Min),
        |ui| {
            ui.set_min_width(outer_w);
            ui.set_max_width(outer_w);
            subcard_frame(p)
                .show(ui, |ui| {
                    ui.set_min_width(inner_w);
                    ui.set_max_width(inner_w);
                    add_contents(ui, inner_w);
                })
                .response
                .rect
        },
    )
    .inner
}

fn toolbar_button<'a>(text: &'a str, active: bool, p: &Palette) -> Button<'a> {
    let mut btn = Button::new(RichText::new(text).size(12.0).color(if active {
        p.accent_text
    } else {
        p.text_primary
    }))
    .corner_radius(CornerRadius::same(6))
    .min_size(Vec2::new(0.0, 24.0));
    if active {
        btn = btn.fill(p.accent).stroke(Stroke::new(1.0_f32, p.accent));
    }
    btn
}

fn draw_accent_bar(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(3.5, 16.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(2), color);
}

fn draw_tiny_dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(8.0, 12.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.2, color);
}

fn draw_status_dot(ui: &mut Ui, color: Color32, glowing: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(14.0, 16.0), Sense::hover());
    let c = rect.center();
    if glowing {
        let halo = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 60);
        ui.painter().circle_filled(c, 6.5, halo);
    }
    ui.painter().circle_filled(c, 4.0, color);
}

fn draw_help_badge(ui: &mut Ui, tip: &str, p: &Palette) {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(16.0, 16.0), Sense::hover());
    let c = rect.center();
    ui.painter()
        .circle(c, 7.0, p.subcard_bg, Stroke::new(1.0_f32, p.card_stroke));
    ui.painter().text(
        c,
        egui::Align2::CENTER_CENTER,
        "?",
        FontId::new(10.5, FontFamily::Proportional),
        p.text_muted,
    );
    resp.on_hover_text(tip);
}

fn draw_card_header(
    ui: &mut Ui,
    accent: Color32,
    title: &str,
    subtitle: Option<&str>,
    tooltip: Option<&str>,
    p: &Palette,
) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(7.0, 4.0);
        draw_accent_bar(ui, accent);
        ui.label(
            RichText::new(title)
                .size(14.5)
                .strong()
                .color(p.text_primary),
        );
        if let Some(sub) = subtitle {
            ui.label(RichText::new(sub).size(11.5).color(p.text_muted));
        }
        if let Some(tip) = tooltip {
            draw_help_badge(ui, tip, p);
        }
    });
}

/// Crisp vector-icon button for switching dark/light theme without font-dependent emoji boxes.
fn draw_theme_toggle_button(ui: &mut Ui, dark_mode: bool, lang: Lang, p: &Palette) -> egui::Response {
    let label = if dark_mode {
        lang.t("浅色", "Light")
    } else {
        lang.t("深色", "Dark")
    };
    let desired = Vec2::new(58.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    let bg = if resp.hovered() {
        ui.visuals().widgets.hovered.bg_fill
    } else {
        ui.visuals().widgets.inactive.bg_fill
    };
    let fg = p.text_primary;

    let painter = ui.painter_at(rect);
    painter.rect(
        rect,
        CornerRadius::same(6),
        bg,
        Stroke::new(1.0_f32, p.card_stroke),
        egui::StrokeKind::Inside,
    );

    let ic = Pos2::new(rect.left() + 13.0, rect.center().y);
    if dark_mode {
        let sun_col = p.warn;
        painter.circle_filled(ic, 3.0, sun_col);
        for k in 0..8 {
            let ang = (k as f32) * std::f32::consts::FRAC_PI_4;
            let dir = Vec2::new(ang.cos(), ang.sin());
            painter.line_segment([ic + dir * 4.4, ic + dir * 6.0], Stroke::new(1.2_f32, sun_col));
        }
    } else {
        let moon_col = p.indigo;
        painter.circle_filled(ic, 4.8, moon_col);
        painter.circle_filled(ic + Vec2::new(2.2, -1.6), 3.8, bg);
    }

    painter.text(
        Pos2::new(rect.left() + 23.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        FontId::new(11.5, FontFamily::Proportional),
        fg,
    );
    resp
}

fn draw_pill(ui: &mut Ui, text: &str, color: Color32, bg_alpha: u8) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), bg_alpha);
    Frame::NONE
        .fill(bg)
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 95),
        ))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.0).strong().color(color));
        });
}

fn preset_button(ui: &mut Ui, label: &str, active: bool, p: &Palette) -> egui::Response {
    let mut btn = Button::new(RichText::new(label).size(11.5).color(if active {
        p.accent_text
    } else {
        p.text_primary
    }))
    .corner_radius(CornerRadius::same(6))
    .min_size(Vec2::new(40.0, 22.0));

    if active {
        btn = btn.fill(p.accent).stroke(Stroke::new(1.0_f32, p.accent));
    }
    ui.add(btn)
}

/// Responsive full-width battery bar strictly sized to `width`.
fn draw_battery_bar(
    ui: &mut Ui,
    width: f32,
    pct: Option<u8>,
    fill_color: Color32,
    threshold_ticks: Option<[u8; 4]>,
    p: &Palette,
) {
    let total_w = width.max(80.0);
    let cap_w = 4.0;
    let body_w = (total_w - cap_w - 2.0).max(60.0);
    let bar_h = 16.0;
    let (full_rect, _resp) = ui.allocate_exact_size(Vec2::new(total_w, bar_h), Sense::hover());
    let body_rect = Rect::from_min_size(full_rect.min, Vec2::new(body_w, bar_h));
    let cap_rect = Rect::from_min_size(
        Pos2::new(body_rect.right() + 1.5, body_rect.center().y - 4.0),
        Vec2::new(cap_w, 8.0),
    );
    let painter = ui.painter_at(full_rect);

    painter.rect(
        body_rect,
        CornerRadius::same(6),
        p.led_tray_bg,
        Stroke::new(1.0_f32, p.led_tray_stroke),
        egui::StrokeKind::Inside,
    );
    painter.rect_filled(cap_rect, CornerRadius::same(2), p.led_tray_stroke);

    let inner = body_rect.shrink(2.0);
    if let Some(val) = pct {
        let frac = (val.min(100) as f32) / 100.0;
        if frac > 0.0 {
            let fill_w = (inner.width() * frac).max(6.0).min(inner.width());
            let fill_rect = Rect::from_min_size(inner.min, Vec2::new(fill_w, inner.height()));
            painter.rect_filled(fill_rect, CornerRadius::same(4), fill_color);

            let sheen_rect = Rect::from_min_size(
                fill_rect.min + Vec2::new(1.0, 1.0),
                Vec2::new((fill_w - 2.0).max(0.0), (inner.height() * 0.35).max(2.0)),
            );
            let sheen = Color32::from_rgba_unmultiplied(255, 255, 255, 45);
            painter.rect_filled(sheen_rect, CornerRadius::same(3), sheen);
        }
    }

    if let Some(ticks) = threshold_ticks {
        let tick_col = Color32::from_rgba_unmultiplied(255, 255, 255, 72);
        for t in ticks {
            let x = inner.left() + inner.width() * ((t.min(99) as f32) / 100.0);
            painter.line_segment(
                [Pos2::new(x, inner.top() + 1.0), Pos2::new(x, inner.bottom() - 1.0)],
                Stroke::new(1.0_f32, tick_col),
            );
        }
    }
}

/// Visual 5-segment gauge bar strictly sized to `width`.
#[allow(clippy::too_many_arguments)]
fn draw_threshold_preview_bar(
    ui: &mut Ui,
    width: f32,
    raw_t1: u8,
    raw_t2: u8,
    raw_t3: u8,
    raw_t4: u8,
    current_pct: Option<u8>,
    lang: Lang,
    p: &Palette,
) {
    let (t1, t2, t3, t4) = clamp_thresholds_monotonic(raw_t1, raw_t2, raw_t3, raw_t4);
    let total_w = width.max(120.0);
    let total_h = if current_pct.is_some() { 30.0 } else { 22.0 };
    let (full_rect, resp) = ui.allocate_exact_size(Vec2::new(total_w, total_h), Sense::hover());

    let bar_top = if current_pct.is_some() {
        full_rect.top() + 9.0
    } else {
        full_rect.top() + 2.0
    };
    let bar_rect = Rect::from_min_max(
        Pos2::new(full_rect.left(), bar_top),
        Pos2::new(full_rect.right(), bar_top + 18.0),
    );
    let painter = ui.painter_at(full_rect.expand(2.0));

    let segs: [(u8, u8, &str, Color32); 5] = [
        (0, t1, lang.t("闪", "Low"), p.danger),
        (t1, t2, lang.t("1格", "1L"), Color32::from_rgb(249, 115, 22)),
        (t2, t3, lang.t("2格", "2L"), p.warn),
        (t3, t4, lang.t("3格", "3L"), p.info),
        (t4, 100, lang.t("4格", "4L"), p.success),
    ];

    painter.rect(
        bar_rect,
        CornerRadius::same(5),
        p.subcard_bg,
        Stroke::new(1.0_f32, p.card_stroke),
        egui::StrokeKind::Inside,
    );

    let inner = bar_rect.shrink(1.5);
    for (idx, (lo, hi, tag, col)) in segs.iter().enumerate() {
        let x0 = inner.left() + inner.width() * ((*lo as f32) / 100.0);
        let x1 = inner.left() + inner.width() * ((*hi as f32) / 100.0);
        let seg_rect = Rect::from_min_max(Pos2::new(x0, inner.top()), Pos2::new(x1, inner.bottom()));
        let fill = Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 155);
        let cr = match idx {
            0 => CornerRadius {
                nw: 4,
                sw: 4,
                ne: 0,
                se: 0,
            },
            4 => CornerRadius {
                nw: 0,
                sw: 0,
                ne: 4,
                se: 4,
            },
            _ => CornerRadius::ZERO,
        };
        painter.rect_filled(seg_rect, cr, fill);
        if idx > 0 {
            painter.line_segment(
                [Pos2::new(x0, inner.top()), Pos2::new(x0, inner.bottom())],
                Stroke::new(1.0_f32, p.card_bg),
            );
        }
        if seg_rect.width() >= 26.0 {
            painter.text(
                seg_rect.center(),
                egui::Align2::CENTER_CENTER,
                *tag,
                FontId::new(10.0, FontFamily::Proportional),
                Color32::WHITE,
            );
        }
    }

    if let Some(pct) = current_pct {
        let px = inner.left() + inner.width() * ((pct.min(100) as f32) / 100.0);
        let tri = vec![
            Pos2::new(px, bar_rect.top() - 1.0),
            Pos2::new(px - 4.5, bar_rect.top() - 7.5),
            Pos2::new(px + 4.5, bar_rect.top() - 7.5),
        ];
        painter.add(egui::Shape::convex_polygon(
            tri,
            p.text_primary,
            Stroke::NONE,
        ));
    }

    resp.on_hover_text(match lang {
        Lang::Zh => format!(
            "电量分段映射预览（固件内置 ±2% 滞回 + 1.5s 防抖）：\n• 低电闪: 0% ~ {}%\n• 1 格: {}% ~ {}%\n• 2 格: {}% ~ {}%\n• 3 格: {}% ~ {}%\n• 4 格: {}% ~ 100%",
            t1.saturating_sub(1),
            t1,
            t2.saturating_sub(1),
            t2,
            t3.saturating_sub(1),
            t3,
            t4.saturating_sub(1),
            t4
        ),
        Lang::En => format!(
            "LED Threshold Map (±2% hysteresis + 1.5s debounce):\n• Low Blink: 0% – {}%\n• 1 LED: {}% – {}%\n• 2 LEDs: {}% – {}%\n• 3 LEDs: {}% – {}%\n• 4 LEDs: {}% – 100%",
            t1.saturating_sub(1),
            t1,
            t2.saturating_sub(1),
            t2,
            t3.saturating_sub(1),
            t3,
            t4.saturating_sub(1),
            t4
        ),
    });
}

fn lighten_color(c: Color32, t: f32) -> Color32 {
    let blend = |ch: u8| -> u8 {
        ((ch as f32) + (255.0 - (ch as f32)) * t)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    Color32::from_rgb(blend(c.r()), blend(c.g()), blend(c.b()))
}

fn draw_indicator_led_strip(
    ui: &mut Ui,
    led_mask: u8,
    led_color: Color32,
    width: f32,
    lang: Lang,
    p: &Palette,
) {
    let desired = Vec2::new(width, 30.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter_at(rect.expand(6.0));

    painter.rect(
        rect,
        CornerRadius::same(8),
        p.led_tray_bg,
        Stroke::new(1.0_f32, p.led_tray_stroke),
        egui::StrokeKind::Inside,
    );

    let pad_x = 12.0;
    let gap = 9.0;
    let led_w = ((rect.width() - pad_x * 2.0 - gap * 3.0) / 4.0).max(16.0);
    let led_h = 11.0;
    let total_w = led_w * 4.0 + gap * 3.0;
    let start_x = rect.center().x - total_w * 0.5;
    let y = rect.center().y - led_h * 0.5;

    let halo_outer = Color32::from_rgba_unmultiplied(led_color.r(), led_color.g(), led_color.b(), 44);
    let halo_inner = Color32::from_rgba_unmultiplied(led_color.r(), led_color.g(), led_color.b(), 98);
    let border_col = lighten_color(led_color, 0.45);
    let core_rgb = lighten_color(led_color, 0.78);
    let core_col = Color32::from_rgba_unmultiplied(core_rgb.r(), core_rgb.g(), core_rgb.b(), 230);

    for (i, &bit) in BLUE_LED_BITS.iter().enumerate() {
        let lit = (led_mask & bit) != 0;
        let x = start_x + (i as f32) * (led_w + gap);
        let led_rect = Rect::from_min_size(Pos2::new(x, y), Vec2::new(led_w, led_h));

        if lit {
            painter.rect_filled(led_rect.expand(4.5), CornerRadius::same(8), halo_outer);
            painter.rect_filled(led_rect.expand(2.2), CornerRadius::same(6), halo_inner);
            painter.rect(
                led_rect,
                CornerRadius::same(5),
                led_color,
                Stroke::new(1.0_f32, border_col),
                egui::StrokeKind::Inside,
            );
            let core = Rect::from_center_size(
                led_rect.center() - Vec2::new(0.0, 1.5),
                Vec2::new((led_w - 10.0).max(5.0), 3.0),
            );
            painter.rect_filled(core, CornerRadius::same(2), core_col);
        } else {
            painter.rect(
                led_rect,
                CornerRadius::same(5),
                p.led_off_fill,
                Stroke::new(1.0_f32, p.led_off_stroke),
                egui::StrokeKind::Inside,
            );
        }
    }

    resp.on_hover_ui(|ui| {
        ui.label(format!("{}: 0x{led_mask:02X}", lang.t("LED 位掩码", "LED Bitmask")));
        let states: Vec<String> = BLUE_LED_BITS
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                format!(
                    "LED{} (0x{:02X}): {}",
                    i + 1,
                    b,
                    if (led_mask & b) != 0 {
                        lang.t("亮", "ON")
                    } else {
                        lang.t("灭", "OFF")
                    }
                )
            })
            .collect();
        ui.label(states.join("  |  "));
    });
}

fn log_line_color(line: &str, p: &Palette) -> Color32 {
    let lower = line.to_ascii_lowercase();
    if line.contains("失败")
        || line.contains("断开")
        || line.contains("错误")
        || lower.contains("failed")
        || lower.contains("disconnect")
        || lower.contains("error")
        || lower.contains("timeout")
        || lower.contains("unsupported")
    {
        p.danger
    } else if line.contains("连接成功")
        || line.contains("已应用")
        || line.contains("已恢复")
        || line.contains("Connected")
        || line.contains("Applied")
        || line.contains("Restored")
    {
        p.success
    } else if line.contains("提示") || line.contains("预览") || lower.contains("preview") {
        p.info
    } else {
        p.text_muted
    }
}

fn apply_theme(ctx: &egui::Context, dark: bool) {
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    let p = Palette::for_theme(dark);
    visuals.panel_fill = p.panel_bg;
    visuals.window_fill = p.card_bg;
    visuals.extreme_bg_color = p.subcard_bg;
    visuals.widgets.noninteractive.bg_fill = p.card_bg;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.subtle_stroke);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);
    visuals.selection.bg_fill = p.accent;
    visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);

    ctx.set_visuals(visuals);

    ctx.style_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(9.0, 4.0);
        style.spacing.interact_size.y = 22.0;
        style.text_styles.insert(
            TextStyle::Body,
            FontId::new(13.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Button,
            FontId::new(12.5, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Small,
            FontId::new(11.5, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Monospace,
            FontId::new(11.5, FontFamily::Monospace),
        );
    });
}

#[cfg(target_os = "windows")]
fn apply_win32_dwm_attrs(dark: bool, window_title: &str) {
    use std::mem::size_of;
    use std::ptr::null;
    use windows_sys::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWCP_ROUND, DWMWA_USE_IMMERSIVE_DARK_MODE,
        DWMWA_WINDOW_CORNER_PREFERENCE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;

    let title: Vec<u16> = window_title
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let hwnd = FindWindowW(null(), title.as_ptr());
        if hwnd.is_null() {
            return;
        }
        let dark_val: i32 = if dark { 1 } else { 0 };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            &dark_val as *const _ as *const _,
            size_of::<i32>() as u32,
        );
        let corner: i32 = DWMWCP_ROUND as i32;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            &corner as *const _ as *const _,
            size_of::<i32>() as u32,
        );
    }
}

#[cfg(not(target_os = "windows"))]
fn apply_win32_dwm_attrs(_dark: bool, _window_title: &str) {}

#[cfg(target_os = "windows")]
fn current_hms() -> String {
    use std::mem::zeroed;
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;

    unsafe {
        let mut st: SYSTEMTIME = zeroed();
        GetLocalTime(&mut st);
        format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
    }
}

#[cfg(not(target_os = "windows"))]
fn current_hms() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    /// Headless multi-viewport resize test in BOTH Chinese and English:
    /// continuously shrinks viewport from 1360x820 down to 360x340 (equivalent to minimum 460x400
    /// window at 130% zoom) with full telemetry data, verifying every card synchronously shrinks
    /// inside viewport bounds with zero disappearing tiles.
    #[test]
    fn test_responsive_layout_no_clip_or_disappear_on_shrink() {
        for lang in [Lang::Zh, Lang::En] {
            let ctx = egui::Context::default();
            let lang_atom = Arc::new(AtomicU8::new(lang as u8));
            let mut app = T3ProApp::new_with_ctx(&ctx, None, lang, lang_atom);
            app.initial_connect_sent = true;
            app.connected = true;
            let dev = ConnectedDevice {
                pid: 0x103E,
                product: "GameSir T3 Pro".to_string(),
                mode_tag: lang.t("2.4G 接收器", "2.4G Dongle").to_string(),
                description: String::new(),
                out_len: 32,
                in_len: 64,
            };
            app.status_label = dev.description_for(lang);
            app.device = Some(dev);
            app.last_state = Some(CustomState {
                batt_pct: 14,
                batt_adc: 1720,
                status_bits: 0x88, // wireless_conn + STATUS_LOW_BATT_WARN
                led_mask: 0x04,
                host_vendor_pct: Some(14),
                host_proto_batt: Some(0x01),
                fw_proto_ver: 3,
                ..CustomState::default()
            });
            app.host_os_batt = Some(HostOsBattery {
                slot: 0,
                battery_type: 3,
                level: 2,
            });
            app.form.rgb_brightness = 80; // trigger unsaved badge + revert button
            app.log_expanded = true;

            let sizes = [
                (1360.0_f32, 820.0_f32), // auto 2-col wide
                (920.0, 720.0),          // auto 2-col narrow edge
                (860.0, 680.0),          // transition boundary
                (700.0, 560.0),          // single-col medium
                (540.0, 460.0),          // narrow single-col
                (460.0, 400.0),          // min window size
                (360.0, 340.0),          // min window @ ~130% zoom
            ];

            for (w, h) in sizes {
                let mut last_rects = Vec::new();
                // Run 2 frames per resize step so any stale ScrollArea/Frame state would surface
                for _ in 0..2 {
                    let raw = egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(w, h))),
                        ..Default::default()
                    };
                    let _ = ctx.run(raw, |ctx| {
                        last_rects = app.render_ui(ctx);
                    });
                }

                assert_eq!(last_rects.len(), 5, "all 5 cards must render at {w}x{h} ({lang:?})");
                for (idx, r) in last_rects.iter().enumerate() {
                    assert!(
                        r.width() >= 180.0 && r.height() >= 30.0,
                        "card #{idx} collapsed at {w}x{h} ({lang:?}): {r:?}"
                    );
                    assert!(
                        r.left() >= 0.0 && r.right() <= w + 1.0,
                        "card #{idx} overflowed horizontally at {w}x{h} ({lang:?}): {r:?} (viewport w={w})"
                    );
                }
            }
        }
    }

    #[test]
    fn test_low_bar_en_form_dirty_tracking() {
        let mut st = CustomState::default();
        assert!(!st.low_bar_en());
        let mut form = FormConfig::from_state(&st);
        assert!(form.matches_state(&st));

        // Toggling low_bar_en must mark unsaved and set FLAG_LOW_BAR_EN
        form.low_bar_en = true;
        assert!(!form.matches_state(&st));
        assert_eq!(form.effective_flags() & FLAG_LOW_BAR_EN, FLAG_LOW_BAR_EN);

        // Once firmware echoes FLAG_LOW_BAR_EN, form matches again
        st.flags |= FLAG_LOW_BAR_EN;
        assert!(form.matches_state(&st));
    }
}
