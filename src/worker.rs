//! Dedicated background HID I/O, resilient 1-second telemetry polling,
//! and automatic background reconnection thread.
//!
//! All Win32 HID & XInput operations execute strictly on this worker thread
//! so the egui UI render loop is never blocked.

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use eframe::egui;

use crate::hid::{query_xinput_host_battery, ConnectedDevice, HidError, HidTransport};
use crate::protocol::{
    build_get_packet, build_set_packet, CustomState, HostOsBattery, CMD_GET, CMD_SET,
    DEFAULT_CHG_BLINK_DIV, DEFAULT_FULL_V_OFF, DEFAULT_LOW_BLINK_DIV, DEFAULT_RGB_BRIGHTNESS,
    FLAG_BATT_LED_EN, SUB_OP_PREVIEW, SUB_OP_RESET, SUB_OP_SAVE,
};

/// Consecutive failed poll cycles allowed before declaring disconnected (tolerates 2.4G RF glitches).
const MAX_CONSECUTIVE_POLL_FAILURES: u8 = 3;
/// Auto-reconnect probe cadence while disconnected.
const AUTO_RECONNECT_INTERVAL: Duration = Duration::from_millis(2500);

#[derive(Debug, Clone)]
pub enum WorkerCmd {
    Connect,
    Refresh,
    Apply {
        save: bool,
        silent_preview: bool,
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
    },
    ResetDefaults,
    Shutdown,
}

#[derive(Debug, Clone)]
pub enum WorkerEvent {
    Busy(bool),
    Connected {
        device: ConnectedDevice,
        state: CustomState,
        host_os_batt: Option<HostOsBattery>,
    },
    Disconnected {
        status_label: String,
        log: Option<String>,
    },
    /// Background 1s auto-poll update (updates telemetry only, never overwrites form edits).
    Telemetry {
        state: CustomState,
        host_os_batt: Option<HostOsBattery>,
    },
    /// Explicit user Refresh / Apply / Reset response (updates both telemetry and form).
    ConfigSynced {
        state: CustomState,
        host_os_batt: Option<HostOsBattery>,
        log: String,
    },
    Log(String),
}

pub struct HidWorkerHandle {
    cmd_tx: Sender<WorkerCmd>,
    evt_rx: Receiver<WorkerEvent>,
    join: Option<JoinHandle<()>>,
}

impl HidWorkerHandle {
    pub fn spawn(ctx: egui::Context) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCmd>();
        let (evt_tx, evt_rx) = mpsc::channel::<WorkerEvent>();

        let join = thread::Builder::new()
            .name("t3pro-hid-worker".to_string())
            .spawn(move || worker_loop(cmd_rx, evt_tx, ctx))
            .expect("failed to spawn HID worker thread");

        Self {
            cmd_tx,
            evt_rx,
            join: Some(join),
        }
    }

    pub fn send(&self, cmd: WorkerCmd) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn drain_events(&self) -> Vec<WorkerEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.evt_rx.try_recv() {
            out.push(ev);
        }
        out
    }
}

impl Drop for HidWorkerHandle {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(WorkerCmd::Shutdown);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

fn emit(tx: &Sender<WorkerEvent>, ctx: &egui::Context, ev: WorkerEvent) {
    let _ = tx.send(ev);
    ctx.request_repaint();
}

/// Exchange with 1 silent retry on transient RF timeout.
fn exchange_with_retry(
    transport: &HidTransport,
    pkt: &[u8],
    expect_cmd_lo: u8,
    timeout: Duration,
) -> Result<CustomState, HidError> {
    match transport.exchange(pkt, expect_cmd_lo, timeout) {
        Ok(st) => Ok(st),
        Err(HidError::Transient(_)) => {
            thread::sleep(Duration::from_millis(120));
            transport.exchange(pkt, expect_cmd_lo, timeout)
        }
        Err(fatal) => Err(fatal),
    }
}

fn worker_loop(cmd_rx: Receiver<WorkerCmd>, evt_tx: Sender<WorkerEvent>, ctx: egui::Context) {
    let mut transport = HidTransport::new();
    let mut connected = false;
    let mut auto_reconnect_enabled = cfg!(target_os = "windows");
    let mut consecutive_poll_failures: u8 = 0;
    let poll_interval = Duration::from_secs(1);

    loop {
        let wait_dur = if connected {
            poll_interval
        } else if auto_reconnect_enabled {
            AUTO_RECONNECT_INTERVAL
        } else {
            Duration::from_secs(3600)
        };

        let next_cmd = match cmd_rx.recv_timeout(wait_dur) {
            Ok(cmd) => Some(cmd),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };

        match next_cmd {
            None => {
                if connected && transport.is_open() {
                    // Periodic 1s telemetry poll with silent retry + consecutive failure tolerance
                    let pkt = build_get_packet(transport.out_report_len());
                    match exchange_with_retry(&transport, &pkt, CMD_GET, Duration::from_millis(900))
                    {
                        Ok(st) => {
                            consecutive_poll_failures = 0;
                            let host_os_batt = query_xinput_host_battery();
                            emit(
                                &evt_tx,
                                &ctx,
                                WorkerEvent::Telemetry {
                                    state: st,
                                    host_os_batt,
                                },
                            );
                        }
                        Err(err) => {
                            let force_drop = matches!(err, HidError::Fatal { .. });
                            consecutive_poll_failures = consecutive_poll_failures.saturating_add(1);
                            if force_drop || consecutive_poll_failures >= MAX_CONSECUTIVE_POLL_FAILURES
                            {
                                connected = false;
                                consecutive_poll_failures = 0;
                                if err.is_stock_fw() {
                                    auto_reconnect_enabled = false;
                                }
                                transport.close();
                                emit(
                                    &evt_tx,
                                    &ctx,
                                    WorkerEvent::Disconnected {
                                        status_label: "连接已断开（后台自动重连中...）".to_string(),
                                        log: Some(format!("轮询断开：{}", err.message())),
                                    },
                                );
                            }
                            // Otherwise: transient RF drop (< 3 consecutive); keep handle warm & retry next tick!
                        }
                    }
                } else if !connected && auto_reconnect_enabled {
                    // Silent background auto-reconnect probe (never emits Busy or spams logs)
                    if let Ok(dev) = transport.connect() {
                        let pkt = build_get_packet(transport.out_report_len());
                        match transport.exchange(&pkt, CMD_GET, Duration::from_millis(900)) {
                            Ok(st) => {
                                connected = true;
                                consecutive_poll_failures = 0;
                                let host_os_batt = query_xinput_host_battery();
                                emit(
                                    &evt_tx,
                                    &ctx,
                                    WorkerEvent::Connected {
                                        device: dev,
                                        state: st,
                                        host_os_batt,
                                    },
                                );
                            }
                            Err(err) => {
                                if err.is_stock_fw() {
                                    auto_reconnect_enabled = false;
                                    emit(
                                        &evt_tx,
                                        &ctx,
                                        WorkerEvent::Log(err.message().to_string()),
                                    );
                                }
                                transport.close();
                            }
                        }
                    }
                }
            }
            Some(WorkerCmd::Shutdown) => {
                transport.close();
                break;
            }
            Some(WorkerCmd::Connect) => {
                emit(&evt_tx, &ctx, WorkerEvent::Busy(true));
                connected = false;
                consecutive_poll_failures = 0;
                auto_reconnect_enabled = cfg!(target_os = "windows");
                match transport.connect() {
                    Ok(dev) => {
                        let pkt = build_get_packet(transport.out_report_len());
                        match exchange_with_retry(
                            &transport,
                            &pkt,
                            CMD_GET,
                            Duration::from_millis(1200),
                        ) {
                            Ok(st) => {
                                connected = true;
                                let host_os_batt = query_xinput_host_battery();
                                emit(
                                    &evt_tx,
                                    &ctx,
                                    WorkerEvent::Connected {
                                        device: dev,
                                        state: st,
                                        host_os_batt,
                                    },
                                );
                            }
                            Err(err) => {
                                if err.is_stock_fw() {
                                    auto_reconnect_enabled = false;
                                }
                                transport.close();
                                emit(
                                    &evt_tx,
                                    &ctx,
                                    WorkerEvent::Disconnected {
                                        status_label: "未就绪（后台自动重连中...）".to_string(),
                                        log: Some(format!(
                                            "{}，但 {}",
                                            dev.description,
                                            err.message()
                                        )),
                                    },
                                );
                            }
                        }
                    }
                    Err(msg) => {
                        emit(
                            &evt_tx,
                            &ctx,
                            WorkerEvent::Disconnected {
                                status_label: if cfg!(target_os = "windows") {
                                    "未连接（自动等待手柄接入...）".to_string()
                                } else {
                                    "离线模式".to_string()
                                },
                                log: Some(msg),
                            },
                        );
                    }
                }
                emit(&evt_tx, &ctx, WorkerEvent::Busy(false));
            }
            Some(WorkerCmd::Refresh) => {
                if !connected || !transport.is_open() {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(true));
                    consecutive_poll_failures = 0;
                    auto_reconnect_enabled = cfg!(target_os = "windows");
                    match transport.connect() {
                        Ok(dev) => {
                            let pkt = build_get_packet(transport.out_report_len());
                            match exchange_with_retry(
                                &transport,
                                &pkt,
                                CMD_GET,
                                Duration::from_millis(1200),
                            ) {
                                Ok(st) => {
                                    connected = true;
                                    let host_os_batt = query_xinput_host_battery();
                                    emit(
                                        &evt_tx,
                                        &ctx,
                                        WorkerEvent::Connected {
                                            device: dev,
                                            state: st,
                                            host_os_batt,
                                        },
                                    );
                                }
                                Err(err) => {
                                    if err.is_stock_fw() {
                                        auto_reconnect_enabled = false;
                                    }
                                    transport.close();
                                    emit(
                                        &evt_tx,
                                        &ctx,
                                        WorkerEvent::Disconnected {
                                            status_label: "未就绪".to_string(),
                                            log: Some(format!(
                                                "{}，但 {}",
                                                dev.description,
                                                err.message()
                                            )),
                                        },
                                    );
                                }
                            }
                        }
                        Err(msg) => {
                            emit(
                                &evt_tx,
                                &ctx,
                                WorkerEvent::Disconnected {
                                    status_label: "未就绪".to_string(),
                                    log: Some(msg),
                                },
                            );
                        }
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(false));
                    continue;
                }

                emit(&evt_tx, &ctx, WorkerEvent::Busy(true));
                let pkt = build_get_packet(transport.out_report_len());
                match exchange_with_retry(&transport, &pkt, CMD_GET, Duration::from_millis(1200)) {
                    Ok(st) => {
                        consecutive_poll_failures = 0;
                        let host_os_batt = query_xinput_host_battery();
                        emit(
                            &evt_tx,
                            &ctx,
                            WorkerEvent::ConfigSynced {
                                state: st,
                                host_os_batt,
                                log: "已从手柄重新读取配置。".to_string(),
                            },
                        );
                    }
                    Err(err) => {
                        emit(
                            &evt_tx,
                            &ctx,
                            WorkerEvent::Log(format!("读取失败：{}", err.message())),
                        );
                    }
                }
                emit(&evt_tx, &ctx, WorkerEvent::Busy(false));
            }
            Some(WorkerCmd::Apply {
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
            }) => {
                if !connected || !transport.is_open() {
                    if !silent_preview {
                        emit(
                            &evt_tx,
                            &ctx,
                            WorkerEvent::Log("请先连接已刷入增强版固件的手柄。".to_string()),
                        );
                    }
                    continue;
                }
                if !silent_preview {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(true));
                }
                let sub_op = if save { SUB_OP_SAVE } else { SUB_OP_PREVIEW };
                let pkt = build_set_packet(
                    sub_op,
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
                    transport.out_report_len(),
                );
                match exchange_with_retry(&transport, &pkt, CMD_SET, Duration::from_millis(1200)) {
                    Ok(st) => {
                        consecutive_poll_failures = 0;
                        let host_os_batt = query_xinput_host_battery();
                        if silent_preview && !save {
                            // Live preview: update telemetry only, never overwrite in-progress form edits or spam logs.
                            emit(
                                &evt_tx,
                                &ctx,
                                WorkerEvent::Telemetry {
                                    state: st,
                                    host_os_batt,
                                },
                            );
                        } else {
                            let log = if save {
                                "已应用设置并触发写入手柄 Flash（约 1 秒内永久保存，断电不丢失）。"
                                    .to_string()
                            } else {
                                "已实时预览生效（仅内存生效，未写入 Flash）。".to_string()
                            };
                            emit(
                                &evt_tx,
                                &ctx,
                                WorkerEvent::ConfigSynced {
                                    state: st,
                                    host_os_batt,
                                    log,
                                },
                            );
                        }
                    }
                    Err(err) => {
                        let prefix = if silent_preview { "实时预览失败" } else { "写入失败" };
                        emit(
                            &evt_tx,
                            &ctx,
                            WorkerEvent::Log(format!("{prefix}：{}", err.message())),
                        );
                    }
                }
                if !silent_preview {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(false));
                }
            }
            Some(WorkerCmd::ResetDefaults) => {
                if !connected || !transport.is_open() {
                    emit(&evt_tx, &ctx, WorkerEvent::Log("请先连接手柄。".to_string()));
                    continue;
                }
                emit(&evt_tx, &ctx, WorkerEvent::Busy(true));
                let pkt = build_set_packet(
                    SUB_OP_RESET,
                    FLAG_BATT_LED_EN,
                    30,
                    10,
                    10,
                    25,
                    50,
                    75,
                    DEFAULT_CHG_BLINK_DIV,
                    DEFAULT_LOW_BLINK_DIV,
                    DEFAULT_RGB_BRIGHTNESS,
                    DEFAULT_FULL_V_OFF,
                    transport.out_report_len(),
                );
                match exchange_with_retry(&transport, &pkt, CMD_SET, Duration::from_millis(1200)) {
                    Ok(st) => {
                        consecutive_poll_failures = 0;
                        let host_os_batt = query_xinput_host_battery();
                        emit(
                            &evt_tx,
                            &ctx,
                            WorkerEvent::ConfigSynced {
                                state: st,
                                host_os_batt,
                                log: "已恢复增强版默认设置（30分钟休眠 / 4灯电量右→左 / 满电钳位 4.15V / RGB 50% / 充电及低电警示灯带关闭）并保存到 Flash。".to_string(),
                            },
                        );
                    }
                    Err(err) => {
                        emit(
                            &evt_tx,
                            &ctx,
                            WorkerEvent::Log(format!("重置失败：{}", err.message())),
                        );
                    }
                }
                emit(&evt_tx, &ctx, WorkerEvent::Busy(false));
            }
        }
    }
}
