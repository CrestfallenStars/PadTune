//! Native Windows HID transport (SetupAPI + HID + Win32 OVERLAPPED I/O)
//! plus dynamic Windows XInput host-battery probing (zero static DLL dependencies).
//!
//! Includes a non-Windows stub so `cargo test` and local checks work cleanly on Linux.

use crate::i18n::Lang;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ConnectedDevice {
    pub pid: u16,
    pub product: String,
    pub mode_tag: String,
    pub description: String,
    pub out_len: usize,
    pub in_len: usize,
}

impl ConnectedDevice {
    pub fn mode_tag_for(&self, lang: Lang) -> &'static str {
        if self.pid == crate::protocol::DONGLE_PID {
            lang.t("2.4G 接收器", "2.4G Dongle")
        } else {
            lang.t("有线 USB", "Wired USB")
        }
    }

    pub fn description_for(&self, lang: Lang) -> String {
        let mode = self.mode_tag_for(lang);
        format!(
            "{} {} (PID=0x{:04X}, '{}')",
            lang.t("已连接", "Connected"),
            mode,
            self.pid,
            self.product
        )
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum HidError {
    /// Transient timeout / RF drop: handle is still valid, caller may retry without closing.
    Transient(String),
    /// Fatal handle / device error or incompatible stock firmware: handle must be closed.
    Fatal { msg: String, stock_fw: bool },
}

impl HidError {
    pub fn message(&self) -> &str {
        match self {
            HidError::Transient(m) => m,
            HidError::Fatal { msg, .. } => msg,
        }
    }

    pub fn is_stock_fw(&self) -> bool {
        matches!(self, HidError::Fatal { stock_fw: true, .. })
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::{ConnectedDevice, HidError};
    use crate::protocol::{
        is_idle_zero_packet, is_stock_unknown_reply, parse_reply_packet, CustomState,
        HostOsBattery, DONGLE_PID, GAMESIR_VID, MIN_VENDOR_USAGE_PAGE, PREFERRED_USAGE_PAGE,
        REPORT_ID_IN,
    };

    use std::ffi::c_void;
    use std::mem::{size_of, transmute, zeroed};
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use windows_sys::core::GUID;
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
        SetupDiGetDeviceInterfaceDetailW, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT,
        SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W,
    };
    use windows_sys::Win32::Devices::HumanInterfaceDevice::{
        HidD_FlushQueue, HidD_FreePreparsedData, HidD_GetAttributes, HidD_GetHidGuid,
        HidD_GetPreparsedData, HidD_GetProductString, HidD_SetNumInputBuffers,
        HidD_SetOutputReport, HidP_GetCaps, HIDD_ATTRIBUTES, HIDP_CAPS, PHIDP_PREPARSED_DATA,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_BAD_COMMAND, ERROR_DEVICE_NOT_CONNECTED,
        ERROR_GEN_FAILURE, ERROR_INVALID_HANDLE, ERROR_IO_PENDING, GENERIC_READ, GENERIC_WRITE,
        HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::{
        CancelIo, CancelIoEx, GetOverlappedResult, OVERLAPPED,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

    // Dynamic kernel32 bindings for optional XInput host-battery querying (zero static DLL import).
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lpLibFileName: *const u16) -> *mut c_void;
        fn GetProcAddress(hModule: *mut c_void, lpProcName: *const u8) -> *mut c_void;
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct XInputBatteryInfo {
        battery_type: u8,
        battery_level: u8,
    }

    type XInputGetBatteryFn =
        unsafe extern "system" fn(u32, u8, *mut XInputBatteryInfo) -> u32;

    fn load_xinput_battery_fn() -> Option<XInputGetBatteryFn> {
        static CACHE: OnceLock<Option<usize>> = OnceLock::new();
        let addr = *CACHE.get_or_init(|| unsafe {
            for dll in ["xinput1_4.dll\0", "xinput9_1_0.dll\0"] {
                let wide: Vec<u16> = dll.encode_utf16().collect();
                let h = LoadLibraryW(wide.as_ptr());
                if !h.is_null() {
                    let fp = GetProcAddress(h, b"XInputGetBatteryInformation\0".as_ptr());
                    if !fp.is_null() {
                        return Some(fp as usize);
                    }
                }
            }
            None
        });
        addr.map(|p| unsafe { transmute::<usize, XInputGetBatteryFn>(p) })
    }

    /// Query Windows host OS XInput battery info (slots 0..4, gamepad device type = 0).
    pub fn query_xinput_host_battery() -> Option<HostOsBattery> {
        let f = load_xinput_battery_fn()?;
        for slot in 0..4u32 {
            let mut info = XInputBatteryInfo::default();
            let rc = unsafe { f(slot, 0, &mut info) };
            // ERROR_SUCCESS == 0; battery_type 0 == BATTERY_TYPE_DISCONNECTED
            if rc == 0 && info.battery_type != 0 {
                return Some(HostOsBattery {
                    slot: slot as u8,
                    battery_type: info.battery_type,
                    level: info.battery_level.min(3),
                });
            }
        }
        None
    }

    fn is_fatal_win32_error(err: u32) -> bool {
        matches!(
            err,
            ERROR_DEVICE_NOT_CONNECTED
                | ERROR_GEN_FAILURE
                | ERROR_INVALID_HANDLE
                | ERROR_BAD_COMMAND
                | 55   // ERROR_DEV_NOT_EXIST
                | 1168 // ERROR_NOT_FOUND
        )
    }

    #[derive(Debug, Clone)]
    struct CandidateDevice {
        path_wide: Vec<u16>,
        pid: u16,
        product: String,
        usage_page: u16,
        in_len: usize,
        out_len: usize,
    }

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    enum ReadStatus {
        Data(Vec<u8>),
        Timeout,
        Fatal(u32),
    }

    pub struct HidTransport {
        handle: HANDLE,
        dev_info: Option<ConnectedDevice>,
    }

    // SAFETY: HidTransport is owned exclusively by the single HID worker thread.
    unsafe impl Send for HidTransport {}

    impl Default for HidTransport {
        fn default() -> Self {
            Self::new()
        }
    }

    impl HidTransport {
        pub fn new() -> Self {
            Self {
                handle: INVALID_HANDLE_VALUE,
                dev_info: None,
            }
        }

        pub fn is_open(&self) -> bool {
            self.handle != INVALID_HANDLE_VALUE && !self.handle.is_null() && self.dev_info.is_some()
        }

        pub fn out_report_len(&self) -> usize {
            self.dev_info.as_ref().map(|d| d.out_len.max(32)).unwrap_or(32)
        }

        pub fn close(&mut self) {
            if self.handle != INVALID_HANDLE_VALUE && !self.handle.is_null() {
                unsafe {
                    CloseHandle(self.handle);
                }
            }
            self.handle = INVALID_HANDLE_VALUE;
            self.dev_info = None;
        }

        fn enumerate_vendor_interfaces() -> Vec<CandidateDevice> {
            let mut results = Vec::new();
            unsafe {
                let mut hid_guid: GUID = zeroed();
                HidD_GetHidGuid(&mut hid_guid);

                let hdev = SetupDiGetClassDevsW(
                    &hid_guid,
                    null(),
                    null_mut(),
                    DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
                );
                if hdev == INVALID_HANDLE_VALUE as isize || hdev == 0 {
                    return results;
                }

                let mut idx: u32 = 0;
                loop {
                    let mut did: SP_DEVICE_INTERFACE_DATA = zeroed();
                    did.cbSize = size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
                    if SetupDiEnumDeviceInterfaces(hdev, null(), &hid_guid, idx, &mut did) == 0 {
                        break;
                    }
                    idx += 1;

                    let mut req: u32 = 0;
                    SetupDiGetDeviceInterfaceDetailW(
                        hdev,
                        &did,
                        null_mut(),
                        0,
                        &mut req,
                        null_mut(),
                    );
                    if req < 6 {
                        continue;
                    }

                    let mut buf = vec![0u8; req as usize];
                    let cb_size: u32 = if cfg!(target_pointer_width = "64") { 8 } else { 6 };
                    buf[0..4].copy_from_slice(&cb_size.to_ne_bytes());

                    if SetupDiGetDeviceInterfaceDetailW(
                        hdev,
                        &did,
                        buf.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W,
                        req,
                        null_mut(),
                        null_mut(),
                    ) == 0
                    {
                        continue;
                    }

                    let path_bytes = &buf[4..];
                    let mut path_wide = Vec::with_capacity(path_bytes.len() / 2 + 1);
                    for chunk in path_bytes.chunks_exact(2) {
                        let w = u16::from_ne_bytes([chunk[0], chunk[1]]);
                        path_wide.push(w);
                        if w == 0 {
                            break;
                        }
                    }
                    if path_wide.last().copied() != Some(0) {
                        path_wide.push(0);
                    }

                    let qh = CreateFileW(
                        path_wide.as_ptr(),
                        0,
                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                        null(),
                        OPEN_EXISTING,
                        0,
                        null_mut(),
                    );
                    if qh == INVALID_HANDLE_VALUE || qh.is_null() {
                        continue;
                    }
                    let _guard = HandleGuard(qh);

                    let mut attr: HIDD_ATTRIBUTES = zeroed();
                    attr.Size = size_of::<HIDD_ATTRIBUTES>() as u32;
                    if HidD_GetAttributes(qh, &mut attr) == 0 {
                        continue;
                    }
                    if attr.VendorID != GAMESIR_VID {
                        continue;
                    }

                    let mut pbuf = [0u16; 128];
                    let product = if HidD_GetProductString(
                        qh,
                        pbuf.as_mut_ptr() as *mut c_void,
                        (pbuf.len() * size_of::<u16>()) as u32,
                    ) != 0
                    {
                        let end = pbuf.iter().position(|&c| c == 0).unwrap_or(pbuf.len());
                        String::from_utf16_lossy(&pbuf[..end])
                    } else {
                        String::new()
                    };

                    let mut ppd: PHIDP_PREPARSED_DATA = 0;
                    let mut caps: HIDP_CAPS = zeroed();
                    if HidD_GetPreparsedData(qh, &mut ppd) != 0 {
                        let _ = HidP_GetCaps(ppd, &mut caps);
                        HidD_FreePreparsedData(ppd);
                    }

                    if caps.UsagePage >= MIN_VENDOR_USAGE_PAGE
                        && caps.OutputReportByteLength >= 32
                        && caps.InputReportByteLength >= 32
                    {
                        results.push(CandidateDevice {
                            path_wide,
                            pid: attr.ProductID,
                            product,
                            usage_page: caps.UsagePage,
                            in_len: caps.InputReportByteLength as usize,
                            out_len: caps.OutputReportByteLength as usize,
                        });
                    }
                }

                SetupDiDestroyDeviceInfoList(hdev);
            }
            results
        }

        pub fn connect(&mut self, lang: crate::i18n::Lang) -> Result<ConnectedDevice, String> {
            self.close();
            let mut devs = Self::enumerate_vendor_interfaces();
            if devs.is_empty() {
                return Err(lang
                    .t(
                        "未发现 GameSir 手柄/接收器 (VID=0x3537)",
                        "No GameSir controller or dongle found (VID=0x3537)",
                    )
                    .to_string());
            }

            devs.sort_by_key(|d| (if d.usage_page == PREFERRED_USAGE_PAGE { 0u8 } else { 1u8 }, d.pid));

            for d in devs {
                let h = unsafe {
                    CreateFileW(
                        d.path_wide.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                        null(),
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED,
                        null_mut(),
                    )
                };
                if h != INVALID_HANDLE_VALUE && !h.is_null() {
                    // Enlarge Windows HID input ring buffer (default 32 -> 128) so 2.4G idle
                    // zero-report bursts cannot evict our 0x06F1/0x06F2 reply packet.
                    unsafe {
                        let _ = HidD_SetNumInputBuffers(h, 128);
                    }
                    let mode_tag = if d.pid == DONGLE_PID {
                        lang.t("2.4G 接收器", "2.4G Dongle").to_string()
                    } else {
                        lang.t("有线 USB", "Wired USB").to_string()
                    };
                    let description = format!(
                        "{} {} (PID=0x{:04X}, '{}')",
                        lang.t("已连接", "Connected"),
                        mode_tag,
                        d.pid,
                        d.product
                    );
                    let info = ConnectedDevice {
                        pid: d.pid,
                        product: d.product,
                        mode_tag,
                        description,
                        out_len: d.out_len,
                        in_len: d.in_len,
                    };
                    self.handle = h;
                    self.dev_info = Some(info.clone());
                    return Ok(info);
                }
            }

            Err(lang
                .t(
                    "找到设备但无法打开 HID 通道（请关闭官方 GameSir Connect 避免占用）",
                    "Device found, but failed to open HID channel (close official GameSir Connect if running)",
                )
                .to_string())
        }

        fn overlapped_write(&self, payload: &[u8], timeout_ms: u32) -> Result<(), u32> {
            unsafe {
                let event = CreateEventW(null(), 1, 0, null());
                if event.is_null() {
                    return Err(GetLastError());
                }
                let _ev_guard = HandleGuard(event);

                let mut ov: OVERLAPPED = zeroed();
                ov.hEvent = event;
                let mut written: u32 = 0;

                let ok = WriteFile(
                    self.handle,
                    payload.as_ptr(),
                    payload.len() as u32,
                    &mut written,
                    &mut ov,
                );
                if ok == 0 {
                    let err = GetLastError();
                    if err != ERROR_IO_PENDING {
                        return Err(err);
                    }
                    let rc = WaitForSingleObject(event, timeout_ms);
                    if rc != WAIT_OBJECT_0 {
                        if CancelIoEx(self.handle, &ov) == 0 {
                            CancelIo(self.handle);
                        }
                        let _ = GetOverlappedResult(self.handle, &ov, &mut written, 1);
                        return Err(0); // write timeout
                    }
                    if GetOverlappedResult(self.handle, &ov, &mut written, 0) == 0 {
                        return Err(GetLastError());
                    }
                }
                Ok(())
            }
        }

        fn overlapped_read(&self, length: usize, timeout_ms: u32) -> ReadStatus {
            unsafe {
                let event = CreateEventW(null(), 1, 0, null());
                if event.is_null() {
                    return ReadStatus::Timeout;
                }
                let _ev_guard = HandleGuard(event);

                let mut ov: OVERLAPPED = zeroed();
                ov.hEvent = event;
                let mut nread: u32 = 0;
                let mut buf = vec![0u8; length];

                let ok = ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    length as u32,
                    &mut nread,
                    &mut ov,
                );
                if ok == 0 {
                    let err = GetLastError();
                    if err != ERROR_IO_PENDING {
                        return if is_fatal_win32_error(err) {
                            ReadStatus::Fatal(err)
                        } else {
                            ReadStatus::Timeout
                        };
                    }
                    let rc = WaitForSingleObject(event, timeout_ms);
                    if rc != WAIT_OBJECT_0 {
                        if CancelIoEx(self.handle, &ov) == 0 {
                            CancelIo(self.handle);
                        }
                        // Wait for cancelled IRP to release `buf` and `ov`; if it actually
                        // completed with data right before cancellation, salvage it!
                        if GetOverlappedResult(self.handle, &ov, &mut nread, 1) != 0 && nread > 0 {
                            buf.truncate((nread as usize).min(length));
                            return ReadStatus::Data(buf);
                        }
                        return ReadStatus::Timeout;
                    }
                    if GetOverlappedResult(self.handle, &ov, &mut nread, 0) == 0 {
                        let gerr = GetLastError();
                        return if is_fatal_win32_error(gerr) {
                            ReadStatus::Fatal(gerr)
                        } else {
                            ReadStatus::Timeout
                        };
                    }
                }
                buf.truncate((nread as usize).min(length));
                ReadStatus::Data(buf)
            }
        }

        pub fn exchange(
            &self,
            pkt: &[u8],
            expect_cmd_lo: u8,
            timeout: Duration,
            lang: crate::i18n::Lang,
        ) -> Result<CustomState, HidError> {
            let info = match &self.dev_info {
                Some(d) if self.handle != INVALID_HANDLE_VALUE && !self.handle.is_null() => d,
                _ => {
                    return Err(HidError::Fatal {
                        msg: lang.t("未连接", "Disconnected").to_string(),
                        stock_fw: false,
                    })
                }
            };

            unsafe {
                HidD_FlushQueue(self.handle);
            }

            let out_len = info.out_len.max(32);
            let in_len = info.in_len.max(64);
            let mut tx = vec![0u8; out_len];
            let copy_len = pkt.len().min(out_len);
            tx[..copy_len].copy_from_slice(&pkt[..copy_len]);

            if let Err(werr) = self.overlapped_write(&tx, 800) {
                let fallback_ok = unsafe {
                    HidD_SetOutputReport(
                        self.handle,
                        tx.as_ptr() as *const c_void,
                        tx.len() as u32,
                    ) != 0
                };
                if !fallback_ok {
                    let ferr = unsafe { GetLastError() };
                    let code = if werr != 0 { werr } else { ferr };
                    if is_fatal_win32_error(code) {
                        return Err(HidError::Fatal {
                            msg: match lang {
                                crate::i18n::Lang::Zh => format!("HID 设备已移除或断开 (Win32 err={code})"),
                                crate::i18n::Lang::En => format!("HID device removed or disconnected (Win32 err={code})"),
                            },
                            stock_fw: false,
                        });
                    }
                    return Err(HidError::Transient(match lang {
                        crate::i18n::Lang::Zh => format!("写入 HID 暂时失败 (err={code}，将自动重试)"),
                        crate::i18n::Lang::En => format!("Transient HID write failure (err={code}, will retry)"),
                    }));
                }
            }

            let deadline = Instant::now() + timeout;
            let mut saw_unknown_reply = false;
            loop {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                // Wait for the remaining deadline in a single ReadFile call instead of
                // thrashing CancelIoEx every 220 ms (major cause of dropped 2.4G replies).
                let rem_ms = deadline
                    .saturating_duration_since(now)
                    .as_millis()
                    .clamp(30, 1200) as u32;

                match self.overlapped_read(in_len, rem_ms) {
                    ReadStatus::Data(rx) => {
                        if rx.len() >= 4 && rx[0] == REPORT_ID_IN {
                            if is_idle_zero_packet(&rx) {
                                continue;
                            }
                            if is_stock_unknown_reply(&rx) {
                                saw_unknown_reply = true;
                                break;
                            }
                            if let Some(st) = parse_reply_packet(&rx, expect_cmd_lo) {
                                return Ok(st);
                            }
                        }
                    }
                    ReadStatus::Timeout => break,
                    ReadStatus::Fatal(err) => {
                        return Err(HidError::Fatal {
                            msg: match lang {
                                crate::i18n::Lang::Zh => format!("读取 HID 失败，设备句柄已失效 (Win32 err={err})"),
                                crate::i18n::Lang::En => format!("HID read failed, handle invalidated (Win32 err={err})"),
                            },
                            stock_fw: false,
                        });
                    }
                }
            }

            if saw_unknown_reply {
                return Err(HidError::Fatal {
                    msg: lang
                        .t(
                            "检测到原厂固件（未支持 0x06F1/0x06F2，请先刷入增强版固件）",
                            "Stock firmware detected (0x06F1/0x06F2 unsupported; please flash custom firmware first)",
                        )
                        .to_string(),
                    stock_fw: true,
                });
            }
            Err(HidError::Transient(
                lang.t(
                    "等待手柄应答超时（若为 2.4G 模式，可能为瞬时无线丢包或手柄休眠）",
                    "Controller reply timeout (possible brief 2.4G RF drop or controller asleep)",
                )
                .to_string(),
            ))
        }
    }

    impl Drop for HidTransport {
        fn drop(&mut self) {
            self.close();
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod platform {
    use super::{ConnectedDevice, HidError};
    use crate::protocol::{CustomState, HostOsBattery};
    use std::time::Duration;

    pub fn query_xinput_host_battery() -> Option<HostOsBattery> {
        None
    }

    #[derive(Default)]
    pub struct HidTransport;

    impl HidTransport {
        pub fn new() -> Self {
            Self
        }

        pub fn is_open(&self) -> bool {
            false
        }

        pub fn out_report_len(&self) -> usize {
            32
        }

        pub fn close(&mut self) {}

        pub fn connect(&mut self, lang: crate::i18n::Lang) -> Result<ConnectedDevice, String> {
            Err(lang
                .t(
                    "当前非 Windows 环境，界面以离线模式运行。请在连接手柄的 Windows 电脑上运行本程序。",
                    "Non-Windows environment: running in offline preview mode. Run on Windows with your controller connected.",
                )
                .to_string())
        }

        pub fn exchange(
            &self,
            _pkt: &[u8],
            _expect_cmd_lo: u8,
            _timeout: Duration,
            lang: crate::i18n::Lang,
        ) -> Result<CustomState, HidError> {
            Err(HidError::Fatal {
                msg: lang
                    .t(
                        "当前非 Windows 环境，未连接真实 HID 设备。",
                        "Non-Windows environment: no real HID device connected.",
                    )
                    .to_string(),
                stock_fw: false,
            })
        }
    }
}

pub use platform::{query_xinput_host_battery, HidTransport};
