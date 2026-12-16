//! Native Win32 system tray (notification area) icon for PadTune.
//!
//! Uses the embedded Lucide `gamepad-2` application icon (`IDI_APP_ICON = 1`) via pure Win32
//! `Shell_NotifyIconW` with zero external DLL dependencies.

#[cfg(target_os = "windows")]
mod imp {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::AtomicU8;
    use std::sync::{mpsc, Arc};
    use std::thread::{self, JoinHandle};

    use eframe::egui;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
        DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, GetSystemMetrics,
        GetWindowLongPtrW, LoadIconW, LoadImageW, PostMessageW, PostQuitMessage, RegisterClassW,
        RegisterWindowMessageW, SetForegroundWindow, SetWindowLongPtrW, TrackPopupMenu,
        TranslateMessage, GWLP_USERDATA, HICON, HWND_MESSAGE, IMAGE_ICON, MF_SEPARATOR, MF_STRING,
        MSG, SM_CXSMICON, SM_CYSMICON, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_CLOSE,
        WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP,
        WM_USER, WNDCLASSW,
    };

    const IDI_APP_ICON: usize = 1;
    const TRAY_UID: u32 = 1;
    const WM_TRAYICON: u32 = WM_USER + 0x101;

    const MENU_SHOW: u32 = 1001;
    const MENU_HIDE: u32 = 1002;
    const MENU_EXIT: u32 = 1003;
    const WM_TRAY_REFRESH_TIP: u32 = WM_USER + 0x102;

    struct TrayState {
        ctx: egui::Context,
        lang: Arc<AtomicU8>,
        nid: NOTIFYICONDATAW,
        taskbar_created_msg: u32,
        owns_icon: bool,
    }

    pub struct TrayHandle {
        hwnd_raw: usize,
        join: Option<JoinHandle<()>>,
    }

    impl TrayHandle {
        pub fn spawn(ctx: egui::Context, lang: Arc<AtomicU8>) -> Self {
            let (tx, rx) = mpsc::channel::<usize>();
            let join = thread::Builder::new()
                .name("padtune-tray".to_string())
                .spawn(move || tray_thread_main(ctx, lang, tx))
                .ok();
            let hwnd_raw = rx.recv().unwrap_or(0);
            Self { hwnd_raw, join }
        }

        pub fn refresh_tip(&self) {
            if self.hwnd_raw != 0 {
                unsafe {
                    PostMessageW(self.hwnd_raw as HWND, WM_TRAY_REFRESH_TIP, 0, 0);
                }
            }
        }
    }

    impl Drop for TrayHandle {
        fn drop(&mut self) {
            if self.hwnd_raw != 0 {
                unsafe {
                    PostMessageW(self.hwnd_raw as HWND, WM_CLOSE, 0, 0);
                }
            }
            if let Some(h) = self.join.take() {
                let _ = h.join();
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn write_tip(dst: &mut [u16; 128], tip: &str) {
        dst.fill(0);
        for (slot, ch) in dst.iter_mut().take(127).zip(tip.encode_utf16()) {
            *slot = ch;
        }
    }

    fn show_window(ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        ctx.request_repaint();
    }

    fn hide_window(ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        ctx.request_repaint();
    }

    fn close_window(ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        ctx.request_repaint();
    }

    fn tray_thread_main(ctx: egui::Context, lang: Arc<AtomicU8>, ready_tx: mpsc::Sender<usize>) {
        unsafe {
            let h_inst = GetModuleHandleW(null());
            let class_name = to_wide_null("PadTuneTrayWindowClass");
            let wnd_title = to_wide_null("PadTune Tray");

            let mut wc: WNDCLASSW = zeroed();
            wc.lpfnWndProc = Some(tray_wnd_proc);
            wc.hInstance = h_inst;
            wc.lpszClassName = class_name.as_ptr();
            RegisterClassW(&wc);

            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                wnd_title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                null_mut(),
                h_inst,
                null(),
            );

            if hwnd.is_null() {
                let _ = ready_tx.send(0);
                return;
            }

            // Load DPI-matched small icon for crisp system tray rendering
            let cx = GetSystemMetrics(SM_CXSMICON).max(16);
            let cy = GetSystemMetrics(SM_CYSMICON).max(16);
            let mut owns_icon = true;
            let mut h_icon = LoadImageW(
                h_inst,
                IDI_APP_ICON as *const u16,
                IMAGE_ICON,
                cx,
                cy,
                0,
            ) as HICON;
            if h_icon.is_null() {
                h_icon = LoadIconW(h_inst, IDI_APP_ICON as *const u16);
                owns_icon = false;
            }

            let mut nid: NOTIFYICONDATAW = zeroed();
            nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = TRAY_UID;
            nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            nid.uCallbackMessage = WM_TRAYICON;
            nid.hIcon = h_icon;
            let init_lang = crate::i18n::Lang::load(&lang);
            write_tip(&mut nid.szTip, crate::i18n::tray_tooltip(init_lang));

            let taskbar_msg_name = to_wide_null("TaskbarCreated");
            let taskbar_created_msg = RegisterWindowMessageW(taskbar_msg_name.as_ptr());

            let state = Box::new(TrayState {
                ctx,
                lang,
                nid,
                taskbar_created_msg,
                owns_icon,
            });
            let state_ptr = Box::into_raw(state);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

            Shell_NotifyIconW(NIM_ADD, &(*state_ptr).nid);
            let _ = ready_tx.send(hwnd as usize);

            let mut msg: MSG = zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            // Reclaim TrayState cleanly after message loop ends
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let boxed = Box::from_raw(state_ptr);
            if boxed.owns_icon && !boxed.nid.hIcon.is_null() {
                DestroyIcon(boxed.nid.hIcon);
            }
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayState;

        if !state_ptr.is_null() {
            let state = &mut *state_ptr;

            if state.taskbar_created_msg != 0 && msg == state.taskbar_created_msg {
                Shell_NotifyIconW(NIM_ADD, &state.nid);
                return 0;
            }

            if msg == WM_TRAY_REFRESH_TIP {
                let lang = crate::i18n::Lang::load(&state.lang);
                write_tip(&mut state.nid.szTip, crate::i18n::tray_tooltip(lang));
                Shell_NotifyIconW(NIM_MODIFY, &state.nid);
                return 0;
            }

            if msg == WM_TRAYICON {
                let ev = (lparam & 0xFFFF) as u32;
                match ev {
                    WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                        show_window(&state.ctx);
                    }
                    WM_RBUTTONUP | WM_CONTEXTMENU => {
                        let menu = CreatePopupMenu();
                        if !menu.is_null() {
                            let lang = crate::i18n::Lang::load(&state.lang);
                            let lbl_show = to_wide_null(lang.t("显示主窗口", "Show Window"));
                            let lbl_hide = to_wide_null(lang.t("隐藏到托盘", "Hide to Tray"));
                            let lbl_exit = to_wide_null(lang.t("退出", "Exit"));

                            AppendMenuW(menu, MF_STRING, MENU_SHOW as usize, lbl_show.as_ptr());
                            AppendMenuW(menu, MF_STRING, MENU_HIDE as usize, lbl_hide.as_ptr());
                            AppendMenuW(menu, MF_SEPARATOR, 0, null());
                            AppendMenuW(menu, MF_STRING, MENU_EXIT as usize, lbl_exit.as_ptr());

                            let mut pt: POINT = zeroed();
                            GetCursorPos(&mut pt);
                            SetForegroundWindow(hwnd);

                            let cmd = TrackPopupMenu(
                                menu,
                                TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                                pt.x,
                                pt.y,
                                0,
                                hwnd,
                                null(),
                            ) as u32;

                            DestroyMenu(menu);
                            PostMessageW(hwnd, WM_NULL, 0, 0);

                            match cmd {
                                MENU_SHOW => show_window(&state.ctx),
                                MENU_HIDE => hide_window(&state.ctx),
                                MENU_EXIT => close_window(&state.ctx),
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
                return 0;
            }

            if msg == WM_DESTROY {
                Shell_NotifyIconW(NIM_DELETE, &state.nid);
                PostQuitMessage(0);
                return 0;
            }
        }

        if msg == WM_CLOSE {
            DestroyWindow(hwnd);
            return 0;
        }

        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    // Silence unused import warning when c_void isn't directly named
    const _: *const c_void = null();
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use std::sync::atomic::AtomicU8;
    use std::sync::Arc;

    use eframe::egui;

    pub struct TrayHandle;

    impl TrayHandle {
        pub fn spawn(_ctx: egui::Context, _lang: Arc<AtomicU8>) -> Self {
            Self
        }

        pub fn refresh_tip(&self) {}
    }
}

pub use imp::TrayHandle;
