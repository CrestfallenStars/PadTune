#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod hid;
mod i18n;
mod protocol;
mod tray;
mod worker;

use std::path::PathBuf;
use std::sync::atomic::AtomicU8;
use std::sync::Arc;

use eframe::egui;

/// Load a Chinese-capable system font at runtime so egui renders CJK cleanly with no tofu boxes.
fn configure_cjk_fonts(ctx: &egui::Context) -> Option<String> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    #[cfg(target_os = "windows")]
    {
        let font_files = [
            "msyh.ttc",   // Microsoft YaHei (Win10/11 default)
            "msyhbd.ttc", // Microsoft YaHei Bold
            "msyhl.ttc",  // Microsoft YaHei Light
            "simhei.ttf", // SimHei
            "simsun.ttc", // SimSun
        ];

        if let Ok(windir) = std::env::var("WINDIR") {
            let dir = PathBuf::from(windir).join("Fonts");
            for f in &font_files {
                candidates.push(dir.join(f));
            }
        }
        let fallback_dir = PathBuf::from(r"C:\Windows\Fonts");
        for f in &font_files {
            let p = fallback_dir.join(f);
            if !candidates.contains(&p) {
                candidates.push(p);
            }
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        for p in [
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
            "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
        ] {
            candidates.push(PathBuf::from(p));
        }
    }

    for path in candidates {
        if let Ok(bytes) = std::fs::read(&path) {
            let font_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("system-cjk")
                .to_string();

            let mut fonts = egui::FontDefinitions::default();
            // Index 0 in `.ttc` collections (e.g. msyh.ttc) is the regular face.
            let mut font_data = egui::FontData::from_owned(bytes);
            font_data.index = 0;

            fonts
                .font_data
                .insert("system_cjk".to_owned(), Arc::new(font_data));

            // Use system CJK as primary proportional font, keeping built-in egui fonts as symbol/emoji fallback.
            if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                fam.insert(0, "system_cjk".to_owned());
                #[cfg(target_os = "windows")]
                {
                    let windir =
                        std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
                    let segoe_var = PathBuf::from(windir).join("Fonts").join("SegUIVar.ttf");
                    if let Ok(ui_bytes) = std::fs::read(segoe_var) {
                        fonts.font_data.insert(
                            "segoe_ui_var".to_owned(),
                            Arc::new(egui::FontData::from_owned(ui_bytes)),
                        );
                        fam.insert(0, "segoe_ui_var".to_owned());
                    }
                }
            }
            // Keep monospace font primary for timestamps/hex, fall back to CJK for Chinese log text.
            if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                fam.push("system_cjk".to_owned());
            }

            ctx.set_fonts(fonts);
            return Some(font_name);
        }
    }

    None
}

/// Load the embedded 64x64 RGBA application icon (based on Lucide `gamepad-2`, ISC License).
fn load_app_icon() -> egui::IconData {
    const ICON_RGBA: &[u8] = include_bytes!("../assets/padtune_64.rgba");
    egui::IconData {
        rgba: ICON_RGBA.to_vec(),
        width: 64,
        height: 64,
    }
}

#[cfg(target_os = "windows")]
fn enable_per_monitor_dpi_v2() {
    use windows_sys::Win32::UI::HiDpi::{
        SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

#[cfg(target_os = "windows")]
fn initial_window_size() -> [f32; 2] {
    use std::mem::zeroed;
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::UI::HiDpi::GetDpiForSystem;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETWORKAREA};

    unsafe {
        let scale = (GetDpiForSystem().max(96) as f32) / 96.0;
        let mut work: RECT = zeroed();
        if SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut work as *mut _ as *mut _, 0) != 0 {
            let work_w = ((work.right - work.left).max(0) as f32) / scale;
            let work_h = ((work.bottom - work.top).max(0) as f32) / scale;
            return [
                860.0_f32.min(work_w - 80.0).max(460.0),
                680.0_f32.min(work_h - 80.0).max(400.0),
            ];
        }
    }
    [860.0, 680.0]
}

#[cfg(not(target_os = "windows"))]
fn initial_window_size() -> [f32; 2] {
    [860.0, 680.0]
}

fn main() -> eframe::Result<()> {
    #[cfg(target_os = "windows")]
    enable_per_monitor_dpi_v2();

    let initial_lang = i18n::Lang::detect_default();
    let lang_atomic = Arc::new(AtomicU8::new(initial_lang as u8));

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(i18n::window_title(initial_lang))
            .with_app_id("PadTune")
            .with_icon(Arc::new(load_app_icon()))
            .with_inner_size(initial_window_size())
            .with_min_inner_size([460.0, 400.0]),
        ..Default::default()
    };

    eframe::run_native(
        "GameSir T3 Pro / Tarantula Pro Toolkit",
        options,
        Box::new(move |cc| {
            let loaded_font = configure_cjk_fonts(&cc.egui_ctx);
            Ok(Box::new(app::T3ProApp::new(
                cc,
                loaded_font,
                initial_lang,
                Arc::clone(&lang_atomic),
            )))
        }),
    )
}
