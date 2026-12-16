//! Bilingual (Simplified Chinese / English) localization support.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Lang {
    Zh = 0,
    En = 1,
}

impl Lang {
    /// Detect default UI language from OS locale.
    pub fn detect_default() -> Self {
        #[cfg(target_os = "windows")]
        {
            #[link(name = "kernel32")]
            extern "system" {
                fn GetUserDefaultUILanguage() -> u16;
            }
            // Primary language ID 0x04 = LANG_CHINESE (Simplified & Traditional)
            let lang_id = unsafe { GetUserDefaultUILanguage() };
            if (lang_id & 0x03FF) == 0x04 {
                Self::Zh
            } else {
                Self::En
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
                if let Ok(val) = std::env::var(var) {
                    let lower = val.to_ascii_lowercase();
                    if lower.starts_with("zh") {
                        return Self::Zh;
                    }
                    if !lower.is_empty() && lower != "c" && lower != "posix" {
                        return Self::En;
                    }
                }
            }
            Self::En
        }
    }

    pub fn from_u8(v: u8) -> Self {
        if v == Self::Zh as u8 {
            Self::Zh
        } else {
            Self::En
        }
    }

    pub fn load(atom: &AtomicU8) -> Self {
        Self::from_u8(atom.load(Ordering::Relaxed))
    }

    pub fn store(self, atom: &AtomicU8) {
        atom.store(self as u8, Ordering::Relaxed);
    }

    #[inline]
    pub fn t<'a>(self, zh: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::Zh => zh,
            Self::En => en,
        }
    }

    pub fn toggled(self) -> Self {
        match self {
            Self::Zh => Self::En,
            Self::En => Self::Zh,
        }
    }
}

pub fn window_title(lang: Lang) -> &'static str {
    lang.t(
        "GameSir T3 Pro / Tarantula Pro 控制工具 (PadTune v4.6)",
        "GameSir T3 Pro / Tarantula Pro Toolkit (PadTune v4.6)",
    )
}

pub fn tray_tooltip(lang: Lang) -> &'static str {
    lang.t(
        "GameSir T3 Pro / Tarantula Pro 控制工具 (v4.6)",
        "GameSir T3 Pro / Tarantula Pro Toolkit (v4.6)",
    )
}
