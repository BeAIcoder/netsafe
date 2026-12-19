//! Text in two languages. Chinese is the default; English is used when the Windows UI language is not Chinese.
//! `--lang zh|en` overrides the detection (GUI has the same switch).
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    Zh,
    En,
}

// 0 = not set yet (treated as Chinese), 1 = zh, 2 = en
static LANG: AtomicU8 = AtomicU8::new(0);

pub fn set_lang(l: Lang) {
    LANG.store(if l == Lang::Zh { 1 } else { 2 }, Ordering::Relaxed);
}

pub fn lang() -> Lang {
    match LANG.load(Ordering::Relaxed) {
        2 => Lang::En,
        _ => Lang::Zh,
    }
}

pub fn zh() -> bool {
    lang() == Lang::Zh
}

/// Chinese when the primary UI language of the user is any Chinese variant.
pub fn detect_lang() -> Lang {
    let id = unsafe { windows::Win32::Globalization::GetUserDefaultUILanguage() };
    if id & 0x3FF == 4 {
        Lang::Zh
    } else {
        Lang::En
    }
}

pub fn parse_lang(s: &str) -> Option<Lang> {
    match s.trim().to_ascii_lowercase().as_str() {
        "zh" | "zh-cn" | "cn" | "chinese" | "中文" => Some(Lang::Zh),
        "en" | "en-us" | "english" => Some(Lang::En),
        _ => None,
    }
}

/// `t!("中文", "English")` -> String in the active language.
#[macro_export]
macro_rules! t {
    ($zh:expr, $en:expr) => {
        if $crate::i18n::zh() {
            ($zh).to_string()
        } else {
            ($en).to_string()
        }
    };
}

/// `tf!("共 {n} 项", "{n} items", n = n)` -> formatted String in the active language.
///
/// The arguments are pasted after the chosen format string unchanged, so named arguments
/// (`n = n`) work exactly as in `format!`.
#[macro_export]
macro_rules! tf {
    ($zh:literal, $en:literal $($args:tt)*) => {
        if $crate::i18n::zh() {
            format!($zh $($args)*)
        } else {
            format!($en $($args)*)
        }
    };
}

/// `ts!("中文", "English")` -> `&'static str` in the active language (for help texts that are built
/// at run time and must be static strings).
#[macro_export]
macro_rules! ts {
    ($zh:literal, $en:literal) => {
        if $crate::i18n::zh() {
            $zh
        } else {
            $en
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_language() {
        set_lang(Lang::Zh);
        assert_eq!(crate::t!("中文", "English"), "中文");
        assert_eq!(crate::tf!("共 {n} 项", "{n} items", n = 3), "共 3 项");
        assert_eq!(crate::ts!("中文", "English"), "中文");
        set_lang(Lang::En);
        assert_eq!(crate::t!("中文", "English"), "English");
        assert_eq!(crate::tf!("共 {n} 项", "{n} items", n = 3), "3 items");
        set_lang(Lang::Zh);
    }
}
