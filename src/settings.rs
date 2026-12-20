//! Persisted GUI preferences (`%APPDATA%\NetSafe\settings.json`).
//!
//! Only presentation/behavior defaults live here (fast/deep scan, event days, language, show-ok);
//! nothing security-sensitive reads from this file — report paths, undo paths and fix choices are
//! never taken from it.
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub fast: bool,
    pub deep: bool,
    pub days: u32,
    /// `"zh"`, `"en"` or `None` (follow Windows).
    pub lang: Option<String>,
    pub show_ok: bool,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            fast: false,
            deep: false,
            days: 14,
            lang: None,
            show_ok: false,
        }
    }
}

impl Settings {
    pub fn normalized(mut self) -> Settings {
        self.days = self.days.clamp(1, 90);
        self
    }

    pub fn load() -> Settings {
        Settings::load_from(&path())
    }

    pub fn load_from(p: &Path) -> Settings {
        std::fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str::<Settings>(&s).ok())
            .unwrap_or_default()
            .normalized()
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.save_to(&path())
    }

    pub fn save_to(&self, p: &Path) -> std::io::Result<()> {
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        let text = serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into());
        std::fs::write(p, text)
    }
}

pub fn path() -> PathBuf {
    crate::paths::config_dir().join("settings.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_clamps_days() {
        let dir =
            std::env::temp_dir().join(format!("netsafe-settings-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("settings.json");
        let s = Settings {
            fast: true,
            deep: true,
            days: 999,
            lang: Some("en".into()),
            show_ok: true,
        };
        s.save_to(&file).unwrap();
        let back = Settings::load_from(&file);
        assert!(back.fast && back.deep && back.show_ok);
        assert_eq!(back.days, 90);
        assert_eq!(back.lang.as_deref(), Some("en"));
        // a missing or broken file falls back to defaults
        assert_eq!(Settings::load_from(&dir.join("missing.json")).days, 14);
        std::fs::write(&file, "not json").unwrap();
        assert_eq!(Settings::load_from(&file).days, 14);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
