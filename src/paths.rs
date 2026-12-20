//! Where NetSafe puts its files.
//!
//! * reports:  `<Documents>\NetSafe\reports\<run-id>\` (`report.html`, `report.json`, `action.log`, `debug.log`)
//! * undo data: `%ProgramData%\NetSafe\undo\<fix-run-id>\`
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{
    FOLDERID_Documents, FOLDERID_ProgramData, FOLDERID_RoamingAppData, SHGetKnownFolderPath,
};

static SEQ: AtomicUsize = AtomicUsize::new(0);

/// `20261219-173000` (local time). Two runs in the same second get a suffix.
pub fn new_run_id(prefix: &str) -> String {
    let base = format!("{prefix}{}", chrono::Local::now().format("%Y%m%d-%H%M%S"));
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    if n == 0 {
        base
    } else {
        format!("{base}-{n}")
    }
}

fn known_folder(id: &windows::core::GUID) -> Option<PathBuf> {
    unsafe {
        let p =
            SHGetKnownFolderPath(id, windows::Win32::UI::Shell::KNOWN_FOLDER_FLAG(0), None).ok()?;
        if p.is_null() {
            return None;
        }
        let s = p.to_string().unwrap_or_default();
        CoTaskMemFree(Some(p.0 as *const _));
        Some(PathBuf::from(s))
    }
}

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from)
}

/// Path relocation through environment variables is only honoured for non-elevated runs.
/// An elevated process inherits the environment of the standard user that started it through
/// UAC, so trusting `NETSAFE_*` there would let a low-privilege user steer where the elevated
/// tool writes reports or reads its integrity baseline. Unit tests keep the override so the
/// baseline round-trip can use a temporary directory.
fn env_override(name: &str) -> Option<PathBuf> {
    if crate::sys::sysinfo::is_elevated() && !cfg!(test) {
        return None;
    }
    std::env::var_os(name).map(PathBuf::from)
}

/// Run ids become directory names under the report root and the undo root. Only ASCII letters,
/// digits, `-` and `_` are accepted, and a leading `-` is refused, so a run id can never contain
/// a path separator or `..` and cannot escape its parent directory.
pub fn valid_run_id(id: &str) -> bool {
    let mut chars = id.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    id.len() <= 96 && chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn documents_dir() -> PathBuf {
    known_folder(&FOLDERID_Documents)
        .or_else(|| env_dir("USERPROFILE").map(|p| p.join("Documents")))
        .unwrap_or_else(std::env::temp_dir)
}

pub fn report_root() -> PathBuf {
    env_override("NETSAFE_REPORT_DIR")
        .unwrap_or_else(|| documents_dir().join("NetSafe").join("reports"))
}

/// Creates and returns the directory for this run.
pub fn make_run_dir(run_id: &str) -> std::io::Result<PathBuf> {
    if !valid_run_id(run_id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid run id: {run_id:?}"),
        ));
    }
    let dir = report_root().join(run_id);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn data_root() -> PathBuf {
    known_folder(&FOLDERID_ProgramData)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("NetSafe")
}

/// Per-user configuration directory (`%APPDATA%\NetSafe`), used for GUI settings.
pub fn config_dir() -> PathBuf {
    known_folder(&FOLDERID_RoamingAppData)
        .or_else(|| env_dir("APPDATA"))
        .unwrap_or_else(std::env::temp_dir)
        .join("NetSafe")
}

pub fn undo_root() -> PathBuf {
    data_root().join("undo")
}

/// Directory holding the file integrity baseline (`%ProgramData%\NetSafe\fim`;
/// override with `NETSAFE_FIM_DIR` for non-elevated tests / relocation).
pub fn fim_dir() -> PathBuf {
    env_override("NETSAFE_FIM_DIR").unwrap_or_else(|| data_root().join("fim"))
}

pub fn find_run_dir(run_id: &str) -> Option<PathBuf> {
    if !valid_run_id(run_id) {
        return None;
    }
    let p = report_root().join(run_id);
    if p.join("report.json").exists() {
        Some(p)
    } else {
        None
    }
}

/// Lists existing run directories, newest first (by name).
pub fn list_run_dirs() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = match std::fs::read_dir(report_root()) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect(),
        Err(_) => vec![],
    };
    v.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    v
}

pub fn describe(p: &Path) -> String {
    p.to_string_lossy().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_ids_sort_chronologically() {
        let a = new_run_id("");
        let b = new_run_id("");
        assert!(b >= a);
        assert!(a.starts_with(|c: char| c.is_ascii_digit()));
        let fixed = new_run_id("fix-");
        let rest = fixed.strip_prefix("fix-").unwrap();
        assert!(rest.starts_with(|c: char| c.is_ascii_digit()));
        assert!((15..=19).contains(&rest.len()), "{fixed}");
    }

    #[test]
    fn run_id_validation_rejects_traversal() {
        assert!(valid_run_id("scan-20261220-171428"));
        assert!(valid_run_id("fix-20261220-171428-1"));
        assert!(!valid_run_id(""));
        assert!(!valid_run_id("."));
        assert!(!valid_run_id(".."));
        assert!(!valid_run_id("../evil"));
        assert!(!valid_run_id("a/b"));
        assert!(!valid_run_id(r"a\b"));
        assert!(!valid_run_id("a b"));
        assert!(!valid_run_id("-leading-dash"));
        assert!(!valid_run_id("x\0y"));
        assert!(!valid_run_id(&"a".repeat(200)));
    }

    #[test]
    fn env_overrides_are_ignored_when_elevated() {
        if crate::sys::sysinfo::is_elevated() && !cfg!(test) {
            assert!(env_override("NETSAFE_REPORT_DIR").is_none());
        }
    }
}
