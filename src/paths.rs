//! Where NetSafe puts its files.
//!
//! * reports:  `<Documents>\NetSafe\reports\<run-id>\` (`report.html`, `report.json`, `action.log`, `debug.log`)
//! * undo data: `%ProgramData%\NetSafe\undo\<fix-run-id>\`
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{SHGetKnownFolderPath, FOLDERID_Documents};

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
        let p = SHGetKnownFolderPath(id, windows::Win32::UI::Shell::KNOWN_FOLDER_FLAG(0), None).ok()?;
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

pub fn documents_dir() -> PathBuf {
    known_folder(&FOLDERID_Documents).or_else(|| env_dir("USERPROFILE").map(|p| p.join("Documents"))).unwrap_or_else(std::env::temp_dir)
}

pub fn report_root() -> PathBuf {
    std::env::var_os("NETSAFE_REPORT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| documents_dir().join("NetSafe").join("reports"))
}

/// Creates and returns the directory for this run.
pub fn make_run_dir(run_id: &str) -> std::io::Result<PathBuf> {
    let dir = report_root().join(run_id);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn data_root() -> PathBuf {
    env_dir("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")).join("NetSafe")
}

pub fn undo_root() -> PathBuf {
    data_root().join("undo")
}

/// Directory holding the file integrity baseline (`%ProgramData%\NetSafe\fim`;
/// override with `NETSAFE_FIM_DIR` for tests or relocation).
pub fn fim_dir() -> PathBuf {
    env_dir("NETSAFE_FIM_DIR").unwrap_or_else(|| data_root().join("fim"))
}

pub fn find_run_dir(run_id: &str) -> Option<PathBuf> {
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
        Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_dir()).collect(),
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
}
