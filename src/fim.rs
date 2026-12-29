//! File Integrity Monitoring (FIM) baseline.
//!
//! Hashes high-value persistence/configuration files (hosts-style files in
//! `System32\drivers\etc`, every user's Startup folder and `System32\Tasks`) with SHA-256 and
//! stores a baseline at `%ProgramData%\NetSafe\fim\baseline.json` (override: `NETSAFE_FIM_DIR`).
//! `NetSafe.exe baseline` writes/refreshes the baseline; the `fim_changes` check compares the
//! current files against it. A scan never writes the baseline.
//!
//! Hashing uses Windows CNG (bcrypt.dll) directly so no extra crate is needed.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use windows::core::{w, PCWSTR};
use windows::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
    BCryptHashData, BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE,
    BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS,
};

use crate::paths;
use crate::sys::reg::{self, Root};
use crate::sys::sysinfo;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub created: String,
    /// Lower-cased full path -> entry (stable order).
    pub files: BTreeMap<String, FileEntry>,
}

#[derive(Default, Debug)]
pub struct Diff {
    pub added: Vec<FileEntry>,
    pub modified: Vec<(FileEntry, FileEntry)>,
    pub removed: Vec<FileEntry>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.removed.is_empty()
    }
    pub fn total(&self) -> usize {
        self.added.len() + self.modified.len() + self.removed.len()
    }
}

fn nt_err(what: &str, st: windows::Win32::Foundation::NTSTATUS) -> anyhow::Error {
    anyhow!("{what} failed: NTSTATUS 0x{:08X}", st.0 as u32)
}

/// SHA-256 of a byte slice as lower-case hex (CNG, no external crate).
pub fn sha256_bytes(data: &[u8]) -> Result<String> {
    unsafe {
        let mut alg = BCRYPT_ALG_HANDLE::default();
        let st = BCryptOpenAlgorithmProvider(
            &mut alg,
            w!("SHA256"),
            PCWSTR::null(),
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        );
        if st.0 < 0 {
            return Err(nt_err("BCryptOpenAlgorithmProvider", st));
        }
        let mut hash = BCRYPT_HASH_HANDLE::default();
        let st = BCryptCreateHash(alg, &mut hash, None, None, 0);
        if st.0 < 0 {
            let _ = BCryptCloseAlgorithmProvider(alg, 0);
            return Err(nt_err("BCryptCreateHash", st));
        }
        let st1 = BCryptHashData(hash, data, 0);
        let mut out = [0u8; 32];
        let st2 = if st1.0 >= 0 {
            BCryptFinishHash(hash, &mut out, 0)
        } else {
            st1
        };
        let _ = BCryptDestroyHash(hash);
        let _ = BCryptCloseAlgorithmProvider(alg, 0);
        if st2.0 < 0 {
            return Err(nt_err("BCryptFinishHash", st2));
        }
        Ok(hex(&out))
    }
}

/// SHA-256 of a file as lower-case hex; the file is streamed in 64 KiB chunks.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    unsafe {
        let mut alg = BCRYPT_ALG_HANDLE::default();
        let st = BCryptOpenAlgorithmProvider(
            &mut alg,
            w!("SHA256"),
            PCWSTR::null(),
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        );
        if st.0 < 0 {
            return Err(nt_err("BCryptOpenAlgorithmProvider", st));
        }
        let mut hash = BCRYPT_HASH_HANDLE::default();
        let st = BCryptCreateHash(alg, &mut hash, None, None, 0);
        if st.0 < 0 {
            let _ = BCryptCloseAlgorithmProvider(alg, 0);
            return Err(nt_err("BCryptCreateHash", st));
        }
        let mut buf = [0u8; 64 * 1024];
        let mut result: Result<()> = Ok(());
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let st = BCryptHashData(hash, &buf[..n], 0);
                    if st.0 < 0 {
                        result = Err(nt_err("BCryptHashData", st));
                        break;
                    }
                }
                Err(e) => {
                    result = Err(anyhow!("read {}: {e}", path.display()));
                    break;
                }
            }
        }
        let mut out = [0u8; 32];
        if result.is_ok() {
            let st = BCryptFinishHash(hash, &mut out, 0);
            if st.0 < 0 {
                result = Err(nt_err("BCryptFinishHash", st));
            }
        }
        let _ = BCryptDestroyHash(hash);
        let _ = BCryptCloseAlgorithmProvider(alg, 0);
        result?;
        Ok(hex(&out))
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2 + 8);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Lower-cased key for path comparison on Windows.
pub fn key_of(p: &Path) -> String {
    p.to_string_lossy().to_ascii_lowercase()
}

/// Files directly inside `dir` (non-recursive) or recursively (bounded by `limit`).
fn list_files(dir: &Path, recursive: bool, limit: usize, out: &mut BTreeSet<PathBuf>) {
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    let mut stack = vec![dir.to_path_buf()];
    let mut n = 0usize;
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_file() {
                if n < limit {
                    out.insert(p);
                    n += 1;
                }
            } else if ft.is_dir() && recursive && n < limit {
                stack.push(p);
            }
        }
        if !recursive {
            break;
        }
    }
    let _ = (rd, limit);
}

/// Directories whose files are watched. Paths that do not exist are skipped.
pub fn watched_dirs() -> Vec<(PathBuf, bool, usize)> {
    // (directory, recursive, max files)
    let win = sysinfo::windows_dir();
    let mut dirs: Vec<(PathBuf, bool, usize)> = Vec::new();
    dirs.push((
        PathBuf::from(&win).join(r"System32\drivers\etc"),
        false,
        100,
    ));
    dirs.push((
        PathBuf::from(sysinfo::expand_env(
            r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp",
        )),
        false,
        200,
    ));
    let appdata = sysinfo::expand_env(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup");
    if !appdata.is_empty() {
        dirs.push((PathBuf::from(appdata), false, 200));
    }
    // Every loaded user's Startup folder.
    let pl = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    for sid in reg::loaded_user_sids() {
        if let Some(prof) =
            reg::get_string_opt(Root::Lm, &format!(r"{pl}\{sid}"), "ProfileImagePath")
        {
            let prof = sysinfo::expand_env(&prof);
            if !prof.is_empty() {
                dirs.push((
                    PathBuf::from(prof)
                        .join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
                    false,
                    200,
                ));
            }
        }
    }
    dirs.push((PathBuf::from(&win).join(r"System32\Tasks"), true, 3000));
    dirs
}

/// Every currently existing watched file, de-duplicated and key-sorted.
pub fn watched_files() -> Vec<PathBuf> {
    let mut set: BTreeSet<PathBuf> = BTreeSet::new();
    for (dir, recursive, limit) in watched_dirs() {
        if dir.is_dir() {
            list_files(&dir, recursive, limit, &mut set);
        }
    }
    let mut v: Vec<PathBuf> = set.into_iter().collect();
    v.sort_by_key(|a| key_of(a));
    v
}

/// Hashes all watched files. Files that cannot be read are skipped (logged at debug level).
pub fn collect() -> BTreeMap<String, FileEntry> {
    let mut out = BTreeMap::new();
    for p in watched_files() {
        match sha256_file(&p) {
            Ok(h) => {
                let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                let path = p.to_string_lossy().to_string();
                out.insert(
                    key_of(&p),
                    FileEntry {
                        path,
                        sha256: h,
                        size,
                    },
                );
            }
            Err(e) => tracing::debug!("fim: cannot hash {}: {e:#}", p.display()),
        }
    }
    out
}

pub fn baseline_path() -> PathBuf {
    paths::fim_dir().join("baseline.json")
}

pub fn load_baseline() -> Option<Baseline> {
    let p = baseline_path();
    let dir = p.parent().unwrap_or_else(|| Path::new("."));
    if !cfg!(test) && !crate::sys::security::dir_is_trusted(dir) {
        tracing::warn!(
            "fim baseline directory {} is not trusted (owner/ACL); refusing to load the baseline",
            dir.display()
        );
        return None;
    }
    let text = std::fs::read_to_string(&p).ok()?;
    // Tolerate a UTF-8 BOM (editors / PowerShell 5.1 may add one when the file was hand-edited).
    let text = text.trim_start_matches('\u{feff}');
    match serde_json::from_str::<Baseline>(text) {
        Ok(b) => Some(b),
        Err(e) => {
            tracing::warn!("fim baseline {} is unreadable: {e}", p.display());
            None
        }
    }
}

pub fn create_baseline() -> Result<(usize, PathBuf)> {
    let files = collect();
    let b = Baseline {
        version: 1,
        created: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        files,
    };
    let path = baseline_path();
    if let Some(dir) = path.parent() {
        if cfg!(test) {
            std::fs::create_dir_all(dir)?;
        } else {
            crate::sys::security::ensure_private_dir(dir)?;
        }
    }
    std::fs::write(&path, serde_json::to_string_pretty(&b)?)?;
    Ok((b.files.len(), path))
}

/// CLI entry for `NetSafe.exe baseline`.
pub fn cli_baseline() -> Result<i32> {
    crate::logging::init(None, true, false);
    let (n, path) = create_baseline()?;
    println!(
        "{}",
        crate::tf!(
            "已建立文件完整性基线：{n} 个文件 → {path}",
            "File integrity baseline written: {n} file(s) → {path}",
            n = n,
            path = path.display()
        )
    );
    let dirs = watched_dirs()
        .into_iter()
        .filter(|(d, _, _)| d.is_dir())
        .count();
    println!(
        "{}",
        crate::tf!(
            "监视范围：{d} 个目录（drivers\\etc、启动文件夹、System32\\Tasks）；之后运行 scan 时由 fim_changes 检查对比。",
            "Watched: {d} existing director(ies) (drivers\\etc, Startup folders, System32\\Tasks); the fim_changes check compares against this baseline during scans.",
            d = dirs
        )
    );
    Ok(0)
}

/// Computes added / modified / removed entries.
pub fn diff(old: &BTreeMap<String, FileEntry>, cur: &BTreeMap<String, FileEntry>) -> Diff {
    let mut d = Diff::default();
    for (k, c) in cur {
        match old.get(k) {
            None => d.added.push(c.clone()),
            Some(o) if o.sha256 != c.sha256 || o.size != c.size || o.path != c.path => {
                d.modified.push((o.clone(), c.clone()))
            }
            _ => {}
        }
    }
    for (k, o) in old {
        if !cur.contains_key(k) {
            d.removed.push(o.clone());
        }
    }
    d.added.sort_by(|a, b| a.path.cmp(&b.path));
    d.modified.sort_by(|a, b| a.1.path.cmp(&b.1.path));
    d.removed.sort_by(|a, b| a.path.cmp(&b.path));
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_bytes(b"").unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // a fresh temp file hashed by both functions agrees
        let p = std::env::temp_dir().join(format!("netsafe-fim-test-{}.txt", std::process::id()));
        std::fs::write(&p, b"hello fim").unwrap();
        let expect = sha256_bytes(b"hello fim").unwrap();
        assert_eq!(sha256_file(&p).unwrap(), expect);
        let _ = std::fs::remove_file(&p);
    }

    fn ent(path: &str, sha: &str, size: u64) -> FileEntry {
        FileEntry {
            path: path.into(),
            sha256: sha.into(),
            size,
        }
    }

    #[test]
    fn diff_reports_added_modified_removed() {
        let mut old = BTreeMap::new();
        old.insert("c:\\a".into(), ent("C:\\a", "aaa", 10));
        old.insert("c:\\b".into(), ent("C:\\b", "bbb", 20));
        old.insert("c:\\c".into(), ent("C:\\c", "ccc", 30));
        let mut cur = BTreeMap::new();
        cur.insert("c:\\a".into(), ent("C:\\a", "aaa", 10));
        cur.insert("c:\\b".into(), ent("C:\\b", "bbb2", 21));
        cur.insert("c:\\d".into(), ent("C:\\d", "ddd", 40));
        let d = diff(&old, &cur);
        assert!(!d.is_empty() && d.total() == 3);
        assert_eq!(d.modified.len(), 1);
        assert_eq!(d.modified[0].0.sha256, "bbb");
        assert_eq!(d.modified[0].1.sha256, "bbb2");
        assert_eq!(d.added.len(), 1);
        assert_eq!(d.added[0].path, "C:\\d");
        assert_eq!(d.removed.len(), 1);
        assert_eq!(d.removed[0].path, "C:\\c");
        assert!(diff(&cur, &cur).is_empty());
    }

    /// Tests that relocate the baseline directory through `NETSAFE_FIM_DIR` share the process
    /// environment, so they must not run concurrently.
    static FIM_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn baseline_round_trip_uses_env_dir() {
        let _guard = FIM_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("netsafe-fim-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("NETSAFE_FIM_DIR", &dir);
        let (n, path) = create_baseline().unwrap();
        assert!(path.starts_with(&dir));
        assert!(n > 0, "expected at least hosts file to be watched");
        let b = load_baseline().expect("baseline loads");
        assert_eq!(b.version, 1);
        assert_eq!(b.files.len(), n);
        let cur = collect();
        assert!(diff(&b.files, &cur).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
        std::env::remove_var("NETSAFE_FIM_DIR");
    }

    #[test]
    fn create_baseline_file_exists_and_loads() {
        let _guard = FIM_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir =
            std::env::temp_dir().join(format!("netsafe-fim-roundtrip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("NETSAFE_FIM_DIR", &dir);
        let (_n, path) = create_baseline().unwrap();
        assert!(
            path.is_file(),
            "baseline file must exist: {}",
            path.display()
        );
        assert!(load_baseline().is_some());
        let _ = std::fs::remove_dir_all(&dir);
        std::env::remove_var("NETSAFE_FIM_DIR");
    }
}
