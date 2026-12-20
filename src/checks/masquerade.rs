//! Domain "persistence": suspicious file names in user-writable locations — double extensions
//! (`发票.pdf.exe`, `photo.jpg.scr`) and look-alike system process names (`exp1orer.exe`,
//! `svch0st.exe`). The idea follows popular Huorong community rule packs (Ransom.DoubleExt /
//! FakeSysProc, see docs/调研报告-火绒论坛规则.md); the implementation here is original.
use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::reg::{self, Root};
use crate::sys::sysinfo;
use crate::{t, tf};

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "masquerade_files",
        Domain::Persistence,
        2,
        true,
        || {
            t!(
                "伪装文件：双扩展名与仿冒系统进程名",
                "Masquerading files: double extensions and look-alike system process names"
            )
        },
        masquerade_files,
    );
}

/// Executable / script extensions that attackers append after a document extension.
const EXEC_EXTS: &[&str] = &[
    "exe", "scr", "com", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "ps1", "hta",
    "pif", "msi", "jar",
];
/// Document / archive / media extensions commonly used as the visible "first" extension.
const DOC_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif",
    "bmp", "zip", "rar", "7z", "mp3", "mp4", "csv", "wps", "ofd",
];
/// Core Windows process names that never belong in a user folder.
const SYSTEM_STEMS: &[&str] = &[
    "explorer",
    "svchost",
    "lsass",
    "csrss",
    "winlogon",
    "services",
    "spoolsv",
    "rundll32",
    "taskhostw",
    "smss",
    "wininit",
    "dwm",
    "conhost",
    "lsaiso",
    "fontdrvhost",
    "ctfmon",
    "sihost",
];
/// Classic misspellings seen in fake system binaries (not caught by leet normalisation):
/// `(misspelling, the real process name)`.
const TYPO_STEMS: &[(&str, &str)] = &[
    ("scvhost", "svchost"),
    ("svhost", "svchost"),
    ("lsas", "lsass"),
    ("csrs", "csrss"),
    ("explorar", "explorer"),
    ("csrsss", "csrss"),
];

/// Returns `pdf+exe` when a file name has a document/archive extension immediately before an
/// executable/script extension (`invoice.pdf.exe`, `photo.jpg.scr`, `data.csv.js`).
pub fn double_extension(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() < 3 {
        return None;
    }
    let last = parts[parts.len() - 1];
    let prev = parts[parts.len() - 2];
    if EXEC_EXTS.contains(&last) && DOC_EXTS.contains(&prev) {
        return Some(format!("{prev}+{last}"));
    }
    None
}

fn leet_norm(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '8' => 'b',
            '@' => 'a',
            '$' => 's',
            _ => c,
        })
        .collect()
}

/// Exact system process name (e.g. `svchost` from `svchost.exe`).
pub fn exact_system_name(stem_lower: &str) -> Option<&'static str> {
    SYSTEM_STEMS.iter().find(|s| **s == stem_lower).copied()
}

/// Leet / typo look-alike of a system process name (`exp1orer` -> `explorer`, `scvhost` ->
/// `svchost`). An exact system name returns `None` here and is handled by `exact_system_name`.
pub fn system_lookalike(stem_lower: &str) -> Option<&'static str> {
    let norm = leet_norm(stem_lower);
    for s in SYSTEM_STEMS {
        if norm == *s && stem_lower != *s {
            return Some(s);
        }
    }
    TYPO_STEMS
        .iter()
        .find(|(typo, _)| *typo == stem_lower)
        .map(|(_, real)| *real)
}

/// Reasons a file name looks like a masquerade (empty when the name is ordinary).
pub fn inspect_name(name: &str) -> Vec<String> {
    let lower = name.to_ascii_lowercase();
    let ext = lower
        .rsplit_once('.')
        .map(|(_, e)| e.to_string())
        .unwrap_or_default();
    let stem = lower
        .rsplit_once('.')
        .map(|(s, _)| s.to_string())
        .unwrap_or_else(|| lower.clone());
    let mut reasons: Vec<String> = Vec::new();
    if let Some(pair) = double_extension(name) {
        reasons.push(format!("双扩展名 {pair}"));
    }
    if matches!(ext.as_str(), "exe" | "scr" | "com") {
        if let Some(s) = exact_system_name(&stem) {
            reasons.push(format!("与系统进程同名（{s}.{ext}）但不在 Windows 目录"));
        } else if let Some(s) = system_lookalike(&stem) {
            reasons.push(format!("仿冒系统进程名（疑似 {s}.exe）"));
        }
    }
    reasons
}

fn push_root(out: &mut Vec<PathBuf>, seen: &mut BTreeSet<String>, p: PathBuf) {
    let key = p.to_string_lossy().to_ascii_lowercase();
    if seen.insert(key) && p.is_dir() {
        out.push(p);
    }
}

const USF: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
/// Known folder GUID for the user's Downloads folder in `User Shell Folders`.
const DOWNLOADS_GUID: &str = "{374DE290-123F-4565-9164-39C4925E467B}";

fn shell_folder(root: Root, path: &str, value: &str) -> Option<String> {
    reg::get_string_opt(root, path, value)
        .map(|s| sysinfo::expand_env(&s))
        .filter(|s| !s.is_empty())
}

/// Startup, Desktop and Downloads of every loaded user, resolving the real locations from
/// `User Shell Folders` (folder redirection such as `D:\Desktop` / `D:\Download` is common).
fn scan_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut seen = BTreeSet::new();
    let common = shell_folder(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        "Common Startup",
    )
    .unwrap_or_else(|| r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp".to_string());
    push_root(&mut roots, &mut seen, PathBuf::from(common));
    let current = |value: &str| shell_folder(Root::Cu, USF, value);
    let user_profile = std::env::var("USERPROFILE").unwrap_or_default();
    for (value, fallback_sub) in [
        (
            "Startup",
            r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
        ),
        ("Desktop", "Desktop"),
        (DOWNLOADS_GUID, "Downloads"),
    ] {
        let p = current(value).or_else(|| {
            if user_profile.is_empty() {
                None
            } else {
                Some(format!(r"{user_profile}\{fallback_sub}"))
            }
        });
        if let Some(p) = p {
            push_root(&mut roots, &mut seen, PathBuf::from(p));
        }
    }
    for sid in reg::loaded_user_sids() {
        let hive =
            format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders");
        let prof = shell_folder(
            Root::Lm,
            &format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"),
            "ProfileImagePath",
        )
        .unwrap_or_default();
        for (value, fallback_sub) in [
            (
                "Startup",
                r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            ),
            ("Desktop", "Desktop"),
            (DOWNLOADS_GUID, "Downloads"),
        ] {
            let p = shell_folder(Root::U, &hive, value).or_else(|| {
                if prof.is_empty() {
                    None
                } else {
                    Some(format!(r"{prof}\{fallback_sub}"))
                }
            });
            if let Some(p) = p {
                push_root(&mut roots, &mut seen, PathBuf::from(p));
            }
        }
    }
    if let Ok(public) = std::env::var("PUBLIC") {
        if !public.is_empty() {
            push_root(&mut roots, &mut seen, PathBuf::from(public).join("Desktop"));
        }
    }
    roots
}

/// Breadth-first so the top-level files (where a double-extension download lands) are always
/// collected before deep subdirectories can use up the budget.
fn collect_files(dir: &Path, max_depth: usize, limit: usize, out: &mut BTreeSet<PathBuf>) {
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((dir.to_path_buf(), 0));
    while let Some((d, depth)) = queue.pop_front() {
        if out.len() >= limit {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for e in rd.flatten() {
            if out.len() >= limit {
                break;
            }
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let p = e.path();
            if ft.is_dir() {
                if depth < max_depth {
                    subdirs.push(p);
                }
            } else if ft.is_file() {
                out.insert(p);
            }
        }
        for s in subdirs {
            queue.push_back((s, depth + 1));
        }
    }
}

fn masquerade_files(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let win = sysinfo::windows_dir().to_ascii_lowercase();
    let roots = scan_roots();
    let mut files: BTreeSet<PathBuf> = BTreeSet::new();
    for r in &roots {
        let cap = files.len() + 3000;
        collect_files(r, 2, cap, &mut files);
    }
    let scanned = files.len();
    let mut hits: Vec<(bool, String)> = Vec::new(); // (is_high, line)
    for p in &files {
        let pl = p.to_string_lossy().to_ascii_lowercase();
        if pl.starts_with(&win) {
            continue;
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let reasons = inspect_name(&name);
        if reasons.is_empty() {
            continue;
        }
        let in_startup = pl.contains(r"\start menu\programs\startup\");
        hits.push((
            in_startup,
            format!("{} | {}", p.display(), reasons.join("; ")),
        ));
    }
    if hits.is_empty() {
        let mut f = ctx.ok(tf!(
            "启动文件夹/桌面/下载目录未发现双扩展名或仿冒系统进程名的文件（扫描 {n} 个文件）",
            "No double-extension or look-alike system process files in Startup folders, Desktop or Downloads ({n} files scanned)",
            n = scanned
        ));
        f.evidence = vec![format!(
            "locations scanned: {} | files scanned: {scanned}",
            roots.len()
        )];
        return Ok(vec![f]);
    }
    hits.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let high = hits.iter().any(|h| h.0);
    let sev = if high {
        Severity::High
    } else {
        Severity::Medium
    };
    let mut f = ctx.review(
        sev,
        tf!(
            "发现 {n} 个伪装或双扩展名文件（双扩展名 / 仿冒系统进程名）",
            "{n} masquerading or double-extension file(s) found",
            n = hits.len()
        ),
    );
    f.detail = t!(
        "在启动文件夹、桌面或下载目录中发现形如“发票.pdf.exe / 照片.jpg.scr”的双扩展名文件，或与 Windows 系统进程同名/仿冒的文件（如 svchost.exe、exp1orer.exe）。这类文件名是勒索软件、木马和钓鱼附件的常见伪装手法（对应火绒社区规则中 Ransom.DoubleExt、FakeSysProc 的思路）。文件本身是否为恶意需结合数字签名与扫描结果判断。",
        "Double-extension files such as invoice.pdf.exe / photo.jpg.scr, or files named like Windows system processes (svchost.exe, exp1orer.exe), were found in Startup folders, Desktop or Downloads. Attackers and ransomware commonly use these names to disguise executables (the idea behind the Ransom.DoubleExt and FakeSysProc rules in Huorong community packs). Whether a file is malicious still needs checking its signature and a scan."
    );
    let mut ev = vec![format!(
        "locations scanned: {} | files scanned: {scanned} | suspicious: {}",
        roots.len(),
        hits.len()
    )];
    for (_, line) in hits.iter().take(30) {
        ev.push(line.clone());
    }
    f.evidence = ev;
    f.advice = t!(
        "不要双击运行这些文件；右键 → 属性查看数字签名/来源，必要时把样本上传 VirusTotal 等在线沙箱核验。确认无用后删除并清空回收站；位于启动文件夹的应立即删除，然后运行一次 Windows Defender 完整/离线扫描。",
        "Do not double-click these files. Check Properties -> Digital Signatures / origin, and if unsure upload a sample to an online sandbox such as VirusTotal. Delete files you do not need and empty the Recycle Bin; anything in a Startup folder should be removed immediately, then run a Windows Defender full/offline scan."
    );
    Ok(vec![f])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_double_extensions() {
        assert_eq!(double_extension("发票.pdf.exe").as_deref(), Some("pdf+exe"));
        assert_eq!(
            double_extension("photo.JPG.scr").as_deref(),
            Some("jpg+scr")
        );
        assert_eq!(double_extension("data.csv.exe").as_deref(), Some("csv+exe"));
        assert_eq!(double_extension("report.docx.lnk"), None);
        assert_eq!(double_extension("report.docx"), None);
        assert_eq!(double_extension("archive.tar.gz"), None);
        assert_eq!(double_extension("app.min.js"), None);
        assert_eq!(double_extension("setup.exe"), None);
    }

    #[test]
    fn detects_lookalike_system_names() {
        assert_eq!(exact_system_name("svchost"), Some("svchost"));
        assert_eq!(exact_system_name("notepad"), None);
        assert_eq!(system_lookalike("exp1orer"), Some("explorer"));
        assert_eq!(system_lookalike("svch0st"), Some("svchost"));
        assert_eq!(system_lookalike("ls4ss"), Some("lsass"));
        assert_eq!(system_lookalike("scvhost"), Some("svchost"));
        assert_eq!(system_lookalike("explorer"), None);
        assert_eq!(system_lookalike("chrome"), None);
    }

    #[test]
    fn inspect_name_combines_reasons() {
        assert!(inspect_name("invoice.pdf.exe")
            .iter()
            .any(|r| r.contains("pdf+exe")));
        assert!(inspect_name("svchost.exe")
            .iter()
            .any(|r| r.contains("系统进程同名")));
        assert!(inspect_name("exp1orer.exe")
            .iter()
            .any(|r| r.contains("explorer")));
        assert!(inspect_name("scvhost.exe")
            .iter()
            .any(|r| r.contains("svchost")));
        assert!(inspect_name("notepad.exe").is_empty());
        assert!(inspect_name("readme.txt").is_empty());
        assert!(inspect_name("explorer.exe.bak").is_empty());
    }

    #[test]
    fn collects_files_with_depth_and_limit() {
        let base = std::env::temp_dir().join(format!("netsafe-masq-test-{}", std::process::id()));
        let sub = base.join("a").join("b");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(base.join("one.txt"), b"x").unwrap();
        std::fs::write(base.join("a").join("two.txt"), b"x").unwrap();
        std::fs::write(sub.join("three.txt"), b"x").unwrap();
        let mut out = BTreeSet::new();
        collect_files(&base, 2, 100, &mut out);
        assert_eq!(out.len(), 3);
        assert!(out.iter().any(|p| p.ends_with("one.txt")));
        assert!(out.iter().any(|p| p.ends_with("two.txt")));
        assert!(out.iter().any(|p| p.ends_with("three.txt")));
        // depth 1 stops before a/b/three.txt
        let mut shallow = BTreeSet::new();
        collect_files(&base, 1, 100, &mut shallow);
        assert_eq!(shallow.len(), 2);
        let mut limited = BTreeSet::new();
        collect_files(&base, 2, 1, &mut limited);
        assert_eq!(limited.len(), 1);
        let _ = std::fs::remove_dir_all(&base);
    }
}
