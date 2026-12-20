//! Parsing command lines found in the registry, scheduled tasks and services.
use std::path::Path;

/// Splits a command line into `(program, arguments)`. Quoted paths and unquoted paths that
/// contain spaces are both handled (for the latter the longest prefix naming an existing file is
/// used; when nothing exists the text up to the first space is returned).
pub fn split_command(cmd: &str) -> (String, String) {
    let s = cmd.trim();
    if s.is_empty() {
        return (String::new(), String::new());
    }
    if let Some(rest) = s.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (rest[..end].to_string(), rest[end + 1..].trim().to_string());
        }
        return (rest.to_string(), String::new());
    }
    // unquoted: try every space boundary for a prefix that exists on disk
    let mut best: Option<usize> = None;
    for (i, c) in s.char_indices() {
        if c == ' ' && i > 0 {
            let candidate = &s[..i];
            if Path::new(candidate).is_file() {
                best = Some(i);
            }
        }
    }
    if let Some(i) = best {
        return (s[..i].to_string(), s[i + 1..].trim().to_string());
    }
    // also accept the whole string when it does not exist yet but carries no arguments
    if !s.contains(' ') {
        return (s.to_string(), String::new());
    }
    // first token that looks like an executable name (e.g. "rundll32.exe user32.dll,...")
    let first = s.split_whitespace().next().unwrap_or(s);
    if base_lower(first).ends_with(".exe")
        || base_lower(first).ends_with(".com")
        || base_lower(first).ends_with(".bat")
        || base_lower(first).ends_with(".cmd")
    {
        return (first.to_string(), s[first.len()..].trim().to_string());
    }
    // otherwise cut before a switch like " -" or " /" when present
    let cut = s.find(" -").or_else(|| s.find(" /")).unwrap_or(s.len());
    let (p, rest) = s.split_at(cut);
    (p.trim().to_string(), rest.trim().to_string())
}

/// Lower-cased file name of a program token (handles forward slashes and quotes).
pub fn base_lower(program: &str) -> String {
    let p = program.trim().trim_matches('"').replace('/', "\\");
    p.rsplit('\\').next().unwrap_or(&p).to_ascii_lowercase()
}

/// Is this path inside a place ordinary users (or any process running as the user) can write?
/// True for AppData, Temp, Downloads, Public, the recycle bin and a few Windows folders that are
/// writable by users. `ProgramData` is deliberately not listed: its subfolders are only writable
/// when their ACL says so, which is what `security::evaluate` checks separately.
pub fn is_user_area(path: &str) -> bool {
    let p = crate::sys::sysinfo::expand_env(path)
        .to_ascii_lowercase()
        .replace('/', "\\");
    let p = p
        .strip_prefix(r"\??\")
        .unwrap_or(&p)
        .strip_prefix(r"\\?\")
        .unwrap_or(&p)
        .to_string();
    let markers = [
        r"\appdata\",
        r"\users\public\",
        r"\temp\",
        r"\downloads\",
        r"\$recycle.bin",
        r"\windows\system32\spool\drivers\",
        r"\windows\debug\",
        r"\windows\help\",
        r"\windows\media\",
        r"\windows\addins\",
    ];
    if markers.iter().any(|m| p.contains(m)) {
        return true;
    }
    // a bare drive root (e.g. "d:\tool.exe")
    let b = p.as_bytes();
    b.len() >= 4
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b[2] == b'\\'
        && !p[3..].contains('\\')
}

fn system_root() -> String {
    crate::sys::sysinfo::windows_dir().to_ascii_lowercase()
}

/// Expands `\SystemRoot\...` style service paths to a normal path.
pub fn expand_service_path(path: &str) -> String {
    let p = path.trim().trim_matches('"');
    let low = p.to_ascii_lowercase();
    if let Some(rest) = low.strip_prefix(r"\systemroot") {
        let orig = &p[p.len() - rest.len()..];
        return format!("{}{}", crate::sys::sysinfo::windows_dir(), orig);
    }
    if let Some(rest) = p.strip_prefix(r"\??\") {
        return rest.to_string();
    }
    crate::sys::sysinfo::expand_env(p)
}

/// Is this program path part of Windows itself (`%SystemRoot%\...`)?
pub fn is_under_windows(path: &str) -> bool {
    let p = crate::sys::sysinfo::expand_env(path)
        .to_ascii_lowercase()
        .replace('/', "\\");
    p.starts_with(&system_root())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_command_lines() {
        let (p, a) = split_command(r#""C:\Program Files\App\a.exe" --run /q"#);
        assert_eq!(p, r"C:\Program Files\App\a.exe");
        assert_eq!(a, "--run /q");
        let (p, a) = split_command(r#"C:\Windows\System32\svchost.exe -k netsvcs -p"#);
        assert_eq!(p, r"C:\Windows\System32\svchost.exe");
        assert_eq!(a, "-k netsvcs -p");
        let (p, _) = split_command("rundll32.exe user32.dll,LockWorkStation");
        assert_eq!(p, "rundll32.exe");
        assert_eq!(base_lower(r"C:\X\ToDesk.EXE"), "todesk.exe");
    }

    #[test]
    fn user_areas() {
        assert!(is_user_area(r"C:\Users\bob\AppData\Roaming\X\a.exe"));
        assert!(is_user_area(r"C:\Users\Public\x.exe"));
        assert!(
            !is_user_area(r"C:\ProgramData\X\y.exe"),
            "ProgramData depends on the folder ACL, not the prefix"
        );
        assert!(is_user_area(r"D:\tool.exe"));
        assert!(!is_user_area(r"C:\Program Files\X\a.exe"));
        assert!(!is_user_area(r"C:\Windows\System32\svchost.exe"));
        assert_eq!(
            expand_service_path(r"\SystemRoot\System32\x.exe -k"),
            format!(r"{}\System32\x.exe -k", crate::sys::sysinfo::windows_dir())
        );
    }
}
