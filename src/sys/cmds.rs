//! Running the command line tools that ship with Windows (`dism`, `netsh`, `secedit`, `icacls`,
//! `wevtutil`, `auditpol`, `schtasks`, Defender's `MpCmdRun`).
//!
//! Safety model: the program to start is fixed by the `Tool` list and is passed to
//! `CreateProcessW` as the *application path*, so no text can choose another program. Arguments
//! are separate argv entries quoted with the C runtime rules; there is no shell anywhere. The
//! children run without a window. Their output is decoded with the OEM code page (GBK on Chinese
//! Windows), which is what they write into a pipe.
use std::fs::File;
use std::io::Read;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use windows::core::PCWSTR;
use windows::core::PWSTR;
use windows::Win32::Foundation::{
    CloseHandle, SetHandleInformation, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows::Win32::Globalization::{MultiByteToWideChar, MULTI_BYTE_TO_WIDE_CHAR_FLAGS};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};

use super::sysinfo;

/// The built-in tools NetSafe may run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Dism,
    Netsh,
    Secedit,
    Icacls,
    Wevtutil,
    Auditpol,
    Schtasks,
    /// Defender's command line tool; lives outside System32.
    MpCmdRun,
}

impl Tool {
    /// File name inside System32.
    fn system_file(self) -> Option<&'static str> {
        Some(match self {
            Tool::Dism => "Dism.exe",
            Tool::Netsh => "netsh.exe",
            Tool::Secedit => "secedit.exe",
            Tool::Icacls => "icacls.exe",
            Tool::Wevtutil => "wevtutil.exe",
            Tool::Auditpol => "auditpol.exe",
            Tool::Schtasks => "schtasks.exe",
            Tool::MpCmdRun => return None,
        })
    }

    /// Full path of the tool. The directory comes from Windows, the file name from the list above.
    pub fn path(self) -> PathBuf {
        match self.system_file() {
            Some(file) => PathBuf::from(sysinfo::system32_dir()).join(file),
            None => mp_cmd_run_path(),
        }
    }
}

/// Defender's platform directory carries a version number; the newest one has the current tool.
fn mp_cmd_run_path() -> PathBuf {
    let mut best: Option<PathBuf> = None;
    let platform = PathBuf::from(sysinfo::expand_env(
        r"%ProgramData%\Microsoft\Windows Defender\Platform",
    ));
    if let Ok(rd) = std::fs::read_dir(&platform) {
        for e in rd.flatten() {
            let p = e.path().join("MpCmdRun.exe");
            if !p.is_file() {
                continue;
            }
            // directory names are versions like 4.18.25090.1009
            let newer = match &best {
                Some(b) => version_key(&e.path()) > version_key(b.parent().unwrap_or(&e.path())),
                None => true,
            };
            if newer {
                best = Some(p);
            }
        }
    }
    best.unwrap_or_else(|| {
        PathBuf::from(sysinfo::expand_env(
            r"%ProgramFiles%\Windows Defender\MpCmdRun.exe",
        ))
    })
}

fn version_key(p: &Path) -> Vec<u64> {
    p.file_name()
        .map(|n| {
            n.to_string_lossy()
                .split('.')
                .map(|x| x.parse::<u64>().unwrap_or(0))
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Clone, Debug)]
pub struct Output {
    pub code: i32,
    pub out: String,
    pub err: String,
    pub timed_out: bool,
}

impl Output {
    pub fn ok(&self) -> bool {
        !self.timed_out && self.code == 0
    }

    /// Output and error output combined, for messages.
    pub fn text(&self) -> String {
        let mut s = self.out.trim().to_string();
        if !self.err.trim().is_empty() {
            if !s.is_empty() {
                s.push_str(" | ");
            }
            s.push_str(self.err.trim());
        }
        s
    }
}

/// Quotes one argument the way the Microsoft C runtime parses a command line.
pub fn quote_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in a.chars() {
        if c == '\\' {
            backslashes += 1;
            continue;
        }
        if c == '"' {
            out.push_str(&"\\".repeat(backslashes * 2 + 1));
            out.push('"');
        } else {
            out.push_str(&"\\".repeat(backslashes));
            out.push(c);
        }
        backslashes = 0;
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A pipe whose both ends are inheritable; `non_inheritable` flips one end back.
fn pipe() -> Result<(HANDLE, HANDLE)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: true.into(),
    };
    let (mut r, mut w) = (HANDLE::default(), HANDLE::default());
    unsafe {
        CreatePipe(&mut r, &mut w, Some(&sa), 0).context("CreatePipe")?;
        // only the child's end is inherited
        SetHandleInformation(r, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0))?;
    }
    Ok((r, w))
}

fn own(h: HANDLE) -> File {
    // SAFETY: `h` is a fresh handle from `pipe` that nobody else closes.
    unsafe { File::from_raw_handle(h.0 as RawHandle) }
}

fn close(h: HANDLE) {
    unsafe {
        let _ = CloseHandle(h);
    }
}

pub fn run(tool: Tool, args: &[&str]) -> Result<Output> {
    run_timeout(tool, args, Duration::from_secs(240))
}

pub fn run_timeout(tool: Tool, args: &[&str], timeout: Duration) -> Result<Output> {
    // A NUL inside an argument would end the argument early for the child; refuse it instead.
    anyhow::ensure!(
        !args.iter().any(|a| a.contains('\0')),
        "invalid argument (NUL byte) for {:?}",
        tool
    );
    if !tool.path().is_file() {
        return Err(anyhow::anyhow!(
            "{} is not installed",
            tool.path().display()
        ));
    }
    let t0 = Instant::now();
    let exe = tool.path().to_string_lossy().to_string();
    let mut line = quote_arg(&exe);
    for a in args {
        line.push(' ');
        line.push_str(&quote_arg(a));
    }
    let exe_w = wide(&exe);
    let mut line_w = wide(&line);
    let (out_r, out_w) = pipe()?;
    let (err_r, err_w) = pipe()?;
    let (in_r, in_w) = pipe()?;
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = err_w;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    unsafe {
        CreateProcessW(
            PCWSTR(exe_w.as_ptr()),
            Some(PWSTR(line_w.as_mut_ptr())),
            None,
            None,
            true,
            CREATE_NO_WINDOW,
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        )
        .with_context(|| format!("start {}", tool.path().display()))?;
    }
    // The child owns these now.
    close(out_w);
    close(err_w);
    close(in_r);
    // EOF on stdin
    close(in_w);
    close(pi.hThread);
    let out_file = own(out_r);
    let err_file = own(err_r);
    // Both pipes are drained on their own thread so a chatty child cannot block on a full pipe.
    let reader = std::thread::spawn(move || {
        let mut f = out_file;
        let mut b = Vec::new();
        let _ = f.read_to_end(&mut b);
        b
    });
    let err_reader = std::thread::spawn(move || {
        let mut f = err_file;
        let mut b = Vec::new();
        let _ = f.read_to_end(&mut b);
        b
    });
    let mut timed_out = false;
    loop {
        match unsafe { WaitForSingleObject(pi.hProcess, 25) } {
            WAIT_OBJECT_0 => break,
            WAIT_TIMEOUT => {
                if t0.elapsed() > timeout {
                    unsafe {
                        let _ = TerminateProcess(pi.hProcess, 1);
                        let _ = WaitForSingleObject(pi.hProcess, 2000);
                    }
                    timed_out = true;
                    break;
                }
            }
            _ => break,
        }
    }
    let mut exit: u32 = 0;
    unsafe {
        let _ = GetExitCodeProcess(pi.hProcess, &mut exit);
    }
    close(pi.hProcess);
    let outb = reader.join().unwrap_or_default();
    let errb = err_reader.join().unwrap_or_default();
    let out = Output {
        code: exit as i32,
        out: decode(&outb),
        err: decode(&errb),
        timed_out,
    };
    tracing::debug!(
        tool = format!("{tool:?}"),
        args = args.join(" "),
        code = out.code,
        ms = t0.elapsed().as_millis() as u64,
        bytes = outb.len(),
        timed_out,
        "command finished"
    );
    Ok(out)
}

/// The OEM code page of the system (936 on Chinese Windows). `GetOEMCP()` cannot be used: the
/// embedded manifest switches this process to UTF-8, so `GetOEMCP()` would report 65001 here while
/// the console tools still write their own OEM code page into a pipe.
fn system_oem_cp() -> u32 {
    static CP: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *CP.get_or_init(|| {
        super::reg::get_string_opt(
            super::reg::Root::Lm,
            r"SYSTEM\CurrentControlSet\Control\Nls\CodePage",
            "OEMCP",
        )
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|c| *c != 65001)
        .unwrap_or(936)
    })
}

/// UTF-16 when the output starts with a byte order mark, UTF-8 when it is valid UTF-8, otherwise
/// the OEM code page.
pub fn decode(b: &[u8]) -> String {
    if b.is_empty() {
        return String::new();
    }
    let utf16 = (b.len() >= 2 && b[0] == 0xFF && b[1] == 0xFE)
        || (b.len() >= 8 && b[1] == 0 && b[3] == 0 && b[5] == 0);
    if utf16 {
        let body = if b[0] == 0xFF && b[1] == 0xFE {
            &b[2..]
        } else {
            b
        };
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Ok(s) = std::str::from_utf8(b) {
        return s.trim_start_matches('\u{feff}').to_string();
    }
    let cp = system_oem_cp();
    let flags = MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0);
    let n = unsafe { MultiByteToWideChar(cp, flags, b, None) };
    if n <= 0 {
        return String::from_utf8_lossy(b).to_string();
    }
    let mut w = vec![0u16; n as usize];
    unsafe {
        let _ = MultiByteToWideChar(cp, flags, b, Some(&mut w));
    }
    while w.last() == Some(&0) {
        w.pop();
    }
    String::from_utf16_lossy(&w)
}

/// Path of the running executable.
pub fn self_exe() -> String {
    std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf8_and_oem() {
        assert_eq!(decode(b""), "");
        assert_eq!(decode("abc".as_bytes()), "abc");
        // UTF-16LE with BOM: "hi"
        assert_eq!(decode(&[0xFF, 0xFE, 0x68, 0, 0x69, 0]), "hi");
        // GBK bytes decode to 中文 on a Chinese (OEM 936) system; on other OEM code pages the
        // decoder still produces a non-empty string for those bytes.
        let gbk = [0xD6u8, 0xD0, 0xCE, 0xC4];
        if system_oem_cp() == 936 {
            assert_eq!(decode(&gbk), "中文");
        } else {
            assert!(!decode(&gbk).is_empty());
        }
    }

    #[test]
    fn quotes_like_the_c_runtime() {
        assert_eq!(quote_arg("abc"), "abc");
        assert_eq!(quote_arg("a b"), "\"a b\"");
        assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_arg(r"C:\dir with\"), "\"C:\\dir with\\\\\"");
        assert_eq!(quote_arg(""), "\"\"");
    }

    #[test]
    fn only_listed_tools_resolve() {
        for t in [
            Tool::Dism,
            Tool::Netsh,
            Tool::Secedit,
            Tool::Icacls,
            Tool::Wevtutil,
            Tool::Auditpol,
            Tool::Schtasks,
        ] {
            let p = t.path();
            assert!(p.is_file(), "{}", p.display());
            assert_eq!(
                p.parent().unwrap().to_string_lossy().to_ascii_lowercase(),
                sysinfo::system32_dir().to_ascii_lowercase()
            );
        }
    }

    #[test]
    fn runs_a_tool_and_refuses_nul() {
        let o = run(Tool::Wevtutil, &["el"]).expect("wevtutil el");
        assert!(o.ok(), "{} | {}", o.out, o.err);
        assert!(o.out.to_ascii_lowercase().contains("security"));
        assert!(run(Tool::Wevtutil, &["a\0b"]).is_err());
    }
}
