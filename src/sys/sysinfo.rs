//! OS version, elevation, console helpers, process environment.
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Console::{
    AttachConsole, SetConsoleCP, SetConsoleOutputCP, ATTACH_PARENT_PROCESS,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::sys::reg::{self, Root};

pub struct OsInfo {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub ubr: u32,
    pub display_version: String,
    pub edition_id: String,
    pub product_name: String,
    pub build_lab: String,
    /// `build.ubr`
    pub full_build: String,
    /// Local date-time of the OS installation (may be empty).
    pub install_date: String,
    pub is_server: bool,
}

const CV: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const PRODUCT_OPTIONS: &str = r"SYSTEM\CurrentControlSet\Control\ProductOptions";

pub fn os_info() -> OsInfo {
    // The registry values are what Windows itself reports (RtlGetVersion would need the WDK bindings).
    let major = reg::get_u32_opt(Root::Lm, CV, "CurrentMajorVersionNumber").unwrap_or(0);
    let minor = reg::get_u32_opt(Root::Lm, CV, "CurrentMinorVersionNumber").unwrap_or(0);
    // CurrentBuildNumber is stored as text ("26200").
    let build = reg::get_string_opt(Root::Lm, CV, "CurrentBuildNumber")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    // ProductType: WinNT = workstation, ServerNT / LanmanNT = server
    let is_server = reg::get_string_opt(Root::Lm, PRODUCT_OPTIONS, "ProductType")
        .map(|s| !s.eq_ignore_ascii_case("WinNT"))
        .unwrap_or(false);
    let ubr = reg::get_u32_opt(Root::Lm, CV, "UBR").unwrap_or(0);
    let install = reg::get_u32_opt(Root::Lm, CV, "InstallDate").map(|s| super::wmi::unix_to_local(s as u64)).unwrap_or_default();
    // Windows 11 keeps the string "Windows 10 ..." in ProductName; build 22000+ is Windows 11.
    let product_name = match reg::get_string_opt(Root::Lm, CV, "ProductName") {
        Some(p) if build >= 22000 && p.starts_with("Windows 10") => format!("Windows 11{}", &p["Windows 10".len()..]),
        Some(p) => p,
        None => String::new(),
    };
    OsInfo {
        major,
        minor,
        build,
        ubr,
        display_version: reg::get_string_opt(Root::Lm, CV, "DisplayVersion")
            .or_else(|| reg::get_string_opt(Root::Lm, CV, "ReleaseId"))
            .unwrap_or_default(),
        edition_id: reg::get_string_opt(Root::Lm, CV, "EditionID").unwrap_or_default(),
        product_name,
        build_lab: reg::get_string_opt(Root::Lm, CV, "BuildLabEx").unwrap_or_default(),
        full_build: format!("{build}.{ubr}"),
        install_date: install,
        is_server,
    }
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION::default();
        let mut ret = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elev as *mut TOKEN_ELEVATION as *mut core::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elev.TokenIsElevated != 0
    }
}

/// When started as a GUI-subsystem program with command line arguments, attach to the console of the
/// parent (cmd / PowerShell) so that output is visible, and switch it to UTF-8.
pub fn attach_console_for_cli() {
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        let _ = SetConsoleOutputCP(65001);
        let _ = SetConsoleCP(65001);
    }
}

/// Windows directory (e.g. `C:\Windows`).
pub fn windows_dir() -> String {
    std::env::var("SystemRoot").or_else(|_| std::env::var("windir")).unwrap_or_else(|_| r"C:\Windows".into())
}

pub fn expand_env(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find('%') {
        out.push_str(&rest[..a]);
        let after = &rest[a + 1..];
        match after.find('%') {
            Some(b) if b > 0 => {
                let name = &after[..b];
                match std::env::var(name) {
                    Ok(v) => out.push_str(&v),
                    Err(_) => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[b + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// System directory as used in service paths: `C:\Windows\system32`.
pub fn system32_dir() -> String {
    format!(r"{}\System32", windows_dir())
}

/// Resolves a system tool to its full path (the tool only ever calls executables that ship with Windows).
pub fn sys_tool(name: &str) -> String {
    format!(r"{}\{}", system32_dir(), name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_percent_variables() {
        std::env::set_var("NETSAFE_T", "xy");
        assert_eq!(expand_env(r"a%NETSAFE_T%b\%NOPE_XYZ%\%"), r"axyb\%NOPE_XYZ%\%");
        assert_eq!(expand_env("plain"), "plain");
        std::env::remove_var("NETSAFE_T");
    }
}
