//! OS version, elevation, console helpers, process environment.
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Console::{
    AttachConsole, SetConsoleCP, SetConsoleOutputCP, ATTACH_PARENT_PROCESS,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::sys::reg::{self, Root};
use crate::{t, tf};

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
    let install = reg::get_u32_opt(Root::Lm, CV, "InstallDate")
        .map(|s| super::wmi::unix_to_local(s as u64))
        .unwrap_or_default();
    // Windows 11 keeps the string "Windows 10 ..." in ProductName; build 22000+ is Windows 11.
    let product_name = match reg::get_string_opt(Root::Lm, CV, "ProductName") {
        Some(p) if build >= 22000 && p.starts_with("Windows 10") => {
            format!("Windows 11{}", &p["Windows 10".len()..])
        }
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
    std::env::var("SystemRoot")
        .or_else(|_| std::env::var("windir"))
        .unwrap_or_else(|_| r"C:\Windows".into())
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

/// Domain join / MDM context of this machine.
#[derive(Clone, Debug, Default)]
pub struct ManagedStatus {
    /// NetBIOS domain name when the machine is domain-joined.
    pub domain: Option<String>,
    /// True when an MDM enrollment account is present (Intune and similar).
    pub mdm: bool,
}

pub fn managed_status() -> ManagedStatus {
    let domain = reg::get_string_opt(
        Root::Lm,
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        "Domain",
    )
    .or_else(|| {
        reg::get_string_opt(
            Root::Lm,
            r"SYSTEM\CurrentControlSet\Control\Lsa",
            "JoinDomain",
        )
    })
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
    // Built-in Windows placeholder enrollments ("Deploy Authority", "Cloud Authority",
    // "Local Authority") exist on unmanaged PCs; real MDM enrollment (Intune etc.) uses a
    // provider such as "MS DM Server", so exclude the placeholders.
    let mdm = reg::enum_keys(Root::Lm, r"SOFTWARE\Microsoft\Enrollments")
        .iter()
        .any(|k| {
            let p = format!(r"SOFTWARE\Microsoft\Enrollments\{k}");
            let provider = reg::get_string_opt(Root::Lm, &p, "ProviderID").unwrap_or_default();
            is_real_mdm_provider(&provider)
        })
        || !reg::enum_keys(Root::Lm, r"SOFTWARE\Microsoft\Provisioning\OMADM\Accounts").is_empty();
    ManagedStatus { domain, mdm }
}

/// True when an enrollment `ProviderID` means a real MDM service (e.g. `MS DM Server` for
/// Intune). Windows always writes placeholder enrollments for Deploy/Cloud/Local Authority.
pub fn is_real_mdm_provider(provider: &str) -> bool {
    let p = provider.trim().to_ascii_lowercase();
    !p.is_empty()
        && !matches!(
            p.as_str(),
            "deploy authority" | "cloud authority" | "local authority"
        )
}

/// One-line hint when this is a managed machine; `None` on unmanaged PCs.
pub fn managed_environment_hint() -> Option<String> {
    let st = managed_status();
    match (st.domain.as_deref(), st.mdm) {
        (Some(d), true) => Some(tf!(
            "已加入域 {d} 并存在 MDM 注册：本地修复可能被组策略或 MDM 策略覆盖，执行前请确认受管策略。",
            "Joined to domain {d} with MDM enrollment: local fixes may be overridden by Group Policy or MDM; verify managed policy first."
        )),
        (Some(d), false) => Some(tf!(
            "已加入域 {d}：本地修复可能被组策略覆盖，执行前请确认受管策略。",
            "Joined to domain {d}: local fixes may be overridden by Group Policy; verify managed policy first."
        )),
        (None, true) => Some(t!(
            "存在 MDM 注册（如 Intune）：本地修复可能被 MDM 策略覆盖，执行前请确认受管策略。",
            "MDM enrollment detected (e.g. Intune): local fixes may be overridden by MDM policy; verify managed policy first."
        ).to_string()),
        (None, false) => None,
    }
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
        assert_eq!(
            expand_env(r"a%NETSAFE_T%b\%NOPE_XYZ%\%"),
            r"axyb\%NOPE_XYZ%\%"
        );
        assert_eq!(expand_env("plain"), "plain");
        std::env::remove_var("NETSAFE_T");
    }

    #[test]
    fn placeholder_enrollments_are_not_mdm() {
        assert!(!is_real_mdm_provider("Deploy Authority"));
        assert!(!is_real_mdm_provider("cloud authority"));
        assert!(!is_real_mdm_provider(""));
        assert!(is_real_mdm_provider("MS DM Server"));
        assert!(is_real_mdm_provider("Contoso MDM"));
    }
}
