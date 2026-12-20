//! Service Control Manager: enumerate services with their configuration, change the start type.
use anyhow::{anyhow, Context, Result};
use windows::core::{HRESULT, PCWSTR};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA};
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, EnumServicesStatusExW,
    OpenSCManagerW, OpenServiceW, QueryServiceConfig2W, QueryServiceConfigW, QueryServiceStatusEx,
    StartServiceW, ENUM_SERVICE_STATUS_PROCESSW, ENUM_SERVICE_TYPE, QUERY_SERVICE_CONFIGW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
    SC_STATUS_PROCESS_INFO, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
    SERVICE_CONTROL_STOP, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_ERROR, SERVICE_NO_CHANGE,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_START_TYPE,
    SERVICE_STATE_ALL, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_WIN32,
};

pub const BOOT_START: u32 = 0;
pub const SYSTEM_START: u32 = 1;
pub const AUTO_START: u32 = 2;
pub const DEMAND_START: u32 = 3;
pub const DISABLED: u32 = 4;

#[derive(Clone, Debug)]
pub struct ServiceInfo {
    /// Service name (registry key name), not the display name.
    pub name: String,
    pub display: String,
    /// 1 = stopped, 2 = start pending, 3 = stop pending, 4 = running
    pub state: u32,
    pub start: u32,
    pub path: String,
    /// Account the service runs as (`LocalSystem`, `NT AUTHORITY\LocalService`, ...).
    pub account: String,
    pub delayed_auto: bool,
    pub pid: u32,
}

impl ServiceInfo {
    pub fn running(&self) -> bool {
        self.state == 4
    }

    pub fn is_system_account(&self) -> bool {
        let a = self.account.to_ascii_lowercase();
        a == "localsystem" || a == "local system" || a.is_empty()
    }
}

pub fn start_name(start: u32) -> &'static str {
    match start {
        BOOT_START => "Boot",
        SYSTEM_START => "System",
        AUTO_START => "Automatic",
        DEMAND_START => "Manual",
        DISABLED => "Disabled",
        _ => "Unknown",
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct Scm(SC_HANDLE);

impl Drop for Scm {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn open_scm() -> Result<Scm> {
    let h = unsafe {
        OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        )
    }
    .map_err(|e| anyhow!("OpenSCManager: {e}"))?;
    Ok(Scm(h))
}

/// `(start type, binary path, account, delayed auto start, display name)`
fn read_config(h: SC_HANDLE) -> Result<(u32, String, String, bool, String)> {
    let mut needed = 0u32;
    unsafe {
        let _ = QueryServiceConfigW(h, None, 0, &mut needed);
    }
    if needed == 0 {
        return Err(anyhow!("QueryServiceConfig returned no size"));
    }
    let mut buf = vec![0u8; needed as usize + 64];
    let p = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
    unsafe {
        QueryServiceConfigW(h, Some(p), buf.len() as u32, &mut needed)?;
        let c = &*p;
        let start = c.dwStartType.0;
        let path = c.lpBinaryPathName.to_string().unwrap_or_default();
        let account = c.lpServiceStartName.to_string().unwrap_or_default();
        let display = c.lpDisplayName.to_string().unwrap_or_default();
        let mut delayed = false;
        let mut d = [0u8; 16];
        let mut dn = 0u32;
        if QueryServiceConfig2W(
            h,
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            Some(&mut d),
            &mut dn,
        )
        .is_ok()
        {
            delayed = (*(d.as_ptr() as *const SERVICE_DELAYED_AUTO_START_INFO))
                .fDelayedAutostart
                .as_bool();
        }
        Ok((start, path, account, delayed, display))
    }
}

/// Every Win32 service (drivers are not included).
pub fn query_all() -> Result<Vec<ServiceInfo>> {
    let scm = open_scm()?;
    let mut buf: Vec<u8> = Vec::new();
    let entries = loop {
        let mut needed = 0u32;
        let mut returned = 0u32;
        let mut resume = 0u32;
        let r = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                if buf.is_empty() { None } else { Some(&mut buf) },
                &mut needed,
                &mut returned,
                Some(&mut resume),
                PCWSTR::null(),
            )
        };
        match r {
            Ok(()) => break returned as usize,
            Err(e)
                if e.code() == HRESULT::from_win32(ERROR_MORE_DATA.0)
                    || e.code() == HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0) =>
            {
                // 10% head room: services can be installed between the two calls
                buf = vec![0u8; needed as usize + needed as usize / 10 + 1024];
            }
            Err(e) => return Err(anyhow!("EnumServicesStatusEx: {e}")),
        }
    };
    let base = buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
    let mut out = Vec::with_capacity(entries);
    for i in 0..entries {
        let e = unsafe { &*base.add(i) };
        let mut info = ServiceInfo {
            name: unsafe { e.lpServiceName.to_string() }.unwrap_or_default(),
            display: unsafe { e.lpDisplayName.to_string() }.unwrap_or_default(),
            state: e.ServiceStatusProcess.dwCurrentState.0,
            start: u32::MAX,
            path: String::new(),
            account: String::new(),
            delayed_auto: false,
            pid: e.ServiceStatusProcess.dwProcessId,
        };
        unsafe {
            if let Ok(h) = OpenServiceW(
                scm.0,
                PCWSTR(wide(&info.name).as_ptr()),
                SERVICE_QUERY_CONFIG,
            ) {
                if let Ok(c) = read_config(h) {
                    info.start = c.0;
                    info.path = c.1;
                    info.account = c.2;
                    info.delayed_auto = c.3;
                    info.display = c.4;
                }
                let _ = CloseServiceHandle(h);
            }
        }
        out.push(info);
    }
    Ok(out)
}

/// One service by its service name.
pub fn query(name: &str) -> Result<ServiceInfo> {
    let scm = open_scm()?;
    let h = unsafe {
        OpenServiceW(
            scm.0,
            PCWSTR(wide(name).as_ptr()),
            SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS,
        )
    }
    .map_err(|e| anyhow!("OpenService {name}: {e}"))?;
    let mut sbuf = [0u8; 64];
    let mut needed = 0u32;
    let (state, pid) = unsafe {
        let r = QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, Some(&mut sbuf), &mut needed);
        let _ = CloseServiceHandle(h);
        r?;
        let s = &*(sbuf.as_ptr() as *const SERVICE_STATUS_PROCESS);
        (s.dwCurrentState.0, s.dwProcessId)
    };
    let scm2 = open_scm()?;
    let h = unsafe { OpenServiceW(scm2.0, PCWSTR(wide(name).as_ptr()), SERVICE_QUERY_CONFIG) }
        .map_err(|e| anyhow!("OpenService {name}: {e}"))?;
    let c = unsafe {
        let r = read_config(h);
        let _ = CloseServiceHandle(h);
        r
    }
    .context("QueryServiceConfig")?;
    Ok(ServiceInfo {
        name: name.to_string(),
        display: c.4,
        state,
        start: c.0,
        path: c.1,
        account: c.2,
        delayed_auto: c.3,
        pid,
    })
}

/// Changes the start type of a service.
pub fn set_start(name: &str, start: u32) -> Result<()> {
    let scm = open_scm()?;
    let h = unsafe { OpenServiceW(scm.0, PCWSTR(wide(name).as_ptr()), SERVICE_CHANGE_CONFIG) }
        .map_err(|e| anyhow!("OpenService {name}: {e}"))?;
    let r = unsafe {
        let r = ChangeServiceConfigW(
            h,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_START_TYPE(start),
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        );
        let _ = CloseServiceHandle(h);
        r
    };
    r.map_err(|e| anyhow!("ChangeServiceConfig {name}: {e}"))
}

pub fn start_service(name: &str) -> Result<()> {
    let scm = open_scm()?;
    let h = unsafe { OpenServiceW(scm.0, PCWSTR(wide(name).as_ptr()), SERVICE_START) }
        .map_err(|e| anyhow!("OpenService {name}: {e}"))?;
    let r = unsafe {
        let r = StartServiceW(h, None);
        let _ = CloseServiceHandle(h);
        r
    };
    r.map_err(|e| anyhow!("StartService {name}: {e}"))
}

pub fn stop_service(name: &str) -> Result<()> {
    let scm = open_scm()?;
    let h = unsafe { OpenServiceW(scm.0, PCWSTR(wide(name).as_ptr()), SERVICE_STOP) }
        .map_err(|e| anyhow!("OpenService {name}: {e}"))?;
    let r = unsafe {
        let mut status = SERVICE_STATUS::default();
        let r = ControlService(h, SERVICE_CONTROL_STOP, &mut status);
        let _ = CloseServiceHandle(h);
        r
    };
    r.map_err(|e| anyhow!("ControlService {name}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_services() {
        let all = query_all().expect("services");
        assert!(all.len() > 50);
        let w32 = all.iter().find(|s| s.name == "wuauserv").expect("wuauserv");
        assert_eq!(w32.start, DEMAND_START);
        assert!(
            all.iter().all(|s| s.start <= DISABLED),
            "a start type could not be read"
        );
    }

    #[test]
    fn queries_one_service() {
        let s = query("winmgmt").expect("winmgmt");
        assert_eq!(s.start, AUTO_START);
        assert!(s.path.to_ascii_lowercase().contains("svchost"));
    }
}
