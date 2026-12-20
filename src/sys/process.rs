//! Processes (through WMI) and the signature of executable files.
//!
//! Two kinds of signatures exist on Windows:
//!  * embedded (Authenticode): checked with `WinVerifyTrust(WTD_CHOICE_FILE)`;
//!  * catalog signatures: the file hash is listed in a `.cat` file under `CatRoot`. `WinVerifyTrust`
//!    on the file alone does not find those, so the hash is looked up with `CryptCATAdmin*` and the
//!    catalog file itself is verified like any signed file.
use anyhow::Result;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext, CryptCATAdminAcquireContext2,
    CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext,
    CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

use super::wmi::{RowExt, Wmi};

#[derive(Clone, Debug)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    /// Empty for protected system processes.
    pub path: String,
    pub cmdline: String,
    pub session: u32,
}

pub fn list(w: &Wmi) -> Result<Vec<Proc>> {
    let rows = w.query("SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, SessionId FROM Win32_Process")?;
    Ok(rows
        .iter()
        .map(|r| Proc {
            pid: r.u("ProcessId").unwrap_or(0) as u32,
            ppid: r.u("ParentProcessId").unwrap_or(0) as u32,
            name: r.s("Name").unwrap_or_default(),
            path: r.s("ExecutablePath").unwrap_or_default(),
            cmdline: r.s("CommandLine").unwrap_or_default(),
            session: r.u("SessionId").unwrap_or(0) as u32,
        })
        .collect())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sig {
    /// Not checked (should not leave `verify`).
    Unchecked,
    /// Signed with a certificate whose chain is valid.
    Valid,
    /// Signed, but the certificate chain has a problem (expired, untrusted root): still intact.
    ValidChainProblem,
    /// No signature at all.
    None,
    /// Signed, but the file was changed afterwards or the publisher is distrusted.
    Invalid,
    /// The file does not exist or cannot be opened.
    Missing,
}

#[derive(Clone, Debug)]
pub struct Signature {
    pub sig: Sig,
    /// Raw WinVerifyTrust result (0 = valid; for diagnostics).
    pub code: i32,
    /// Publisher as shown on the certificate (`Microsoft Windows`, `Tencent ...`).
    pub signer: String,
    pub company: String,
    pub file_version: String,
}

const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// WinVerifyTrust on one file (embedded signature, or a `.cat` file itself).
/// Returns `(hr, classification, signer name)`.
fn trust_file(path: &str, with_signer: bool) -> (i32, Sig, String) {
    let w = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(w.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut file;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    // cache only: never touch the network
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let hr = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        )
    };
    let sig = match hr {
        0 => Sig::Valid,
        TRUST_E_NOSIGNATURE => Sig::None,
        h if h == 0x800B0101u32 as i32 /* CERT_E_EXPIRED */ || h == 0x800B0109u32 as i32 /* CERT_E_UNTRUSTEDROOT */ => Sig::ValidChainProblem,
        h if (h as u32) == 0x8007_0002 || (h as u32) == 0x8007_0003 || (h as u32) == 0x8007_0005 => Sig::Missing,
        _ => Sig::Invalid,
    };
    let mut signer = String::new();
    if with_signer && matches!(sig, Sig::Valid | Sig::ValidChainProblem | Sig::Invalid) {
        unsafe {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !prov.is_null() {
                let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
                if !sgnr.is_null() {
                    let cert = WTHelperGetProvCertFromChain(sgnr, 0);
                    if !cert.is_null() {
                        // for embedded signatures pCert is the signer certificate; for a catalog it
                        // is the certificate that signed the catalog
                        if let Some(name) = cert_name(&(*cert).pCert) {
                            signer = name;
                        }
                    }
                }
            }
        }
    }
    // release the state data
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        );
    }
    (hr, sig, signer)
}

fn cert_name(cert: &*const windows::Win32::Security::Cryptography::CERT_CONTEXT) -> Option<String> {
    if cert.is_null() {
        return None;
    }
    let mut name = [0u16; 256];
    let n = unsafe {
        CertGetNameStringW(
            *cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut name),
        )
    };
    if n > 1 {
        Some(String::from_utf16_lossy(&name[..n as usize - 1]))
    } else {
        None
    }
}

/// Looks a file up in the system catalogs (SHA-256 first, then SHA-1 catalogs). Returns the path
/// of the catalog that lists the file's hash.
fn catalog_for_file(path: &str) -> Option<String> {
    let w = wide(path);
    unsafe {
        let file = CreateFileW(
            PCWSTR(w.as_ptr()),
            0x8000_0000, /* GENERIC_READ */
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()?;
        let mut found = None;
        for alg in [Some("SHA256"), Some("SHA1"), None] {
            let mut admin: isize = 0;
            let acquired = match alg {
                Some(a) => {
                    let aw = wide(a);
                    CryptCATAdminAcquireContext2(
                        &mut admin,
                        None,
                        PCWSTR(aw.as_ptr()),
                        None,
                        Some(0),
                    )
                    .is_ok()
                        && admin != 0
                }
                None => {
                    CryptCATAdminAcquireContext(&mut admin, None, Some(0)).is_ok() && admin != 0
                }
            };
            if !acquired {
                continue;
            }
            let mut hash = [0u8; 64];
            let mut cb = hash.len() as u32;
            if CryptCATAdminCalcHashFromFileHandle2(
                admin,
                file,
                &mut cb,
                Some(hash.as_mut_ptr()),
                Some(0),
            )
            .is_ok()
                && cb as usize <= hash.len()
            {
                let hinfo =
                    CryptCATAdminEnumCatalogFromHash(admin, &hash[..cb as usize], Some(0), None);
                if hinfo != 0 {
                    let mut info = CATALOG_INFO {
                        cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
                        wszCatalogFile: [0u16; 260],
                    };
                    if CryptCATCatalogInfoFromContext(hinfo, &mut info, 0).is_ok() {
                        let len = info
                            .wszCatalogFile
                            .iter()
                            .position(|c| *c == 0)
                            .unwrap_or(0);
                        found = Some(String::from_utf16_lossy(&info.wszCatalogFile[..len]));
                    }
                    let _ = CryptCATAdminReleaseCatalogContext(admin, hinfo, 0);
                }
            }
            let _ = CryptCATAdminReleaseContext(admin, 0);
            if found.is_some() {
                break;
            }
        }
        let _ = CloseHandle(file);
        found
    }
}

/// Verifies a file's signature without network access: embedded first, then system catalogs.
/// `with_signer = false` skips reading the publisher.
pub fn verify(path: &str, with_signer: bool) -> Signature {
    let mut out = Signature {
        sig: Sig::Unchecked,
        code: 0,
        signer: String::new(),
        company: String::new(),
        file_version: String::new(),
    };
    if !std::path::Path::new(path).is_file() {
        out.sig = Sig::Missing;
        return out;
    }
    let (hr, sig, signer) = trust_file(path, with_signer);
    out.code = hr;
    out.sig = sig;
    out.signer = signer;
    if out.sig == Sig::None {
        if let Some(cat) = catalog_for_file(path) {
            let (chr, csig, csigner) = trust_file(&cat, with_signer);
            tracing::debug!(
                file = path,
                catalog = cat.as_str(),
                catalog_hr = format!("0x{:08X}", chr as u32),
                catalog_sig = format!("{csig:?}"),
                "catalog signature"
            );
            out.code = chr;
            match csig {
                Sig::Valid | Sig::ValidChainProblem => {
                    out.sig = csig;
                    out.signer = csigner;
                }
                _ => {
                    out.sig = Sig::Invalid;
                    if out.signer.is_empty() {
                        out.signer = format!("catalog 0x{:08X}", chr as u32);
                    }
                }
            }
        }
    }
    if out.sig != Sig::Missing && out.sig != Sig::Unchecked {
        let (company, version) = version_info(path);
        out.company = company;
        out.file_version = version;
    }
    if out.sig == Sig::Invalid && out.signer.is_empty() {
        out.signer = format!("0x{:08X}", out.code as u32);
    }
    out
}

/// `(company, file version)` from the version resource.
pub fn version_info(path: &str) -> (String, String) {
    let w = wide(path);
    unsafe {
        let size = GetFileVersionInfoSizeW(PCWSTR(w.as_ptr()), None);
        if size == 0 {
            return (String::new(), String::new());
        }
        let mut buf = vec![0u8; size as usize];
        if GetFileVersionInfoW(
            PCWSTR(w.as_ptr()),
            None,
            size,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
        )
        .is_err()
        {
            return (String::new(), String::new());
        }
        // the translation table says which language block to read
        let mut p: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let mut sub: Vec<u16> = wide(r"\VarFileInfo\Translation");
        let mut key = String::new();
        if VerQueryValueW(
            buf.as_ptr() as *const _,
            PCWSTR(sub.as_ptr()),
            &mut p,
            &mut len,
        )
        .as_bool()
            && !p.is_null()
            && len >= 4
        {
            let pair = std::slice::from_raw_parts(p as *const u16, 2);
            key = format!("{:04X}{:04X}", pair[0], pair[1]);
        }
        let mut read = |what: &str| -> String {
            sub = wide(&format!("\\StringFileInfo\\{key}\\{what}"));
            if !VerQueryValueW(
                buf.as_ptr() as *const _,
                PCWSTR(sub.as_ptr()),
                &mut p,
                &mut len,
            )
            .as_bool()
                || p.is_null()
            {
                return String::new();
            }
            let s = std::slice::from_raw_parts(p as *const u16, len as usize);
            String::from_utf16_lossy(&s[..s.iter().position(|c| *c == 0).unwrap_or(s.len())])
        };
        let company = read("CompanyName");
        let version = read("FileVersion");
        (company, version)
    }
}

impl Signature {
    pub fn signed(&self) -> bool {
        matches!(self.sig, Sig::Valid | Sig::ValidChainProblem)
    }
}

/// `verify` with a process-wide cache: the same binary is checked by several checks
/// (services, scheduled tasks, startup entries, running processes).
pub fn verify_cached(path: &str, with_signer: bool) -> Signature {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<String, Signature>>> = OnceLock::new();
    let get = || CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = path.to_ascii_lowercase();
    if let Ok(c) = get().lock() {
        if let Some(s) = c.get(&key) {
            // a cached entry without signer is enough when the signer was not requested or is not applicable
            if !with_signer
                || !s.signer.is_empty()
                || matches!(s.sig, Sig::Missing | Sig::None | Sig::Unchecked)
            {
                return s.clone();
            }
        }
    }
    let s = verify(path, with_signer);
    if let Ok(mut c) = get().lock() {
        c.insert(key, s.clone());
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_system_and_tool_files() {
        let sys = crate::sys::sysinfo::system32_dir();
        // catalog-signed system file
        let notepad = verify(&format!(r"{sys}\notepad.exe"), true);
        assert!(notepad.signed(), "{notepad:?}");
        assert!(
            notepad.signer.to_ascii_lowercase().contains("microsoft"),
            "{notepad:?}"
        );
        // embedded signature (Windows PowerShell 5.1 host is Authenticode-signed)
        let ps = verify(
            &format!(r"{sys}\WindowsPowerShell\v1.0\powershell.exe"),
            true,
        );
        assert!(ps.signed(), "{ps:?}");
        assert!(
            ps.signer.to_ascii_lowercase().contains("microsoft"),
            "{ps:?}"
        );
        assert_eq!(verify(r"C:\no\such\file.exe", false).sig, Sig::Missing);
        // this test's own executable is not signed
        let me = std::env::current_exe().unwrap();
        assert_eq!(verify(&me.to_string_lossy(), true).sig, Sig::None);
    }

    #[test]
    fn lists_processes() {
        crate::sys::com::init_thread();
        let w = Wmi::cimv2().expect("wmi");
        let ps = list(&w).expect("processes");
        assert!(ps
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case("explorer.exe")
                || p.name.eq_ignore_ascii_case("csrss.exe")));
        assert!(ps
            .iter()
            .any(|p| p.path.to_ascii_lowercase().contains("\\windows\\")));
    }
}
