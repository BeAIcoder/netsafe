//! Access control lists, read and written as SDDL text.
//!
//! The question most checks ask is "can a normal (non-administrator) user change this?" - for
//! service binaries, startup entries, folders on the PATH, files inside shares. It is answered
//! from the effective DACL of the object: an allow ACE for a broad group or a specific user with
//! write rights, unless an earlier deny ACE for the same trustee takes it away.
use std::collections::HashMap;

use anyhow::{anyhow, Result};
use windows::core::{BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetNamedSecurityInfoW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, LookupAccountSidW, ACL, DACL_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
};

use super::win_error;

// file rights
const FILE_WRITE_DATA: u32 = 0x2;
const FILE_APPEND_DATA: u32 = 0x4;
const FILE_WRITE_EA: u32 = 0x10;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
const DELETE: u32 = 0x1_0000;
const READ_CONTROL: u32 = 0x2_0000;
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;
const FILE_ALL_ACCESS: u32 = 0x1F_01FF;
const FILE_GENERIC_READ: u32 = 0x0012_0089;
const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
const FILE_GENERIC_EXECUTE: u32 = 0x0012_00A0;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_READ: u32 = 0x8000_0000;
/// Any right that lets someone create, change or delete files.
const WRITE_BITS: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER;

const WELL_KNOWN_ADMINS: &str = "S-1-5-32-544";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

#[derive(Clone, Debug, PartialEq)]
pub struct Ace {
    pub allow: bool,
    pub inherited: bool,
    /// Inherit-only: applies to children, not to the object itself.
    pub inherit_only: bool,
    /// SDDL abbreviation (`WD`, `BU`) or SID text.
    pub trustee: String,
    pub rights: u32,
    pub rights_text: String,
}

#[derive(Clone, Debug, Default)]
pub struct Dacl {
    pub sddl: String,
    pub aces: Vec<Ace>,
    /// No DACL at all: everyone has full access.
    pub null: bool,
}

/// Who stands behind a trustee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Who {
    System,
    Admins,
    TrustedInstaller,
    /// Everyone, Users, Authenticated Users, Guests, Anonymous, Power Users, INTERACTIVE ...
    BroadGroup,
    /// A local or domain account or group identified by its SID.
    Account,
    /// CREATOR OWNER, OWNER RIGHTS: no fixed meaning for our question.
    Ignored,
    Other,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn free_sd(sd: PSECURITY_DESCRIPTOR) {
    unsafe {
        LocalFree(Some(HLOCAL(sd.0)));
    }
}

/// SDDL text of the DACL of a file system object.
pub fn file_sddl(path: &str) -> Result<String> {
    let p = wide(path);
    let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    let rc = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(p.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut sd,
        )
        .0
    };
    if rc != 0 {
        return Err(anyhow!(
            "GetNamedSecurityInfo {path}: {}",
            win_error(rc).message()
        ));
    }
    let s = sd_to_sddl(sd);
    free_sd(sd);
    s
}

pub fn file_dacl(path: &str) -> Result<Dacl> {
    Ok(parse(&file_sddl(path)?))
}

/// DACL of a self-relative security descriptor as SDDL (`D:...`).
pub fn sd_to_sddl(sd: PSECURITY_DESCRIPTOR) -> Result<String> {
    if sd.0.is_null() {
        return Err(anyhow!("null security descriptor"));
    }
    let mut p = PWSTR::null();
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut p,
            None,
        )
        .map_err(|e| anyhow!("SDDL: {}", e.message()))?;
        let s = p.to_string().unwrap_or_default();
        LocalFree(Some(HLOCAL(p.0 as *mut _)));
        Ok(s)
    }
}

/// Parses the DACL part of an SDDL string.
pub fn parse(sddl: &str) -> Dacl {
    let mut d = Dacl {
        sddl: sddl.to_string(),
        aces: vec![],
        null: false,
    };
    let section = match dacl_section(sddl) {
        Some(s) => s,
        None => {
            d.null = true;
            return d;
        }
    };
    for ace in section.split(')').map(|s| s.trim()) {
        let inner = match ace.rfind('(') {
            Some(i) => &ace[i + 1..],
            None => continue,
        };
        if inner.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = inner.split(';').collect();
        if f.len() < 6 {
            continue;
        }
        let kind = f[0];
        let flags = f[1];
        d.aces.push(Ace {
            allow: kind == "A" || kind == "XA" || kind == "OA",
            inherited: flags.contains("ID"),
            inherit_only: flags.contains("IO"),
            trustee: f[5].split_whitespace().next().unwrap_or("").to_string(),
            rights: rights(f[2], kind == "XA"),
            rights_text: f[2].to_string(),
        });
    }
    d
}

/// The text after the top-level `D:` up to `S:` or the end.
fn dacl_section(sddl: &str) -> Option<&str> {
    let b = sddl.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i + 1 < b.len() {
        match b[i] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b'D' if depth == 0 && b[i + 1] == b':' => {
                let rest = &sddl[i + 2..];
                let mut depth = 0usize;
                for (j, c) in rest.char_indices() {
                    match c {
                        '(' => depth += 1,
                        ')' => depth = depth.saturating_sub(1),
                        'S' if depth == 0 && rest[j + 1..].starts_with(':') => {
                            return Some(&rest[..j])
                        }
                        _ => {}
                    }
                }
                return Some(rest);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Numeric rights of an SDDL rights field (`0x1200a9`, `FA`, `FR,FW`, ...).
pub fn rights(text: &str, conditional: bool) -> u32 {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).unwrap_or(0);
    }
    let mut r = 0u32;
    for code in t.split(',') {
        r |= match code {
            "FA" => FILE_ALL_ACCESS,
            "FR" => FILE_GENERIC_READ,
            "FW" => FILE_GENERIC_WRITE,
            "FX" => FILE_GENERIC_EXECUTE,
            "GA" => GENERIC_ALL,
            "GR" => GENERIC_READ,
            "GW" => GENERIC_WRITE,
            "GX" => GENERIC_EXECUTE,
            "MA" => FILE_ALL_ACCESS,
            "SD" | "DT" => DELETE,
            "RC" => READ_CONTROL,
            "WDAC" | "WD" => WRITE_DAC,
            "WO" => WRITE_OWNER,
            "RP" => FILE_WRITE_EA,
            "WP" => FILE_WRITE_DATA,
            "LC" | "LO" => FILE_APPEND_DATA,
            "SW" | "CC" | "CR" => FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES,
            // unknown code: treat as able to change something rather than miss it
            _ => {
                if code.is_empty() {
                    0
                } else {
                    FILE_WRITE_DATA
                }
            }
        };
    }
    if conditional {
        r |= FILE_WRITE_DATA;
    }
    r
}

pub fn rights_allow_write(r: u32) -> bool {
    // FILE_ALL_ACCESS contains read bits too, so it must not be used as a mask here; its write
    // bits are already in WRITE_BITS.
    r & (WRITE_BITS | GENERIC_ALL | GENERIC_WRITE | MAXIMUM_ALLOWED) != 0
}

pub fn rights_allow_read(r: u32) -> bool {
    // reading the content: FILE_READ_DATA (0x1), FILE_READ_EA (0x8), FILE_READ_ATTRIBUTES (0x80).
    // FILE_GENERIC_READ must not be used as a mask (it also contains SYNCHRONIZE and READ_CONTROL).
    const READ_BITS: u32 = 0x1 | 0x8 | 0x80;
    r & (READ_BITS | GENERIC_READ | GENERIC_ALL | MAXIMUM_ALLOWED) != 0
}

/// SDDL abbreviations -> SID text.
fn expand(trustee: &str) -> String {
    match trustee {
        "SY" => "S-1-5-18".into(),
        "BA" => WELL_KNOWN_ADMINS.into(),
        "WD" => "S-1-1-0".into(),
        "BU" => "S-1-5-32-545".into(),
        "AU" => "S-1-5-11".into(),
        "BG" => "S-1-5-32-546".into(),
        "AN" => "S-1-5-7".into(),
        "PU" => "S-1-5-32-547".into(),
        "IU" => "S-1-5-4".into(),
        "NU" => "S-1-5-19".into(),
        "CO" => "S-1-3-0".into(),
        "OW" => "S-1-3-4".into(),
        other => other.to_string(),
    }
}

/// Classifies a trustee. `admin_sids` lists the SIDs that are members of the Administrators group.
pub fn classify(trustee: &str, admin_sids: &[String]) -> Who {
    let sid = expand(trustee);
    if sid == "S-1-5-18" {
        return Who::System;
    }
    if sid == WELL_KNOWN_ADMINS || admin_sids.iter().any(|a| a.eq_ignore_ascii_case(&sid)) {
        return Who::Admins;
    }
    if sid == TRUSTED_INSTALLER || sid.starts_with("S-1-5-80-") {
        return Who::TrustedInstaller;
    }
    match sid.as_str() {
        "S-1-1-0" | "S-1-5-32-545" | "S-1-5-11" | "S-1-5-32-546" | "S-1-5-7" | "S-1-5-32-547"
        | "S-1-5-4" | "S-1-5-32-555" | "S-1-5-32-551" | "S-1-2-0" | "S-1-2-1" => Who::BroadGroup,
        "S-1-3-0" | "S-1-3-4" => Who::Ignored,
        s if s.starts_with("S-1-5-21-") => Who::Account,
        _ => Who::Other,
    }
}

/// Account name for a SID (`DOMAIN\\name`), as far as it can be looked up.
pub fn sid_name(sid: &str) -> Option<String> {
    let sid = expand(sid);
    let w = wide(&sid);
    let mut psid = PSID(std::ptr::null_mut());
    unsafe {
        ConvertStringSidToSidW(PCWSTR(w.as_ptr()), &mut psid).ok()?;
        let mut name = vec![0u16; 256];
        let mut domain = vec![0u16; 256];
        let mut n = 256u32;
        let mut dn = 256u32;
        let mut usage = SID_NAME_USE(0);
        let ok = LookupAccountSidW(
            PCWSTR::null(),
            psid,
            Some(PWSTR(name.as_mut_ptr())),
            &mut n,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut dn,
            &mut usage,
        )
        .is_ok();
        LocalFree(Some(HLOCAL(psid.0)));
        if !ok {
            return None;
        }
        let name = String::from_utf16_lossy(&name[..n as usize]);
        let domain = String::from_utf16_lossy(&domain[..dn as usize]);
        Some(if domain.is_empty() {
            name
        } else {
            format!("{domain}\\{name}")
        })
    }
}

/// Human readable trustee: account name where one exists, otherwise the abbreviation or SID.
pub fn trustee_name(trustee: &str, cache: &mut HashMap<String, String>) -> String {
    if let Some(n) = cache.get(trustee) {
        return n.clone();
    }
    let sid = expand(trustee);
    let name = sid_name(&sid).unwrap_or_else(|| {
        if trustee.starts_with("S-") {
            trustee.to_string()
        } else {
            format!("{trustee} ({sid})")
        }
    });
    cache.insert(trustee.to_string(), name.clone());
    name
}

/// Which non-administrators can write / read an object.
#[derive(Clone, Debug, Default)]
pub struct Access {
    pub write: Vec<String>,
    pub read: Vec<String>,
    pub null_dacl: bool,
}

/// Evaluates a DACL for non-administrators. `admin_sids`: members of Administrators.
pub fn evaluate(dacl: &Dacl, admin_sids: &[String], cache: &mut HashMap<String, String>) -> Access {
    let mut acc = Access {
        write: vec![],
        read: vec![],
        null_dacl: dacl.null,
    };
    if dacl.null {
        return acc;
    }
    for ace in dacl.aces.iter().filter(|a| !a.inherit_only) {
        let who = classify(&ace.trustee, admin_sids);
        if !matches!(who, Who::BroadGroup | Who::Account) {
            continue;
        }
        let name = trustee_name(&ace.trustee, cache);
        let hit_w = rights_allow_write(ace.rights);
        let hit_r = rights_allow_read(ace.rights);
        if ace.allow {
            if hit_w && !acc.write.contains(&name) {
                acc.write.push(name.clone());
            }
            if hit_r && !acc.read.contains(&name) {
                acc.read.push(name);
            }
        } else {
            if hit_w {
                acc.write.retain(|w| w != &name);
            }
            if hit_r {
                acc.read.retain(|r| r != &name);
            }
        }
    }
    acc
}

/// Replaces the DACL of a file system object with the given SDDL. `protect` stops inheritance
/// from the parent folder.
pub fn apply_sddl(path: &str, dacl_sddl: &str, protect: bool) -> Result<()> {
    let w = wide(dacl_sddl);
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(w.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| anyhow!("bad SDDL: {}", e.message()))?;
        let mut present = BOOL(0);
        let mut defaulted = BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let got = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted).is_ok()
            && present.as_bool();
        if !got {
            free_sd(sd);
            return Err(anyhow!("the SDDL has no DACL"));
        }
        let info = if protect {
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            DACL_SECURITY_INFORMATION
        };
        let p = wide(path);
        let rc = SetNamedSecurityInfoW(
            PCWSTR(p.as_ptr()),
            SE_FILE_OBJECT,
            info,
            None,
            None,
            Some(dacl as *const ACL),
            None,
        )
        .0;
        free_sd(sd);
        if rc != 0 {
            return Err(anyhow!(
                "SetNamedSecurityInfo {path}: {}",
                win_error(rc).message()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sddl() {
        let d = parse("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;ID;FA;;;S-1-5-21-1-2-3-1001)(A;OICIIO;FW;;;WD)(D;;FW;;;BG)");
        assert!(!d.null);
        assert_eq!(d.aces.len(), 6);
        assert!(d.aces[0].allow && !d.aces[0].inherited);
        assert!(!d.aces[2].inherited && d.aces[2].rights == 0x1200a9);
        assert!(d.aces[3].inherited);
        assert!(d.aces[4].inherit_only);
        assert!(!d.aces[5].allow);
        assert!(!parse("O:BAG:SYD:AR(A;;FA;;;BA)").null);
        assert!(parse("O:BAG:SY").null);
        assert_eq!(
            dacl_section("O:BAG:SYD:(A;;FA;;;BA)S:(AU;SA;FA;;;WD)"),
            Some("(A;;FA;;;BA)")
        );
    }

    #[test]
    fn rights_codes() {
        assert_eq!(rights("0x1200a9", false), 0x1200a9);
        assert!(rights_allow_write(rights("FA", false)));
        assert!(rights_allow_write(rights("FW", false)));
        assert!(!rights_allow_write(rights("FR", false)));
        assert!(rights_allow_read(rights("FR", false)));
        assert!(!rights_allow_read(rights("FW", false)));
        assert!(rights_allow_write(rights("RP", false)));
        assert!(
            rights_allow_write(rights("ZZ", false)),
            "unknown codes count as write"
        );
    }

    #[test]
    fn classifies_trustees() {
        let admins = vec!["S-1-5-21-9-9-9-500".to_string()];
        assert_eq!(classify("SY", &admins), Who::System);
        assert_eq!(classify("BA", &admins), Who::Admins);
        assert_eq!(classify("S-1-5-21-9-9-9-500", &admins), Who::Admins);
        assert_eq!(classify("WD", &admins), Who::BroadGroup);
        assert_eq!(classify("BU", &admins), Who::BroadGroup);
        assert_eq!(classify("S-1-5-21-9-9-9-1001", &admins), Who::Account);
        assert_eq!(classify("CO", &admins), Who::Ignored);
    }

    #[test]
    fn evaluates_a_windows_directory() {
        let sys32 = format!(r"{}\System32", crate::sys::sysinfo::windows_dir());
        let dacl = file_dacl(&sys32).expect("System32 DACL");
        assert!(!dacl.null, "{}", dacl.sddl);
        let mut cache = HashMap::new();
        let acc = evaluate(&dacl, &[], &mut cache);
        assert!(acc.write.is_empty(), "{:?}", acc.write);
        assert!(
            acc.read.iter().any(|r| r.contains("Users")),
            "{:?} / {}",
            acc.read,
            dacl.sddl
        );
    }
}
