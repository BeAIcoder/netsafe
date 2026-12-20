//! Local accounts, password and lockout policy, group membership, shares (NetApi32).
use anyhow::{anyhow, Result};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_MORE_DATA, WIN32_ERROR};
use windows::Win32::Storage::FileSystem::{NetShareEnum, SHARE_INFO_502};

#[derive(Clone, Debug)]
pub struct Share {
    pub name: String,
    /// `disk`, `printer`, `ipc`, `device` or `special` (ADMIN$, C$, IPC$ ...).
    pub kind: &'static str,
    pub path: String,
    pub remark: String,
    pub special: bool,
    /// Share permissions as SDDL (`D:(A;;FA;;;WD)`); `None` when they cannot be read.
    pub sddl: Option<String>,
    pub current_uses: u32,
}

const STYPE_PRINTQ: u32 = 1;
const STYPE_DEVICE: u32 = 2;
const STYPE_IPC: u32 = 3;
const STYPE_SPECIAL: u32 = 0x8000_0000;

#[derive(Clone, Debug)]
pub struct LocalUser {
    pub name: String,
    pub full_name: String,
    pub comment: String,
    pub flags: u32,
    /// 0 = guest, 1 = user, 2 = administrator
    pub priv_level: u32,
    /// Seconds since 1970 (UTC); 0 = never logged on.
    pub last_logon: u32,
    pub bad_password_count: u32,
    pub password_age: u32,
    pub sid: String,
}

pub const UF_ACCOUNTDISABLE: u32 = 0x2;
pub const UF_LOCKOUT: u32 = 0x800;
pub const UF_PASSWD_NOTREQD: u32 = 0x20;
pub const UF_PASSWD_CANT_CHANGE: u32 = 0x40;
pub const UF_NORMAL_ACCOUNT: u32 = 0x200;
pub const UF_DONT_EXPIRE_PASSWD: u32 = 0x1_0000;

impl LocalUser {
    pub fn enabled(&self) -> bool {
        self.flags & UF_ACCOUNTDISABLE == 0
    }

    pub fn password_not_required(&self) -> bool {
        self.flags & UF_PASSWD_NOTREQD != 0
    }

    /// Last part of the SID: 500 = built-in Administrator, 501 = Guest.
    pub fn rid(&self) -> u32 {
        self.sid
            .rsplit('-')
            .next()
            .and_then(|r| r.parse().ok())
            .unwrap_or(0)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Policy {
    pub min_password_len: u32,
    pub max_password_age: u32,
    pub min_password_age: u32,
    pub password_history_len: u32,
    /// 0 = no lockout.
    pub lockout_threshold: u32,
    pub lockout_duration: u32,
    pub lockout_window: u32,
}

#[derive(Clone, Debug)]
pub struct GroupMember {
    /// `DOMAIN\\name`
    pub name: String,
    pub sid: String,
}

fn check(rc: u32, what: &str) -> Result<()> {
    if rc == 0 {
        return Ok(());
    }
    let e = WIN32_ERROR(rc);
    Err(anyhow!(
        "{what}: {} ({})",
        windows::core::Error::from(e),
        rc
    ))
}

fn free(buf: *mut u8) {
    unsafe {
        let _ = windows::Win32::NetworkManagement::NetManagement::NetApiBufferFree(Some(
            buf as *const _,
        ));
    }
}

fn pws(p: windows::core::PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { p.to_string().unwrap_or_default() }
}

fn sid_text(psid: windows::Win32::Security::PSID) -> String {
    if psid.0.is_null() {
        return String::new();
    }
    let mut s = windows::core::PWSTR::null();
    unsafe {
        if windows::Win32::Security::Authorization::ConvertSidToStringSidW(psid, &mut s).is_ok()
            && !s.is_null()
        {
            let t = s.to_string().unwrap_or_default();
            windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(
                s.0 as *mut _,
            )));
            return t;
        }
    }
    String::new()
}

/// All shared folders, including the administrative ones.
pub fn shares() -> Result<Vec<Share>> {
    use windows::Win32::NetworkManagement::NetManagement::MAX_PREFERRED_LENGTH;
    let mut buf: *mut u8 = std::ptr::null_mut();
    let mut read = 0u32;
    let mut total = 0u32;
    let rc = unsafe {
        NetShareEnum(
            PCWSTR::null(),
            502,
            &mut buf,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
            None,
        )
    };
    check(rc, "NetShareEnum")?;
    let mut out = Vec::new();
    for i in 0..read as usize {
        let s = unsafe { &*(buf as *const SHARE_INFO_502).add(i) };
        let t = s.shi502_type.0;
        let kind = if t & STYPE_SPECIAL != 0 {
            "special"
        } else {
            match t & 0xFFFF {
                STYPE_PRINTQ => "printer",
                STYPE_DEVICE => "device",
                STYPE_IPC => "ipc",
                _ => "disk",
            }
        };
        out.push(Share {
            name: pws(s.shi502_netname),
            kind,
            path: pws(s.shi502_path),
            remark: pws(s.shi502_remark),
            special: t & STYPE_SPECIAL != 0,
            sddl: if s.shi502_security_descriptor.0.is_null() {
                None
            } else {
                super::security::sd_to_sddl(s.shi502_security_descriptor).ok()
            },
            current_uses: s.shi502_current_uses,
        });
    }
    if !buf.is_null() {
        free(buf);
    }
    Ok(out)
}

/// Local user accounts (not machine or trust accounts).
pub fn users() -> Result<Vec<LocalUser>> {
    use windows::Win32::NetworkManagement::NetManagement::{
        NetUserEnum, FILTER_NORMAL_ACCOUNT, USER_INFO_3,
    };
    let mut out = Vec::new();
    let mut resume: u32 = 0;
    loop {
        let mut buf: *mut u8 = std::ptr::null_mut();
        let mut read = 0u32;
        let mut total = 0u32;
        // level 3 lists every normal account; level 4 is not accepted by NetUserEnum on a member
        // workstation (ERROR_INVALID_LEVEL), so the SID is read per account with NetUserGetInfo.
        let rc = unsafe {
            NetUserEnum(
                PCWSTR::null(),
                3,
                FILTER_NORMAL_ACCOUNT,
                &mut buf,
                0xFFFF_FFFF,
                &mut read,
                &mut total,
                Some(&mut resume),
            )
        };
        if rc != 0 && rc != ERROR_MORE_DATA.0 {
            check(rc, "NetUserEnum")?;
        }
        for i in 0..read as usize {
            let u = unsafe { &*(buf as *const USER_INFO_3).add(i) };
            let name = pws(u.usri3_name);
            out.push(LocalUser {
                full_name: pws(u.usri3_full_name),
                comment: pws(u.usri3_comment),
                flags: u.usri3_flags.0,
                priv_level: u.usri3_priv.0,
                last_logon: u.usri3_last_logon,
                bad_password_count: u.usri3_bad_pw_count,
                password_age: u.usri3_password_age,
                sid: user_sid(&name).unwrap_or_default(),
                name,
            });
        }
        if !buf.is_null() {
            free(buf);
        }
        if rc == 0 {
            break;
        }
    }
    Ok(out)
}

/// SID of a local account through `NetUserGetInfo` level 4.
fn user_sid(name: &str) -> Option<String> {
    use windows::Win32::NetworkManagement::NetManagement::{NetUserGetInfo, USER_INFO_4};
    let n: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buf: *mut u8 = std::ptr::null_mut();
    let rc = unsafe { NetUserGetInfo(PCWSTR::null(), PCWSTR(n.as_ptr()), 4, &mut buf) };
    if rc != 0 || buf.is_null() {
        return None;
    }
    let u = unsafe { &*(buf as *const USER_INFO_4) };
    let sid = sid_text(u.usri4_user_sid);
    free(buf);
    if sid.is_empty() {
        None
    } else {
        Some(sid)
    }
}

/// Password and lockout policy of the machine.
pub fn policy() -> Result<Policy> {
    use windows::Win32::NetworkManagement::NetManagement::{
        NetUserModalsGet, USER_MODALS_INFO_0, USER_MODALS_INFO_3,
    };
    let mut p = Policy::default();
    let mut buf: *mut u8 = std::ptr::null_mut();
    let rc = unsafe { NetUserModalsGet(PCWSTR::null(), 0, &mut buf) };
    check(rc, "NetUserModalsGet(0)")?;
    let m0 = unsafe { &*(buf as *const USER_MODALS_INFO_0) };
    p.min_password_len = m0.usrmod0_min_passwd_len;
    p.max_password_age = m0.usrmod0_max_passwd_age;
    p.min_password_age = m0.usrmod0_min_passwd_age;
    p.password_history_len = m0.usrmod0_password_hist_len;
    free(buf);
    let mut buf: *mut u8 = std::ptr::null_mut();
    let rc = unsafe { NetUserModalsGet(PCWSTR::null(), 3, &mut buf) };
    if rc == 0 {
        let m3 = unsafe { &*(buf as *const USER_MODALS_INFO_3) };
        p.lockout_threshold = m3.usrmod3_lockout_threshold;
        p.lockout_duration = m3.usrmod3_lockout_duration;
        p.lockout_window = m3.usrmod3_lockout_observation_window;
        free(buf);
    }
    Ok(p)
}

/// Members of a local group, e.g. `Administrators`.
pub fn local_group_members(group: &str) -> Result<Vec<GroupMember>> {
    use windows::Win32::NetworkManagement::NetManagement::{
        NetLocalGroupGetMembers, LOCALGROUP_MEMBERS_INFO_2,
    };
    let g: Vec<u16> = group.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buf: *mut u8 = std::ptr::null_mut();
    let mut read = 0u32;
    let mut total = 0u32;
    let rc = unsafe {
        NetLocalGroupGetMembers(
            PCWSTR::null(),
            PCWSTR(g.as_ptr()),
            2,
            &mut buf,
            0xFFFF_FFFF,
            &mut read,
            &mut total,
            None,
        )
    };
    if rc != 0 && rc != ERROR_MORE_DATA.0 {
        check(rc, "NetLocalGroupGetMembers")?;
    }
    let mut out = Vec::new();
    for i in 0..read as usize {
        let m = unsafe { &*(buf as *const LOCALGROUP_MEMBERS_INFO_2).add(i) };
        out.push(GroupMember {
            name: pws(m.lgrmi2_domainandname),
            sid: sid_text(m.lgrmi2_sid),
        });
    }
    if !buf.is_null() {
        free(buf);
    }
    Ok(out)
}

/// Is the machine a member of an Active Directory domain?
pub fn domain_joined() -> Result<bool> {
    use windows::Win32::NetworkManagement::NetManagement::{
        NetGetJoinInformation, NETSETUP_JOIN_STATUS,
    };
    let mut name = windows::core::PWSTR::null();
    let mut status = NETSETUP_JOIN_STATUS(0);
    let rc = unsafe { NetGetJoinInformation(PCWSTR::null(), &mut name, &mut status) };
    check(rc, "NetGetJoinInformation")?;
    if !name.is_null() {
        free(name.0 as *mut u8);
    }
    Ok(status.0 == 3)
}

/// Current account flags of a local user (from `users()`).
pub fn user_flags(name: &str) -> Result<Option<u32>> {
    Ok(users()?
        .into_iter()
        .find(|u| u.name.eq_ignore_ascii_case(name))
        .map(|u| u.flags))
}

/// Replaces the flags of a local user (`NetUserSetInfo` level 1008), e.g. to set UF_ACCOUNTDISABLE.
pub fn set_user_flags(name: &str, flags: u32) -> Result<()> {
    use windows::Win32::NetworkManagement::NetManagement::{
        NetUserSetInfo, USER_ACCOUNT_FLAGS, USER_INFO_1008,
    };
    let n: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let info = USER_INFO_1008 {
        usri1008_flags: USER_ACCOUNT_FLAGS(flags),
    };
    let rc = unsafe {
        NetUserSetInfo(
            PCWSTR::null(),
            PCWSTR(n.as_ptr()),
            1008,
            &info as *const USER_INFO_1008 as *const u8,
            None,
        )
    };
    check(rc, &format!("NetUserSetInfo {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_accounts_and_policy() {
        let u = users().expect("users");
        assert!(
            u.iter().any(|x| x.rid() == 500),
            "built-in Administrator missing"
        );
        assert!(u
            .iter()
            .all(|x| x.sid.starts_with("S-1-5-21-") || x.rid() >= 500));
        let p = policy().expect("policy");
        assert!(p.min_password_len <= 32);
        let admins = local_group_members("Administrators").expect("administrators");
        assert!(!admins.is_empty());
        assert!(admins.iter().any(|m| m.sid.ends_with("-500")));
        let _ = domain_joined();
    }

    #[test]
    fn lists_shares() {
        let s = shares().expect("shares");
        assert!(s.iter().any(|x| x.name == "IPC$"), "{s:?}");
        assert!(s.iter().any(|x| x.name.ends_with('$') && x.special));
    }
}
