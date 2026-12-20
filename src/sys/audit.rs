//! Audit policy through `auditapi.dll` (`AuditQuerySystemPolicy` / `AuditSetSystemPolicy`), which
//! works with subcategory GUIDs and is therefore independent of the Windows display language.
use anyhow::{anyhow, Context, Result};
use windows::core::{Error as WinError, GUID};
use windows::Win32::Security::Authentication::Identity::{
    AuditEnumerateSubCategories, AuditFree, AuditLookupSubCategoryNameW, AuditQuerySystemPolicy,
    AuditSetSystemPolicy, AUDIT_POLICY_INFORMATION,
};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuditRule {
    /// `{0CCE923F-69AE-11D9-BED3-505054503030}`
    pub guid: String,
    /// Localised name as Windows reports it.
    pub name: String,
    /// 0 = off, 1 = success, 2 = failure, 3 = success and failure
    pub mode: u32,
}

fn last_error(what: &str) -> anyhow::Error {
    let err = WinError::from_thread();
    anyhow!("{what} failed: {}", err.message())
}

fn guid_text(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    )
}

fn guid_parse(s: &str) -> Option<GUID> {
    let hex: String = s
        .trim_matches(|c| c == '{' || c == '}')
        .chars()
        .filter(|c| *c != '-')
        .collect();
    let v = u128::from_str_radix(&hex, 16).ok()?;
    Some(GUID::from_u128(v))
}

pub fn guid_from_str(s: &str) -> Option<GUID> {
    guid_parse(s)
}

fn subcategory_name(g: &GUID) -> String {
    let mut p = windows::core::PWSTR::null();
    unsafe {
        if AuditLookupSubCategoryNameW(g, &mut p) && !p.is_null() {
            let s = p.to_string().unwrap_or_default();
            AuditFree(p.0 as *const _);
            return s;
        }
    }
    String::new()
}

/// The system audit policy for every subcategory.
pub fn query() -> Result<Vec<AuditRule>> {
    unsafe {
        let mut subs: *mut GUID = std::ptr::null_mut();
        let mut n = 0u32;
        if !AuditEnumerateSubCategories(None, true, &mut subs, &mut n) {
            return Err(last_error("AuditEnumerateSubCategories"));
        }
        if n == 0 || subs.is_null() {
            return Err(anyhow!(
                "AuditEnumerateSubCategories returned no subcategories"
            ));
        }
        let guids: Vec<GUID> = std::slice::from_raw_parts(subs, n as usize).to_vec();
        AuditFree(subs as *const _);
        let mut pol: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
        if !AuditQuerySystemPolicy(&guids, &mut pol) {
            return Err(last_error("AuditQuerySystemPolicy"));
        }
        let mut out = Vec::with_capacity(guids.len());
        for i in 0..guids.len() {
            let p = &*pol.add(i);
            out.push(AuditRule {
                guid: guid_text(&p.AuditSubCategoryGuid),
                name: subcategory_name(&p.AuditSubCategoryGuid),
                mode: p.AuditingInformation,
            });
        }
        AuditFree(pol as *const _);
        out.sort_by(|a, b| a.guid.cmp(&b.guid));
        Ok(out)
    }
}

/// Sets the mode of the given subcategories. GUIDs are given as text so the list can come from an
/// undo record.
pub fn set(rules: &[(String, u32)]) -> Result<()> {
    if rules.is_empty() {
        return Ok(());
    }
    let pols: Vec<AUDIT_POLICY_INFORMATION> = rules
        .iter()
        .map(|(g, m)| {
            let guid = guid_parse(g).with_context(|| format!("bad subcategory GUID {g}"))?;
            Ok(AUDIT_POLICY_INFORMATION {
                AuditSubCategoryGuid: guid,
                AuditingInformation: *m,
                AuditCategoryGuid: GUID::zeroed(),
            })
        })
        .collect::<Result<_>>()?;
    if !unsafe { AuditSetSystemPolicy(&pols) } {
        return Err(last_error("AuditSetSystemPolicy"));
    }
    Ok(())
}

/// Reads the mode of one subcategory, for verification after a change.
pub fn mode_of(guid: &str) -> Option<u32> {
    let g = guid_parse(guid)?;
    unsafe {
        let mut pol: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
        if !AuditQuerySystemPolicy(&[g], &mut pol) {
            return None;
        }
        let m = (*pol).AuditingInformation;
        AuditFree(pol as *const _);
        Some(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_the_policy() {
        let rules = query().expect("audit policy");
        assert_eq!(
            rules.len(),
            60,
            "every current Windows has 60 audit subcategories"
        );
        assert!(rules.iter().all(|r| !r.name.is_empty() && r.mode <= 3));
        let g = &rules[0].guid;
        assert_eq!(mode_of(g), Some(rules[0].mode));
        assert!(guid_parse("nope").is_none());
    }
}
