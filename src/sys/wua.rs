//! Windows Update Agent (WUA) through its COM API: search for missing software updates, download
//! and install them one at a time. Used only by the slow update checks and the update fix.
use anyhow::{anyhow, Result};
use windows::core::{BSTR, GUID};
use windows::Win32::Foundation::VARIANT_BOOL;
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows::Win32::System::UpdateAgent::{
    IUpdate, IUpdateCollection, IUpdateDownloader, IUpdateInstaller, IUpdateSession,
    OperationResultCode,
};

// CLSID_UpdateSession (Microsoft.Update.Session)
const CLSID_UPDATE_SESSION: GUID = GUID::from_u128(0x4CBABD8B_4B7D_4D1A_9BF0_E4C9487A6A5A);

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct UpdateItem {
    pub title: String,
    /// `KB5143579` or empty
    pub kb: String,
    pub severity: String,
    pub update_id: String,
    pub revision: i32,
    pub downloaded: bool,
}

/// Search result plus the COM collection the items were read from.
pub struct Found {
    pub items: Vec<UpdateItem>,
    pub collection: IUpdateCollection,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct UpdateResult {
    pub title: String,
    pub kb: String,
    pub ok: bool,
    pub code: String,
    pub hresult: i32,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct InstallOutcome {
    pub reboot_required: bool,
    pub results: Vec<UpdateResult>,
}

pub fn kb_from_title(title: &str) -> String {
    let b = title.as_bytes();
    let mut i = 0;
    while i + 2 < b.len() {
        if &b[i..i + 2] == b"KB" {
            let mut j = i + 2;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            if j >= i + 6 {
                return title[i..j].to_string();
            }
        }
        i += 1;
    }
    String::new()
}

fn session() -> Result<IUpdateSession> {
    let s: IUpdateSession =
        unsafe { CoCreateInstance(&CLSID_UPDATE_SESSION, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| anyhow!("update session: {e}"))?;
    let _ = unsafe { s.SetClientApplicationID(&BSTR::from("NetSafe")) };
    Ok(s)
}

pub fn result_text(code: OperationResultCode) -> &'static str {
    match code.0 {
        1 => "in progress",
        2 => "succeeded",
        3 => "succeeded with errors",
        4 => "failed",
        5 => "aborted",
        _ => "not started",
    }
}

fn item_of(u: &IUpdate) -> UpdateItem {
    let title = unsafe { u.Title() }
        .map(|b| b.to_string())
        .unwrap_or_default();
    let id = unsafe { u.Identity() }.ok();
    UpdateItem {
        kb: kb_from_title(&title),
        title,
        severity: unsafe { u.MsrcSeverity() }
            .map(|b| b.to_string())
            .unwrap_or_default(),
        update_id: id
            .as_ref()
            .and_then(|i| unsafe { i.UpdateID() }.ok())
            .map(|b| b.to_string())
            .unwrap_or_default(),
        revision: id
            .as_ref()
            .and_then(|i| unsafe { i.RevisionNumber() }.ok())
            .unwrap_or(0),
        downloaded: unsafe { u.IsDownloaded() }
            .map(|b| b.as_bool())
            .unwrap_or(false),
    }
}

fn search_with(s: &IUpdateSession) -> Result<Found> {
    let searcher =
        unsafe { s.CreateUpdateSearcher() }.map_err(|e| anyhow!("CreateUpdateSearcher: {e}"))?;
    let res = unsafe {
        searcher.Search(&BSTR::from(
            "IsInstalled=0 and IsHidden=0 and Type='Software'",
        ))
    }
    .map_err(|e| anyhow!("search: {e}"))?;
    let code = unsafe { res.ResultCode() }.map_err(|e| anyhow!("ResultCode: {e}"))?;
    if code.0 != 2 && code.0 != 3 {
        return Err(anyhow!("update search failed: {}", result_text(code)));
    }
    if let Ok(w) = unsafe { res.Warnings() } {
        if let Ok(n) = unsafe { w.Count() } {
            for i in 0..n {
                if let Ok(x) = unsafe { w.get_Item(i) } {
                    let msg = unsafe { x.Message() }
                        .map(|b| b.to_string())
                        .unwrap_or_default();
                    if !msg.is_empty() {
                        tracing::warn!(warning = msg.as_str(), "windows update search warning");
                    }
                }
            }
        }
    }
    let coll = unsafe { res.Updates() }.map_err(|e| anyhow!("Updates: {e}"))?;
    let n = unsafe { coll.Count() }.unwrap_or(0);
    let mut items = Vec::new();
    for i in 0..n {
        let u = unsafe { coll.get_Item(i) }.map_err(|e| anyhow!("update {i}: {e}"))?;
        items.push(item_of(&u));
    }
    Ok(Found {
        items,
        collection: coll,
    })
}

/// Searches Windows Update for missing software updates. Blocks for as long as the search takes
/// (seconds to a few minutes); the caller runs it on its own thread.
pub fn search_missing() -> Result<Found> {
    let s = session()?;
    search_with(&s)
}

fn install_one(
    s: &IUpdateSession,
    all: &IUpdateCollection,
    index: i32,
) -> Result<(OperationResultCode, i32, bool)> {
    let u = unsafe { all.get_Item(index) }.map_err(|e| anyhow!("update {index}: {e}"))?;
    let coll = unsafe { all.Copy() }.map_err(|e| anyhow!("Copy: {e}"))?;
    let _ = unsafe { coll.Clear() };
    unsafe { coll.Add(&u) }.map_err(|e| anyhow!("Add: {e}"))?;
    let dl: IUpdateDownloader = unsafe { s.CreateUpdateDownloader() }
        .map_err(|e| anyhow!("CreateUpdateDownloader: {e}"))?;
    unsafe { dl.SetUpdates(&coll) }.map_err(|e| anyhow!("SetUpdates: {e}"))?;
    let dr = unsafe { dl.Download() }.map_err(|e| anyhow!("Download: {e}"))?;
    let dcode = unsafe { dr.ResultCode() }.unwrap_or(OperationResultCode(0));
    let dhr = unsafe { dr.HResult() }.unwrap_or(0);
    if dcode.0 != 2 && dcode.0 != 3 {
        return Ok((dcode, dhr, false));
    }
    let ins: IUpdateInstaller =
        unsafe { s.CreateUpdateInstaller() }.map_err(|e| anyhow!("CreateUpdateInstaller: {e}"))?;
    unsafe {
        ins.SetUpdates(&coll)
            .map_err(|e| anyhow!("SetUpdates: {e}"))?;
        let _ = ins.SetIsForced(VARIANT_BOOL(0));
        let _ = ins.SetAllowSourcePrompts(VARIANT_BOOL(0));
    }
    let ir = unsafe { ins.Install() }.map_err(|e| anyhow!("Install: {e}"))?;
    let code = unsafe { ir.ResultCode() }.unwrap_or(OperationResultCode(0));
    let hr = unsafe { ir.HResult() }.unwrap_or(0);
    let reboot = unsafe { ir.RebootRequired() }
        .map(|b| b.as_bool())
        .unwrap_or(false);
    Ok((code, hr, reboot))
}

/// Downloads and installs the searched updates one at a time (no forced reboot). When `only_ids` is
/// empty every update of the search is installed. `log` is called before each update starts.
pub fn install(only_ids: &[String], log: &dyn Fn(&str)) -> Result<InstallOutcome> {
    let s = session()?;
    let found = search_with(&s)?;
    let mut out = InstallOutcome {
        reboot_required: false,
        results: Vec::new(),
    };
    let total = found.items.len();
    for (i, item) in found.items.iter().enumerate() {
        if !only_ids.is_empty()
            && !only_ids
                .iter()
                .any(|id| id.eq_ignore_ascii_case(&item.update_id))
        {
            continue;
        }
        let label = if item.kb.is_empty() {
            item.title.clone()
        } else {
            format!("{} {}", item.kb, item.title)
        };
        log(&format!("({}/{}) {label}", i + 1, total));
        match install_one(&s, &found.collection, i as i32) {
            Ok((code, hr, reboot)) => {
                out.reboot_required |= reboot;
                let ok = code.0 == 2 || code.0 == 3;
                if reboot {
                    out.reboot_required = true;
                }
                out.results.push(UpdateResult {
                    title: item.title.clone(),
                    kb: item.kb.clone(),
                    ok,
                    code: result_text(code).to_string(),
                    hresult: hr,
                });
            }
            Err(e) => {
                out.results.push(UpdateResult {
                    title: item.title.clone(),
                    kb: item.kb.clone(),
                    ok: false,
                    code: format!("{e:#}"),
                    hresult: 0,
                });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kb_numbers() {
        assert_eq!(
            kb_from_title("2026-12 适用于 Windows 11 Version 25H2 x64 的累积更新 (KB5143579)"),
            "KB5143579"
        );
        assert_eq!(kb_from_title("Security Update (KB123456)"), "KB123456");
        assert_eq!(kb_from_title("KB12"), "");
        assert_eq!(kb_from_title("no kb here"), "");
    }

    #[test]
    fn result_codes() {
        assert_eq!(result_text(OperationResultCode(2)), "succeeded");
        assert_eq!(result_text(OperationResultCode(5)), "aborted");
    }
}
