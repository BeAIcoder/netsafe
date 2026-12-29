//! The individual fix steps. Every step only talks to the system through `FixCtx`, so each
//! mutation is planned / journaled / verified in one place. Steps are idempotent: running a step
//! on an already fixed system reports "nothing to do".
use std::time::Duration;

use anyhow::{bail, Result};

use crate::fix::ctx::{dism_state, tail_text, FixCtx};
use crate::sys::cmds::{self, Tool};
use crate::sys::fw::{ALL_PROFILES, PROFILE_PUBLIC};
use crate::sys::reg::{self, Root};
use crate::sys::{audit, netapi, scm};
use crate::t;

const POLICY_WD: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
const POLICY_WD_RT: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
const WD_RT: &str = r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection";
const POL_SYSTEM: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const LANMAN_SERVER: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
const LANMAN_WORKSTATION: &str = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters";
const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";
const TS: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
const TS_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
const RDP_TCP: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
const WSMAN_SERVICE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service";
const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Recommended,
    Confirm,
}

impl Group {
    pub fn id(self) -> &'static str {
        match self {
            Group::Recommended => "recommended",
            Group::Confirm => "confirm",
        }
    }
    pub fn name(self) -> String {
        match self {
            Group::Recommended => t!("推荐（默认勾选）", "Recommended (default)"),
            Group::Confirm => t!(
                "需确认（默认不勾选）",
                "Needs confirmation (off by default)"
            ),
        }
    }
}

pub struct FixDef {
    pub id: &'static str,
    pub group: Group,
    pub title: fn() -> String,
    pub run: fn(&mut FixCtx) -> Result<()>,
}

impl FixDef {
    /// Whether every change this step makes goes through `FixCtx` and is therefore written to the
    /// undo journal. Two steps are one-way operations that change state the journal cannot
    /// restore: updating the Defender signature database and installing Windows updates.
    pub fn reversible(&self) -> bool {
        !matches!(self.id, "defender_update" | "updates_install")
    }

    /// `true` for the two one-way steps (see `reversible`).
    pub fn one_way(&self) -> bool {
        !self.reversible()
    }
}

// ---------------------------------------------------------------------------------------------
// Defender / SmartScreen
// ---------------------------------------------------------------------------------------------

fn defender_enable(c: &mut FixCtx) -> Result<()> {
    let rt_names = [
        "DisableRealtimeMonitoring",
        "DisableBehaviorMonitoring",
        "DisableOnAccessProtection",
        "DisableIOAVProtection",
        "DisableScanOnRealtimeEnable",
    ];
    for (path, name) in [
        (POLICY_WD, "DisableAntiSpyware"),
        (POLICY_WD, "DisableAntiVirus"),
    ] {
        if let Some(v) = reg::get_u32_opt(Root::Lm, path, name) {
            if v != 0 {
                c.delete_value(Root::Lm, path, name)?;
            }
        }
    }
    for path in [POLICY_WD_RT, WD_RT] {
        for name in rt_names {
            if let Some(v) = reg::get_u32_opt(Root::Lm, path, name) {
                if v != 0 {
                    c.delete_value(Root::Lm, path, name)?;
                }
            }
        }
    }
    // driver start types: WdBoot must be boot-start; WdFilter boot (or system) start
    c.set_service_start("WdBoot", scm::BOOT_START)?;
    let wdf = scm::query("WdFilter").ok().map(|s| s.start);
    if wdf != Some(scm::BOOT_START) && wdf != Some(scm::SYSTEM_START) {
        c.set_service_start("WdFilter", scm::BOOT_START)?;
    }
    c.set_service_start("WinDefend", scm::AUTO_START)?;
    c.set_service_start("WdNisSvc", scm::DEMAND_START)?;
    c.set_service_start("wscsvc", scm::AUTO_START)?;
    c.set_service_start("SecurityHealthService", scm::DEMAND_START)?;
    c.set_service_start("WdNisDrv", scm::DEMAND_START)?;
    for s in [
        "WdFilter",
        "WdNisDrv",
        "WinDefend",
        "WdNisSvc",
        "wscsvc",
        "SecurityHealthService",
    ] {
        c.start_service_best_effort(s);
    }
    Ok(())
}

fn defender_update(c: &mut FixCtx) -> Result<()> {
    if c.dry {
        c.plan("MpCmdRun.exe -SignatureUpdate".into());
        return Ok(());
    }
    let exe = Tool::MpCmdRun.path();
    if !exe.is_file() {
        bail!("MpCmdRun.exe was not found at {}", exe.display());
    }
    let out = cmds::run_timeout(
        Tool::MpCmdRun,
        &["-SignatureUpdate"],
        Duration::from_secs(300),
    )?;
    for l in tail_text(&out.text(), 600)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .take(5)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        c.log(l.trim().to_string());
    }
    if !out.ok() {
        bail!(
            "MpCmdRun -SignatureUpdate failed (exit {}): {}",
            out.code,
            tail_text(&out.text(), 200)
        );
    }
    crate::sys::com::init_thread();
    if let Ok(w) = crate::sys::wmi::Wmi::ns(crate::sys::wmi::DEFENDER) {
        if let Some(r) = w.query_lossy("SELECT AntivirusSignatureVersion, AntivirusSignatureAge FROM MSFT_MpComputerStatus").into_iter().next() {
            use crate::sys::wmi::RowExt;
            c.log(format!(
                "signatures: {} (age {} days)",
                r.s("AntivirusSignatureVersion").unwrap_or_default(),
                r.i("AntivirusSignatureAge").unwrap_or(-1)
            ));
        }
    }
    c.changed += 1;
    Ok(())
}

fn defender_pua(c: &mut FixCtx) -> Result<()> {
    c.set_u32(Root::Lm, POLICY_WD, "PUAProtection", 1)?;
    Ok(())
}

fn smartscreen_restore(c: &mut FixCtx) -> Result<()> {
    c.set_u32(
        Root::Lm,
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        "EnableSmartScreen",
        1,
    )?;
    c.set_u32(
        Root::Lm,
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        "SmartScreenPuaEnabled",
        1,
    )?;
    c.set_u32(
        Root::Lm,
        r"SOFTWARE\Policies\Microsoft\Windows Defender\SmartScreen",
        "EnableSmartScreen",
        1,
    )?;
    if reg::get_string_opt(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
        "SmartScreenEnabled",
    )
    .map(|s| s.eq_ignore_ascii_case("off"))
    .unwrap_or(false)
    {
        c.set_string(
            Root::Lm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
            "SmartScreenEnabled",
            "Warn",
        )?;
    }
    c.delete_value(Root::Lm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\smartscreen.exe", "Debugger")?;
    c.delete_value(
        Root::Cu,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Associations",
        "LowRiskFileTypes",
    )?;
    c.delete_value(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Associations",
        "LowRiskFileTypes",
    )?;
    if reg::get_u32_opt(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments",
        "SaveZoneInformation",
    ) == Some(1)
    {
        c.delete_value(
            Root::Lm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments",
            "SaveZoneInformation",
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Audit, logging, updates
// ---------------------------------------------------------------------------------------------

fn audit_policy(c: &mut FixCtx) -> Result<()> {
    let cur = audit::query()?;
    let mut want = Vec::new();
    for r in &cur {
        if let Some(g) = audit::guid_from_str(&r.guid) {
            if let Some(w) = crate::catalog::audit_policy::wanted(&g) {
                if r.mode != w {
                    want.push((r.guid.clone(), w));
                }
            }
        }
    }
    if want.is_empty() {
        c.log("audit policy already matches the recommendation".to_string());
        return Ok(());
    }
    c.audit_modes(&want)?;
    Ok(())
}

fn ps_logging(c: &mut FixCtx) -> Result<()> {
    c.set_u32(
        Root::Lm,
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        "EnableScriptBlockLogging",
        1,
    )?;
    c.set_u32(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
        "ProcessCreationIncludeCmdLine_Enabled",
        1,
    )?;
    Ok(())
}

fn log_capacity(c: &mut FixCtx) -> Result<()> {
    c.log_size(
        "Security",
        r"SYSTEM\CurrentControlSet\Services\EventLog\Security",
        268435456,
    )?;
    c.log_size(
        "System",
        r"SYSTEM\CurrentControlSet\Services\EventLog\System",
        134217728,
    )?;
    c.log_size("Microsoft-Windows-PowerShell/Operational", r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-PowerShell/Operational", 67108864)?;
    Ok(())
}

fn updates_unpause(c: &mut FixCtx) -> Result<()> {
    let ux = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
    for n in [
        "PauseUpdatesExpiryTime",
        "PauseUpdatesStartTime",
        "PauseFeatureUpdatesStartTime",
        "PauseFeatureUpdatesEndTime",
        "PauseQualityUpdatesStartTime",
        "PauseQualityUpdatesEndTime",
        "FlightSettingsMaxPauseDays",
    ] {
        c.delete_value(Root::Lm, ux, n)?;
    }
    for (path, names) in [
        (
            r"SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings",
            &["PausedFeatureStatus", "PausedQualityStatus"][..],
        ),
        (
            r"SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\PolicyState",
            &[
                "QualityUpdatesPaused",
                "FeatureUpdatesPaused",
                "IsDeferralIsActive",
            ][..],
        ),
    ] {
        for n in names {
            if reg::get_u32_opt(Root::Lm, path, n)
                .map(|v| v != 0)
                .unwrap_or(false)
            {
                c.set_u32(Root::Lm, path, n, 0)?;
            }
        }
    }
    let wu = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    for (path, n) in [
        (wu, "DisableWindowsUpdateAccess"),
        (wu, "DoNotConnectToWindowsUpdateInternetLocations"),
        (
            r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
            "NoAutoUpdate",
        ),
    ] {
        if reg::get_u32_opt(Root::Lm, path, n)
            .map(|v| v != 0)
            .unwrap_or(false)
        {
            c.delete_value(Root::Lm, path, n)?;
        }
    }
    if scm::query("wuauserv")
        .ok()
        .map(|s| s.start == scm::DISABLED)
        .unwrap_or(false)
    {
        c.set_service_start("wuauserv", scm::DEMAND_START)?;
    }
    if scm::query("UsoSvc")
        .ok()
        .map(|s| s.start == scm::DISABLED)
        .unwrap_or(false)
    {
        c.set_service_start("UsoSvc", scm::AUTO_START)?;
    }
    Ok(())
}

fn updates_install(c: &mut FixCtx) -> Result<()> {
    if c.dry {
        c.plan("search Windows Update and download + install missing software updates one by one (no forced reboot)".into());
        return Ok(());
    }
    let lines = std::cell::RefCell::new(Vec::<String>::new());
    // Log WUA progress immediately so the activity log / console shows download and install
    // progress while the step is still running (this is the longest step).
    let outcome = crate::sys::wua::install(&[], &|s| {
        lines.borrow_mut().push(s.to_string());
        tracing::info!(target: crate::logging::ACTION, "    {s}");
    })?;
    for l in lines.into_inner() {
        c.log(l);
    }
    let mut ok_n = 0usize;
    let mut fail_n = 0usize;
    for r in &outcome.results {
        c.log(format!(
            "{} {} — {} (hresult 0x{:08X})",
            if r.ok { "OK " } else { "ERR" },
            if r.kb.is_empty() {
                r.title.as_str()
            } else {
                r.kb.as_str()
            },
            r.code,
            r.hresult as u32
        ));
        if r.ok {
            ok_n += 1;
        } else {
            fail_n += 1;
        }
    }
    if outcome.results.is_empty() {
        c.log("no updates to install".to_string());
        return Ok(());
    }
    if ok_n > 0 {
        c.changed += 1;
    }
    if outcome.reboot_required {
        c.reboot = true;
    }
    if fail_n > 0 {
        bail!("{fail_n} update(s) failed to install, {ok_n} succeeded");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Remote access
// ---------------------------------------------------------------------------------------------

fn rdp_off(c: &mut FixCtx) -> Result<()> {
    c.set_u32(Root::Lm, TS, "fDenyTSConnections", 1)?;
    if reg::get_u32_opt(Root::Lm, TS_POLICY, "fDenyTSConnections") == Some(0) {
        c.set_u32(Root::Lm, TS_POLICY, "fDenyTSConnections", 1)?;
    }
    if reg::get_u32_opt(Root::Lm, RDP_TCP, "UserAuthentication") == Some(0) {
        c.set_u32(Root::Lm, RDP_TCP, "UserAuthentication", 1)?;
    }
    Ok(())
}

fn remote_assist_off(c: &mut FixCtx) -> Result<()> {
    c.set_u32(Root::Lm, TS_POLICY, "fAllowToGetHelp", 0)?;
    if reg::get_u32_opt(Root::Lm, TS, "fAllowToGetHelp") != Some(0) {
        c.set_u32(Root::Lm, TS, "fAllowToGetHelp", 0)?;
    }
    Ok(())
}

fn winrm_off(c: &mut FixCtx) -> Result<()> {
    c.set_u32(Root::Lm, WSMAN_SERVICE, "allow_remote_requests", 0)?;
    if scm::query("WinRM")
        .ok()
        .map(|s| s.start == scm::AUTO_START)
        .unwrap_or(false)
    {
        c.set_service_start("WinRM", scm::DEMAND_START)?;
    }
    c.stop_service_if_running("WinRM");
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Firewall
// ---------------------------------------------------------------------------------------------

fn fw_profiles(c: &mut FixCtx) -> Result<()> {
    for (p, label) in [
        (crate::sys::fw::PROFILE_DOMAIN, "Domain"),
        (crate::sys::fw::PROFILE_PRIVATE, "Private"),
        (crate::sys::fw::PROFILE_PUBLIC, "Public"),
    ] {
        c.fw_profile(p, label)?;
    }
    Ok(())
}

fn fw_logging(c: &mut FixCtx) -> Result<()> {
    c.fw_logging()?;
    Ok(())
}

fn firewall_scope(c: &mut FixCtx) -> Result<()> {
    let cands = {
        let fw = c.fw()?;
        crate::checks::firewall::scope_candidates(fw)
    };
    for (r, obj) in &cands {
        let cur_p = if r.profiles == ALL_PROFILES {
            7
        } else {
            r.profiles
        };
        let newp = cur_p & !PROFILE_PUBLIC;
        if newp == 0 {
            c.fw_rule_obj(r, obj, Some(false), None, None)?;
        } else if r.profiles != newp {
            c.fw_rule_obj(r, obj, None, Some(newp), None)?;
        }
    }
    Ok(())
}

fn firewall_remote_tools(c: &mut FixCtx) -> Result<()> {
    let cands = {
        let fw = c.fw()?;
        crate::checks::firewall::remote_tool_candidates(fw)
    };
    for (r, obj) in &cands {
        c.fw_rule_obj(r, obj, Some(false), None, None)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// High-risk ports & discovery protocols (see catalog::ports + docs/开发计划.md)
// ---------------------------------------------------------------------------------------------

/// Adds explicit inbound block rules (TCP and UDP) for the high-risk port catalog. Explicit block
/// rules take precedence over allow rules in Windows Firewall. Every rule is journaled before it
/// is created so `undo` removes exactly what was added.
fn block_highrisk_ports(c: &mut FixCtx, all_profiles: bool) -> Result<()> {
    use crate::catalog::ports;
    let names = ports::rule_names(all_profiles);
    let profiles = if all_profiles {
        ALL_PROFILES
    } else {
        PROFILE_PUBLIC
    };
    let scope = if all_profiles {
        "Domain, Private and Public"
    } else {
        "Public"
    };
    for (i, proto) in ["TCP", "UDP"].iter().enumerate() {
        let list = ports::shield_port_list(proto);
        if list.is_empty() {
            continue;
        }
        let protocol = if *proto == "TCP" { 6 } else { 17 };
        let desc = format!(
            "NetSafe: block inbound high-risk ports on {scope} (worm/trojan/remote-admin ports; sources: CISA KEV, CISA #StopRansomware Guide, Microsoft KB832017). Remove with 'NetSafe undo' or Windows Firewall."
        );
        c.fw_block_rule(names[i], &desc, protocol, &list, profiles)?;
    }
    Ok(())
}

fn block_highrisk_ports_public(c: &mut FixCtx) -> Result<()> {
    block_highrisk_ports(c, false)
}

fn block_highrisk_ports_all(c: &mut FixCtx) -> Result<()> {
    block_highrisk_ports(c, true)
}

fn discovery_services_off(c: &mut FixCtx) -> Result<()> {
    for name in ["FDResPub", "fdPHost", "SSDPSRV", "upnphost"] {
        if let Ok(s) = scm::query(name) {
            if s.running() {
                c.stop_service_if_running(name);
            }
            if s.start != scm::DISABLED {
                c.set_service_start(name, scm::DISABLED)?;
            }
        } else {
            c.log(format!("service {name}: not installed, skipped"));
        }
    }
    // mDNS responder of the DNS Client service (absent or non-zero means enabled)
    c.set_u32(
        Root::Lm,
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        "EnableMDNS",
        0,
    )?;
    Ok(())
}

/// Disables firewall Block rules that target Windows Defender / EDR processes (EDRSilencer /
/// BlockEDRTraffic style). The rules are only disabled (not deleted) so undo can re-enable them.
fn disable_edr_block_rules(c: &mut FixCtx) -> Result<()> {
    let cands = {
        let fw = c.fw()?;
        crate::checks::defender::edr_block_candidates(fw)
    };
    if cands.is_empty() {
        c.log("no firewall rule blocks security software processes".to_string());
        return Ok(());
    }
    for (r, obj) in &cands {
        c.fw_rule_obj(r, obj, Some(false), None, None)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Accounts, logon, screen
// ---------------------------------------------------------------------------------------------

fn autorun_off(c: &mut FixCtx) -> Result<()> {
    c.set_u32(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoDriveTypeAutoRun",
        0xFF,
    )?;
    c.set_u32(
        Root::Cu,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoDriveTypeAutoRun",
        0xFF,
    )?;
    c.set_u32(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers",
        "DisableAutoplay",
        1,
    )?;
    c.set_u32(
        Root::Lm,
        r"SOFTWARE\Policies\Microsoft\Windows\Explorer",
        "NoAutoplay",
        1,
    )?;
    Ok(())
}

fn screen_lock(c: &mut FixCtx) -> Result<()> {
    let d = r"Control Panel\Desktop";
    c.set_string(Root::Cu, d, "ScreenSaveActive", "1")?;
    c.set_string(Root::Cu, d, "ScreenSaverIsSecure", "1")?;
    c.set_string(Root::Cu, d, "ScreenSaveTimeOut", "600")?;
    c.set_expand(
        Root::Cu,
        d,
        "SCRNSAVE.EXE",
        r"%SystemRoot%\system32\scrnsave.scr",
    )?;
    c.set_u32(Root::Lm, POL_SYSTEM, "InactivityTimeoutSecs", 600)?;
    Ok(())
}

fn uac_prompt(c: &mut FixCtx) -> Result<()> {
    c.set_u32(Root::Lm, POL_SYSTEM, "EnableLUA", 1)?;
    if reg::get_u32_opt(Root::Lm, POL_SYSTEM, "ConsentPromptBehaviorAdmin") != Some(2) {
        c.set_u32(Root::Lm, POL_SYSTEM, "ConsentPromptBehaviorAdmin", 2)?;
    }
    c.set_u32(Root::Lm, POL_SYSTEM, "PromptOnSecureDesktop", 1)?;
    c.delete_value(Root::Lm, POL_SYSTEM, "LocalAccountTokenFilterPolicy")?;
    Ok(())
}

fn uac_admin_approval(c: &mut FixCtx) -> Result<()> {
    c.set_u32(Root::Lm, POL_SYSTEM, "FilterAdministratorToken", 1)?;
    Ok(())
}

fn autologon_remove(c: &mut FixCtx) -> Result<()> {
    let auto = reg::get_string_opt(Root::Lm, WINLOGON, "AutoAdminLogon")
        .or_else(|| reg::get_u32_opt(Root::Lm, WINLOGON, "AutoAdminLogon").map(|v| v.to_string()));
    if auto.as_deref() == Some("1") {
        c.set_string(Root::Lm, WINLOGON, "AutoAdminLogon", "0")?;
    }
    c.delete_value_without_backup(Root::Lm, WINLOGON, "DefaultPassword")?;
    Ok(())
}

fn spooler_off(c: &mut FixCtx) -> Result<()> {
    if let Ok(s) = scm::query("Spooler") {
        if s.start != scm::DISABLED {
            c.stop_service_if_running("Spooler");
            c.set_service_start("Spooler", scm::DISABLED)?;
        }
    }
    Ok(())
}

fn password_policy(c: &mut FixCtx) -> Result<()> {
    // Aligned with NIST SP 800-63B and the current Microsoft security baseline: length first
    // (14+), no forced periodic expiry, no composition rules, history 24, lockout 10 / 15 min.
    const INF: &str = "[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n[System Access]\r\nMinimumPasswordAge = 0\r\nMaximumPasswordAge = -1\r\nMinimumPasswordLength = 14\r\nPasswordComplexity = 0\r\nPasswordHistorySize = 24\r\nLockoutBadCount = 10\r\nResetLockoutCount = 15\r\nLockoutDuration = 15\r\nClearTextPassword = 0\r\nLSAAnonymousNameLookup = 0\r\n";
    use crate::checks::accounts::{max_age_never, REC_HISTORY, REC_LOCKOUT, REC_MIN_LEN};
    let cur = crate::checks::accounts::secpol_export().unwrap_or_default();
    let g = |k: &str| cur.get(k).map(|s| s.trim().to_string());
    let num = |k: &str| g(k).and_then(|v| v.parse::<i64>().ok());
    let already = num("MinimumPasswordLength") == Some(REC_MIN_LEN)
        && num("PasswordHistorySize")
            .map(|v| v >= REC_HISTORY)
            .unwrap_or(false)
        && num("MaximumPasswordAge")
            .map(max_age_never)
            .unwrap_or(false)
        && num("PasswordComplexity") == Some(0)
        && num("LockoutBadCount") == Some(REC_LOCKOUT)
        && num("ClearTextPassword") == Some(0)
        && num("LSAAnonymousNameLookup") == Some(0);
    if already {
        c.log("password policy already matches the recommended values".to_string());
        return Ok(());
    }
    c.plan("apply [System Access] policy: min length 14, no forced expiry, no composition rules, history 24, lockout 10 / 15 min".into());
    if c.dry {
        return Ok(());
    }
    c.backup_secpol()?;
    let inf = c.undo_file("password_policy.inf");
    std::fs::write(&inf, INF)?;
    let db = c
        .undo_file("password_policy.sdb")
        .to_string_lossy()
        .to_string();
    let inf_s = inf.to_string_lossy().to_string();
    let out = cmds::run(
        Tool::Secedit,
        &[
            "/configure",
            "/db",
            &db,
            "/cfg",
            &inf_s,
            "/areas",
            "SECURITYPOLICY",
        ],
    )?;
    if !out.ok() {
        bail!(
            "secedit /configure failed (exit {}): {}",
            out.code,
            tail_text(&out.text(), 200)
        );
    }
    let after = crate::checks::accounts::secpol_export().unwrap_or_default();
    let anum = |k: &str| after.get(k).and_then(|s| s.trim().parse::<i64>().ok());
    let ok = anum("MinimumPasswordLength") == Some(REC_MIN_LEN)
        && anum("LockoutBadCount") == Some(REC_LOCKOUT)
        && anum("PasswordHistorySize")
            .map(|v| v >= REC_HISTORY)
            .unwrap_or(false)
        && anum("MaximumPasswordAge")
            .map(max_age_never)
            .unwrap_or(false);
    if !ok {
        bail!("password policy read-back does not show the new values");
    }
    c.changed += 1;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// SMB
// ---------------------------------------------------------------------------------------------

fn smb_signing(c: &mut FixCtx) -> Result<()> {
    c.set_u32(Root::Lm, LANMAN_SERVER, "RequireSecuritySignature", 1)?;
    c.set_u32(Root::Lm, LANMAN_SERVER, "EnableSecuritySignature", 1)?;
    c.set_u32(Root::Lm, LANMAN_WORKSTATION, "RequireSecuritySignature", 1)?;
    c.set_u32(Root::Lm, LANMAN_WORKSTATION, "EnableSecuritySignature", 1)?;
    c.set_u32(Root::Lm, LANMAN_WORKSTATION, "AllowInsecureGuestAuth", 0)?;
    Ok(())
}

fn smb1_remove(c: &mut FixCtx) -> Result<()> {
    for f in ["SMB1Protocol", "SMB1Protocol-Client", "SMB1Protocol-Server"] {
        let st = dism_state(f);
        match st.as_deref() {
            None => {
                c.log(format!("feature {f}: not listed by DISM (not present)"));
                continue;
            }
            Some("Disabled") | Some("DisabledWithPayloadRemoved") => continue,
            _ => {}
        }
        match c.dism_disable_feature(f) {
            Ok(true) => {}
            Ok(false) => {}
            Err(e) => {
                if f == "SMB1Protocol" {
                    return Err(e);
                } else {
                    c.log(format!("feature {f}: {e:#}"));
                }
            }
        }
    }
    // server-side switch as belt and braces
    c.set_u32(Root::Lm, LANMAN_SERVER, "SMB1", 0)?;
    if c.reboot {
        c.log("a reboot is required to finish removing SMBv1".to_string());
    }
    Ok(())
}

fn smb_no_guest(c: &mut FixCtx) -> Result<()> {
    c.set_u32(Root::Lm, LSA, "NoLMHash", 1)?;
    if reg::get_u32_opt(Root::Lm, LSA, "LmCompatibilityLevel")
        .map(|v| v < 3)
        .unwrap_or(true)
    {
        c.set_u32(Root::Lm, LSA, "LmCompatibilityLevel", 3)?;
    }
    let msv = format!(r"{LSA}\MSV1_0");
    c.set_u32(Root::Lm, &msv, "NtlmMinClientSec", 537395200)?;
    c.set_u32(Root::Lm, &msv, "NtlmMinServerSec", 537395200)?;
    c.set_u32(Root::Lm, LSA, "RestrictAnonymous", 1)?;
    c.set_u32(Root::Lm, LSA, "RestrictAnonymousSAM", 1)?;
    c.set_u32(Root::Lm, LSA, "EveryoneIncludesAnonymous", 0)?;
    c.set_u32(Root::Lm, LSA, "LimitBlankPasswordUse", 1)?;
    c.set_u32(Root::Lm, LSA, "ForceGuest", 0)?;
    c.set_u32(Root::Lm, LANMAN_SERVER, "RestrictNullSessAccess", 1)?;
    // Guest account off
    c.net_user_flags("Guest", netapi::UF_ACCOUNTDISABLE, 0)?;
    Ok(())
}

fn share_protect_files(c: &mut FixCtx) -> Result<()> {
    use crate::catalog::sensitive::{is_secret_dir, is_sensitive_file, skip_dir};
    let shares = netapi::shares()?;
    for sh in shares.iter().filter(|s| s.kind == "disk" && !s.special) {
        let path = sh.path.trim_end_matches(['\\', '/']);
        if path.is_empty() {
            continue;
        }
        let root = std::path::Path::new(path);
        if !root.is_dir() {
            continue;
        }
        let mut stack = vec![(root.to_path_buf(), 0usize)];
        let mut n = 0usize;
        while let Some((dir, depth)) = stack.pop() {
            let rd = match std::fs::read_dir(&dir) {
                Ok(r) => r,
                Err(_) => continue,
            };
            for e in rd.flatten() {
                n += 1;
                if n > 5000 {
                    break;
                }
                let name = e.file_name().to_string_lossy().to_string();
                let ft = match e.file_type() {
                    Ok(x) => x,
                    Err(_) => continue,
                };
                if ft.is_dir() {
                    if is_secret_dir(&name) {
                        let p = e.path().to_string_lossy().to_string();
                        c.acl_admins_only(&p, true)?;
                    } else if !skip_dir(&name) && depth < 4 {
                        stack.push((e.path(), depth + 1));
                    }
                } else if ft.is_file() && is_sensitive_file(&name) {
                    let p = e.path().to_string_lossy().to_string();
                    c.acl_admins_only(&p, false)?;
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Risky services, name resolution, HVCI
// ---------------------------------------------------------------------------------------------

fn risky_services_off(c: &mut FixCtx) -> Result<()> {
    for name in [
        "RemoteRegistry",
        "RemoteAccess",
        "LPDSRV",
        "TlntSvr",
        "ftpsvc",
    ] {
        if let Ok(s) = scm::query(name) {
            if s.start != scm::DISABLED {
                c.stop_service_if_running(name);
                c.set_service_start(name, scm::DISABLED)?;
            }
        }
    }
    Ok(())
}

fn name_resolution_harden(c: &mut FixCtx) -> Result<()> {
    c.set_u32(
        Root::Lm,
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "EnableMulticast",
        0,
    )?;
    let root = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces";
    for iface in reg::enum_keys(Root::Lm, root) {
        let key = format!(r"{root}\{iface}");
        if reg::get_u32_opt(Root::Lm, &key, "NetbiosOptions") != Some(2) {
            c.set_u32(Root::Lm, &key, "NetbiosOptions", 2)?;
        }
    }
    Ok(())
}

fn hvci_on(c: &mut FixCtx) -> Result<()> {
    let did = c.set_u32(
        Root::Lm,
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
        1,
    )?;
    if did
        || reg::get_u32_opt(
            Root::Lm,
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled",
        ) == Some(1)
    {
        c.reboot = true;
        c.log("memory integrity (HVCI) takes effect after a reboot".to_string());
    }
    Ok(())
}

fn wdigest_off(c: &mut FixCtx) -> Result<()> {
    // HardeningKitty / Microsoft baseline: never cache plain-text credentials in WDigest.
    // Absent or 0 means disabled (Windows default); only an explicit non-zero value needs a change.
    let path = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
    if reg::get_u32_opt(Root::Lm, path, "UseLogonCredential")
        .map(|v| v != 0)
        .unwrap_or(false)
    {
        c.set_u32(Root::Lm, path, "UseLogonCredential", 0)?;
    }
    Ok(())
}

fn lsa_ppl_on(c: &mut FixCtx) -> Result<()> {
    // LSA protection (RunAsPPL): 1 = enabled, 2 = enabled with UEFI lock. Needs a reboot.
    if reg::get_u32_opt(Root::Lm, LSA, "RunAsPPL")
        .map(|v| v >= 1)
        .unwrap_or(false)
    {
        return Ok(());
    }
    let did = c.set_u32(Root::Lm, LSA, "RunAsPPL", 1)?;
    if did {
        c.reboot = true;
        c.log("LSA protection (RunAsPPL = 1) takes effect after a reboot".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Registry table
// ---------------------------------------------------------------------------------------------

pub const FIXES: &[FixDef] = &[
    FixDef {
        id: "defender_enable",
        group: Group::Recommended,
        title: || {
            t!("启用 Defender 实时防护（清理禁用策略、恢复服务与驱动）", "Turn Defender real-time protection back on (remove disable policies, restore services and drivers)")
        },
        run: defender_enable,
    },
    FixDef {
        id: "defender_update",
        group: Group::Recommended,
        title: || t!("更新 Defender 病毒库", "Update Defender signatures"),
        run: defender_update,
    },
    FixDef {
        id: "defender_pua",
        group: Group::Recommended,
        title: || {
            t!(
                "开启潜在有害程序 (PUA) 拦截",
                "Enable potentially unwanted application (PUA) protection"
            )
        },
        run: defender_pua,
    },
    FixDef {
        id: "smartscreen_restore",
        group: Group::Recommended,
        title: || {
            t!(
                "恢复 SmartScreen、下载来源标记与 PSP 提示",
                "Restore SmartScreen, download warnings and the SmartScreen process"
            )
        },
        run: smartscreen_restore,
    },
    FixDef {
        id: "audit_policy",
        group: Group::Recommended,
        title: || {
            t!(
                "按推荐表设置 60 个审计子类别",
                "Apply the recommended audit policy (60 subcategories)"
            )
        },
        run: audit_policy,
    },
    FixDef {
        id: "ps_logging",
        group: Group::Recommended,
        title: || {
            t!(
                "开启 PowerShell 脚本块日志与 4688 命令行记录",
                "Enable PowerShell script-block logging and 4688 command lines"
            )
        },
        run: ps_logging,
    },
    FixDef {
        id: "log_capacity",
        group: Group::Recommended,
        title: || {
            t!(
                "扩大安全 / 系统 / PowerShell 事件日志容量",
                "Enlarge Security / System / PowerShell event logs"
            )
        },
        run: log_capacity,
    },
    FixDef {
        id: "updates_unpause",
        group: Group::Recommended,
        title: || {
            t!(
                "解除 Windows 更新暂停与禁用",
                "Un-pause Windows Update and re-enable its services"
            )
        },
        run: updates_unpause,
    },
    FixDef {
        id: "updates_install",
        group: Group::Recommended,
        title: || {
            t!(
                "下载并安装缺失的 Windows 更新（不强制重启，耗时较长）",
                "Download and install missing Windows updates (no forced reboot, can take long)"
            )
        },
        run: updates_install,
    },
    FixDef {
        id: "fw_profiles",
        group: Group::Recommended,
        title: || {
            t!(
                "启用防火墙三个配置文件并设为默认阻止入站",
                "Enable all firewall profiles with default-block inbound"
            )
        },
        run: fw_profiles,
    },
    FixDef {
        id: "fw_logging",
        group: Group::Recommended,
        title: || {
            t!(
                "开启防火墙被拦截连接日志",
                "Turn on firewall dropped-connection logging"
            )
        },
        run: fw_logging,
    },
    FixDef {
        id: "firewall_scope",
        group: Group::Recommended,
        title: || {
            t!(
                "把共享/发现/投屏/开发工具等入站规则从“公用”网络移除",
                "Take sharing, discovery, casting and dev-tool rules off the Public profile"
            )
        },
        run: firewall_scope,
    },
    FixDef {
        id: "rdp_off",
        group: Group::Recommended,
        title: || t!("关闭远程桌面 (RDP)", "Disable Remote Desktop (RDP)"),
        run: rdp_off,
    },
    FixDef {
        id: "remote_assist_off",
        group: Group::Recommended,
        title: || t!("关闭远程协助", "Disable Remote Assistance"),
        run: remote_assist_off,
    },
    FixDef {
        id: "winrm_off",
        group: Group::Recommended,
        title: || t!("关闭 WinRM 远程管理", "Disable WinRM remote management"),
        run: winrm_off,
    },
    FixDef {
        id: "autorun_off",
        group: Group::Recommended,
        title: || t!("禁用 AutoRun / 自动播放", "Disable AutoRun / AutoPlay"),
        run: autorun_off,
    },
    FixDef {
        id: "screen_lock",
        group: Group::Recommended,
        title: || {
            t!(
                "设置 10 分钟自动锁屏",
                "Set automatic screen lock after 10 minutes"
            )
        },
        run: screen_lock,
    },
    FixDef {
        id: "uac_prompt",
        group: Group::Recommended,
        title: || {
            t!(
                "恢复 UAC：安全桌面确认提示",
                "Restore UAC consent on the secure desktop"
            )
        },
        run: uac_prompt,
    },
    FixDef {
        id: "risky_services_off",
        group: Group::Recommended,
        title: || {
            t!(
                "停用高风险服务（远程注册表 / 路由与远程访问 / LPD / Telnet / FTP）",
                "Disable risky services (RemoteRegistry, RemoteAccess, LPD, Telnet, FTP)"
            )
        },
        run: risky_services_off,
    },
    FixDef {
        id: "name_resolution_harden",
        group: Group::Recommended,
        title: || {
            t!(
                "禁用 LLMNR 多播与 NetBIOS over TCP/IP",
                "Disable LLMNR multicast and NetBIOS over TCP/IP"
            )
        },
        run: name_resolution_harden,
    },
    FixDef {
        id: "wdigest_off",
        group: Group::Recommended,
        title: || {
            t!(
                "禁用 WDigest 明文凭据缓存（UseLogonCredential = 0）",
                "Disable WDigest plain-text credential caching (UseLogonCredential = 0)"
            )
        },
        run: wdigest_off,
    },
    FixDef {
        id: "hvci_on",
        group: Group::Confirm,
        title: || {
            t!(
                "开启内存完整性 (HVCI)，需重启",
                "Turn on memory integrity (HVCI), needs a reboot"
            )
        },
        run: hvci_on,
    },
    FixDef {
        id: "lsa_ppl_on",
        group: Group::Confirm,
        title: || {
            t!(
                "开启 LSA 保护 (RunAsPPL = 1)，需重启",
                "Turn on LSA protection (RunAsPPL = 1), needs a reboot"
            )
        },
        run: lsa_ppl_on,
    },
    FixDef {
        id: "firewall_remote_tools",
        group: Group::Confirm,
        title: || {
            t!("禁用远控软件的入站放行规则（会影响 ToDesk/向日葵等被外部连入）", "Disable inbound allow rules of remote-control software (affects ToDesk/Sunlogin being reached from outside)")
        },
        run: firewall_remote_tools,
    },
    FixDef {
        id: "block_highrisk_ports_public",
        group: Group::Confirm,
        title: || {
            t!("在“公用”网络阻止高危端口入站（含 445/139/135/3389 等；可能影响公用网络下的局域网共享）", "Block high-risk inbound ports on Public networks (445/139/135/3389 ...; may affect LAN sharing on public networks)")
        },
        run: block_highrisk_ports_public,
    },
    FixDef {
        id: "block_highrisk_ports_all",
        group: Group::Confirm,
        title: || {
            t!("在全部网络（域/专用/公用）阻止高危端口入站（影响局域网共享、打印、远程管理）", "Block high-risk inbound ports on all profiles (affects LAN sharing, printing, remote administration)")
        },
        run: block_highrisk_ports_all,
    },
    FixDef {
        id: "discovery_services_off",
        group: Group::Confirm,
        title: || {
            t!(
                "停止并禁用发现协议服务（SSDP/UPnP/WS-Discovery）并关闭 mDNS",
                "Stop and disable discovery services (SSDP/UPnP/WS-Discovery) and turn off mDNS"
            )
        },
        run: discovery_services_off,
    },
    FixDef {
        id: "disable_edr_block_rules",
        group: Group::Confirm,
        title: || {
            t!("禁用阻止安全软件（Defender/EDR）进程的防火墙规则（疑似 EDR 屏蔽；企业受管策略请勿执行）", "Disable firewall rules that block security software (Defender/EDR) processes (possible EDR silencing; do not use under managed EDR policy)")
        },
        run: disable_edr_block_rules,
    },
    FixDef {
        id: "smb_signing",
        group: Group::Confirm,
        title: || {
            t!(
                "强制 SMB 签名并拒绝不安全的来宾登录",
                "Require SMB signing and refuse insecure guest logons"
            )
        },
        run: smb_signing,
    },
    FixDef {
        id: "smb_no_guest",
        group: Group::Confirm,
        title: || {
            t!(
                "禁用来宾/匿名访问并收紧 NTLM（会影响局域网共享访问方式）",
                "Disable guest/anonymous access and tighten NTLM (affects LAN share access)"
            )
        },
        run: smb_no_guest,
    },
    FixDef {
        id: "smb1_remove",
        group: Group::Confirm,
        title: || t!("移除 SMBv1 协议（需重启）", "Remove SMBv1 (needs a reboot)"),
        run: smb1_remove,
    },
    FixDef {
        id: "share_protect_files",
        group: Group::Confirm,
        title: || {
            t!(
                "把共享目录中的敏感文件/目录权限收紧为仅 SYSTEM 与管理员",
                "Restrict sensitive files/folders inside shares to SYSTEM and Administrators"
            )
        },
        run: share_protect_files,
    },
    FixDef {
        id: "password_policy",
        group: Group::Confirm,
        title: || {
            t!("应用推荐密码与锁定策略（最短 14 位、不强制过期、不强制复杂度、历史 24、锁定 10 次/15 分钟，NIST 800-63B）", "Apply the recommended password and lockout policy (min 14 chars, no forced expiry, no composition rules, history 24, lockout 10/15 min, NIST 800-63B)")
        },
        run: password_policy,
    },
    FixDef {
        id: "uac_admin_approval",
        group: Group::Confirm,
        title: || {
            t!(
                "对内置 Administrator 也启用 UAC 同意提示",
                "Make UAC consent apply to the built-in Administrator too"
            )
        },
        run: uac_admin_approval,
    },
    FixDef {
        id: "autologon_remove",
        group: Group::Confirm,
        title: || {
            t!(
                "关闭自动登录并删除注册表中的明文密码",
                "Turn off autologon and delete the plain-text password from the registry"
            )
        },
        run: autologon_remove,
    },
    FixDef {
        id: "spooler_off",
        group: Group::Confirm,
        title: || {
            t!(
                "停止并禁用打印后台处理程序（禁用后无法打印）",
                "Stop and disable the Print Spooler (no printing until re-enabled)"
            )
        },
        run: spooler_off,
    },
    FixDef {
        id: "erp_block_public_web",
        group: Group::Confirm,
        title: || {
            t!(
                "在公用网络配置文件中阻止业务系统 Web 端口入站",
                "Block inbound ERP web ports on the Public firewall profile"
            )
        },
        run: crate::fix::erp_steps::erp_block_public_web,
    },
    FixDef {
        id: "agent_quarantine_iocs",
        group: Group::Confirm,
        title: || {
            t!(
                "隔离已确认的 AI Agent 木马 IoC 文件（可回滚，不删除）",
                "Quarantine confirmed AI-agent malware IoC files (reversible, no deletion)"
            )
        },
        run: crate::fix::agent_steps::agent_quarantine_iocs,
    },
    FixDef {
        id: "agent_strip_autostart_hooks",
        group: Group::Confirm,
        title: || {
            t!(
                "禁用仓库中可疑的 Agent 自动执行钩子（先备份，可回滚）",
                "Strip suspicious repo-level agent autostart hooks (backed up, reversible)"
            )
        },
        run: crate::fix::agent_steps::agent_strip_autostart_hooks,
    },
];

pub fn find(id: &str) -> Option<&'static FixDef> {
    FIXES.iter().find(|f| f.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_one_way_steps_are_flagged() {
        let one_way: Vec<&str> = FIXES.iter().filter(|f| f.one_way()).map(|f| f.id).collect();
        assert_eq!(one_way, vec!["defender_update", "updates_install"]);
        assert_eq!(FIXES.len(), 39);
        assert_eq!(FIXES.iter().filter(|f| f.reversible()).count(), 37);
        // both one-way steps stay in the recommended group
        for id in one_way {
            assert_eq!(find(id).unwrap().group, Group::Recommended);
        }
    }

    /// Every fix step must plan in dry-run mode without touching the system: no journal file, no
    /// `changed` count. `smb1_remove` (runs DISM even in dry mode) and `share_protect_files` (walks
    /// shared folders) are excluded to keep the test fast and deterministic.
    #[test]
    fn all_safe_steps_plan_in_dry_run_without_changes() {
        let dir = std::env::temp_dir().join(format!("netsafe-dry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let skip = ["smb1_remove", "share_protect_files"];
        let mut tested = 0usize;
        for def in FIXES {
            if skip.contains(&def.id) {
                continue;
            }
            let mut c = FixCtx::new(true, &dir).expect("dry FixCtx");
            let r = (def.run)(&mut c);
            assert!(
                r.is_ok(),
                "{} failed in dry-run: {:?}",
                def.id,
                r.err().map(|e| format!("{e:#}"))
            );
            assert_eq!(c.changed, 0, "{} counted a change in dry-run", def.id);
            assert!(
                !dir.join("journal.jsonl").exists(),
                "{} wrote a journal in dry-run",
                def.id
            );
            tested += 1;
        }
        assert_eq!(tested, FIXES.len() - 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
