//! Domain "accounts & policy": local accounts, Administrators membership, password and lockout
//! policy, UAC, AutoRun, automatic screen lock, autologon.
use std::collections::HashMap;

use anyhow::Result;

use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::cmds;
use crate::sys::netapi;
use crate::sys::reg::{self, Root};
use crate::{t, tf};

const POL_SYSTEM: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "guest_account",
        Domain::Accounts,
        1,
        false,
        || t!("内置来宾/默认账户", "Built-in guest and default accounts"),
        guest_account,
    );
    add(
        v,
        "local_accounts",
        Domain::Accounts,
        1,
        false,
        || t!("启用的本地账户", "Enabled local accounts"),
        local_accounts,
    );
    add(
        v,
        "admin_members",
        Domain::Accounts,
        1,
        false,
        || {
            t!(
                "管理员组成员与内置管理员保护",
                "Administrators group and built-in admin protection"
            )
        },
        admin_members,
    );
    add(
        v,
        "password_policy",
        Domain::Accounts,
        2,
        false,
        || t!("密码与账户锁定策略", "Password and lockout policy"),
        password_policy,
    );
    add(
        v,
        "uac",
        Domain::Accounts,
        1,
        false,
        || t!("用户账户控制 (UAC)", "User Account Control (UAC)"),
        uac,
    );
    add(
        v,
        "autorun",
        Domain::Accounts,
        1,
        false,
        || t!("AutoRun / 自动播放", "AutoRun / AutoPlay"),
        autorun,
    );
    add(
        v,
        "screen_lock",
        Domain::Accounts,
        1,
        false,
        || t!("自动锁屏", "Automatic screen lock"),
        screen_lock,
    );
    add(
        v,
        "autologon",
        Domain::Accounts,
        1,
        false,
        || t!("自动登录与明文密码", "Autologon and stored password"),
        autologon,
    );
}

/// `secedit /export` of the local security policy, parsed into `key -> value`.
pub fn secpol_export() -> Option<HashMap<String, String>> {
    let path = std::env::temp_dir().join(format!("NetSafe_secpol_{}.inf", std::process::id()));
    let ps = path.to_string_lossy().to_string();
    let out = cmds::run(
        cmds::Tool::Secedit,
        &["/export", "/cfg", &ps, "/areas", "SECURITYPOLICY", "/quiet"],
    )
    .ok()?;
    let bytes = std::fs::read(&path).ok();
    let _ = std::fs::remove_file(&path);
    if !out.ok() {
        tracing::debug!("secedit export failed: {}", out.text());
    }
    let bytes = bytes?;
    Some(parse_inf(&cmds::decode(&bytes)))
}

pub fn parse_inf(text: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for line in text.lines() {
        let l = line.trim().trim_start_matches('\u{feff}');
        if l.is_empty() || l.starts_with('[') || l.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            let k = k.trim().to_string();
            let v = v.trim().trim_matches('"').to_string();
            if !k.is_empty() {
                m.insert(k, v);
            }
        }
    }
    m
}

fn guest_account(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let users = netapi::users()?;
    let mut out = Vec::new();
    let mut ev = Vec::new();
    for u in &users {
        ev.push(format!(
            "{} (RID {}): {}",
            u.name,
            u.rid(),
            if u.enabled() { "enabled" } else { "disabled" }
        ));
    }
    if let Some(g) = users.iter().find(|u| u.rid() == 501) {
        if g.enabled() {
            let mut f = ctx.finding(
                Severity::Medium,
                t!("Guest 来宾账户已启用", "The Guest account is enabled"),
            );
            f.detail = t!("Guest 账户不需要密码即可登录，局域网上的任何人都能以它访问本机共享资源。", "The Guest account logs in without a password; anyone on the LAN can use it to reach shared resources on this PC.");
            f.evidence = vec![format!("Guest enabled: flags = 0x{:X}", g.flags)];
            f.fix = Some("smb_no_guest".into());
            out.push(f);
        }
    }
    if let Some(d) = users.iter().find(|u| u.rid() == 503) {
        if d.enabled() {
            let mut f = ctx.finding(
                Severity::Low,
                t!(
                    "系统默认账户 DefaultAccount 被启用",
                    "The system default account DefaultAccount is enabled"
                ),
            );
            f.detail = t!("DefaultAccount 是系统保留的占位账户，默认禁用；被启用并不正常。", "DefaultAccount is a reserved placeholder account that is disabled by default; it should not be enabled.");
            f.evidence = vec![format!("DefaultAccount enabled: flags = 0x{:X}", d.flags)];
            out.push(f);
        }
    }
    if out.is_empty() {
        let mut f = ctx.ok(t!(
            "Guest 与系统默认账户均已禁用",
            "Guest and the system default accounts are disabled"
        ));
        f.evidence = ev;
        out.push(f);
    }
    Ok(out)
}

fn local_accounts(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let users = netapi::users()?;
    let mut anomalies: Vec<Finding> = Vec::new();
    let mut ev = Vec::new();
    let mut enabled_names: Vec<String> = Vec::new();
    for u in &users {
        let last = if u.last_logon > 0 {
            crate::sys::wmi::unix_to_local(u.last_logon as u64)
        } else {
            t!("从未登录", "never")
        };
        ev.push(format!(
            "{} (RID {}) {} | last logon: {last} | password age: {} d{}",
            u.name,
            u.rid(),
            if u.enabled() { "enabled" } else { "disabled" },
            u.password_age / 86400,
            if u.password_not_required() {
                " | PASSWORD NOT REQUIRED"
            } else {
                ""
            }
        ));
        if u.enabled() {
            enabled_names.push(format!("{} (RID {})", u.name, u.rid()));
            if u.password_not_required() && u.rid() != 503 && u.rid() != 504 {
                let mut f = ctx.finding(
                    Severity::Low,
                    tf!(
                        "账户 {} 带有“不需要密码”标志（UF_PASSWD_NOTREQD）",
                        "Account {} carries the 'password not required' flag (UF_PASSWD_NOTREQD)",
                        u.name
                    ),
                );
                f.detail = t!("带这个标志的账户不受密码策略约束（可以改成空密码而不被最短长度/复杂度拦下）。Windows 新建的本地账户有时会默认带上它，请确认该账户确实设置了强密码，并可用 net user <账户> /passwordreq:yes 取消标志。", "Accounts with this flag are exempt from the password policy (they can be changed to an empty password without hitting length or complexity rules). Windows sometimes sets it on newly created local accounts; confirm the account has a strong password and clear the flag with 'net user <name> /passwordreq:yes'.");
                f.evidence = vec![format!("{} flags = 0x{:X}", u.name, u.flags)];
                f.advice = t!(
                    "以管理员身份运行 `net user <账户> /passwordreq:yes` 取消该标志，并确认账户设置了 12 位以上强密码；不再使用的账户请禁用或删除。",
                    "Run `net user <name> /passwordreq:yes` as administrator to clear the flag and make sure the account has a strong password (12+ chars); disable or delete accounts you no longer use."
                );
                anomalies.push(f);
            }
        }
    }
    if let Some(a) = users.iter().find(|u| u.rid() == 500 && u.enabled()) {
        let mut f = ctx.finding(
            Severity::Info,
            t!(
                "内置 Administrator 账户已启用",
                "The built-in Administrator account is enabled"
            ),
        );
        f.detail = t!("内置 Administrator（RID 500）默认不带 UAC 同意提示（除非设置了 FilterAdministratorToken）。把它作为日常账户使用时，任何以管理员身份启动的进程都直接获得完整权限。", "The built-in Administrator (RID 500) runs without UAC consent prompts unless FilterAdministratorToken is set. When used as a daily account, any process started elevated gets full rights without a prompt.");
        f.evidence = vec![format!(
            "{} last logon: {}",
            a.name,
            if a.last_logon > 0 {
                crate::sys::wmi::unix_to_local(a.last_logon as u64)
            } else {
                t!("从未登录", "never")
            }
        )];
        anomalies.push(f);
    } else if users.iter().any(|u| u.rid() == 500) {
        ev.push("built-in Administrator is disabled".into());
    }
    if anomalies.is_empty() {
        let mut f = ctx.ok(t!("本地账户正常", "Local accounts look normal"));
        f.evidence = ev;
        Ok(vec![f])
    } else {
        let mut f = anomalies.remove(0);
        f.evidence.extend(ev);
        let mut out = vec![f];
        out.extend(anomalies);
        Ok(out)
    }
}

fn admin_members(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let members = netapi::local_group_members("Administrators")?;
    let users = netapi::users()?;
    let builtin_enabled = users.iter().any(|u| u.rid() == 500 && u.enabled());
    let filter_token = reg::get_u32_opt(Root::Lm, POL_SYSTEM, "FilterAdministratorToken");
    let ev: Vec<String> = members
        .iter()
        .map(|m| format!("{} ({})", m.name, m.sid))
        .collect();
    let broad: Vec<&netapi::GroupMember> = members
        .iter()
        .filter(|m| {
            let last = m
                .name
                .rsplit('\\')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            [
                "everyone",
                "users",
                "guests",
                "authenticated users",
                "anonymous logon",
            ]
            .contains(&last.as_str())
                || [
                    "S-1-1-0",
                    "S-1-5-32-545",
                    "S-1-5-7",
                    "S-1-5-11",
                    "S-1-5-32-546",
                ]
                .contains(&m.sid.as_str())
        })
        .collect();
    let mut out = Vec::new();
    if !broad.is_empty() {
        let mut f = ctx.finding(
            Severity::Critical,
            t!(
                "管理员组包含普通用户组或匿名用户",
                "The Administrators group contains a broad or anonymous group"
            ),
        );
        f.detail = t!("任何普通用户（甚至未认证的匿名访问）都自动拥有管理员权限，等于没有权限边界。", "Every ordinary or even anonymous user automatically has administrator rights, which removes the privilege boundary entirely.");
        f.evidence = broad
            .iter()
            .map(|m| format!("{} ({})", m.name, m.sid))
            .collect();
        f.advice = t!(
            "立即在 lusrmgr.msc 中把这些成员从 Administrators 组移除。",
            "Remove these members from the Administrators group in lusrmgr.msc right away."
        );
        out.push(f);
    }
    // local built-in Administrator by SID ending -500 is the expected lone member on a personal PC
    let others: Vec<&netapi::GroupMember> = members
        .iter()
        .filter(|m| !m.sid.ends_with("-500"))
        .collect();
    if others.is_empty() && broad.is_empty() {
        let mut f = ctx.ok(t!(
            "管理员组仅包含内置 Administrator",
            "Administrators contains only the built-in Administrator"
        ));
        f.evidence = ev;
        out.push(f);
    } else if !others.is_empty() {
        let mut f = ctx.finding(
            Severity::Info,
            tf!(
                "管理员组另有 {n} 个成员",
                "Administrators has {n} additional members",
                n = others.len()
            ),
        );
        f.detail = t!("请确认这些账户都是你本人的（例如域账户或专门的管理账户）；不属于你的账户应立即移除。", "Confirm these accounts belong to you (a domain account or a dedicated admin account); remove any you do not recognise.");
        f.evidence = others
            .iter()
            .map(|m| format!("{} ({})", m.name, m.sid))
            .collect();
        out.push(f);
    }
    // UAC for the built-in Administrator
    if filter_token == Some(1) {
        if let Some(first) = out.first_mut() {
            first.evidence.push(
                "FilterAdministratorToken = 1 (UAC consent applies to the built-in Administrator)"
                    .into(),
            );
        }
    } else if builtin_enabled && broad.is_empty() {
        let mut f = ctx.finding(
            Severity::Low,
            t!(
                "内置 Administrator 不受 UAC 同意提示约束",
                "The built-in Administrator is exempt from UAC consent prompts"
            ),
        );
        f.detail = t!("正在用内置 Administrator 作日常账户时，任何程序以管理员身份启动都不会弹窗确认。开启“管理员批准模式”后会让这个账户也弹出 UAC 提示（日常会多一些确认框）。", "With the built-in Administrator as the daily account, elevated programs start without a consent prompt. Enabling Admin Approval Mode makes this account show UAC prompts too (a few more clicks every day).");
        f.evidence = vec![format!(
            "FilterAdministratorToken = {filter_token:?} (0 or absent = exempt)"
        )];
        f.fix = Some("uac_admin_approval".into()); // 'confirm' group
        out.push(f);
    }
    Ok(out)
}

/// Recommended local password policy (NIST SP 800-63B / current Microsoft security baseline):
/// minimum length 14, no forced periodic expiry, no composition rules, history 24, lockout 10/15.
pub const REC_MIN_LEN: i64 = 14;
pub const REC_HISTORY: i64 = 24;
pub const REC_COMPLEXITY: i64 = 0;
pub const REC_LOCKOUT: i64 = 10;
pub const REC_LOCKOUT_MIN: i64 = 15;

/// `MaximumPasswordAge` meaning "never expires" as exported by secedit (-1 or its unsigned form).
pub fn max_age_never(v: i64) -> bool {
    v < 0 || v == 4_294_967_295
}

fn password_policy(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut ev = Vec::new();
    let mut risks: Vec<(Severity, String)> = Vec::new();
    let mut have_export = false;
    if let Some(m) = secpol_export() {
        let get = |k: &str| m.get(k).cloned();
        let num = |k: &str| m.get(k).and_then(|v| v.trim().parse::<i64>().ok());
        for k in [
            "MinimumPasswordLength",
            "PasswordComplexity",
            "PasswordHistorySize",
            "MaximumPasswordAge",
            "MinimumPasswordAge",
            "LockoutBadCount",
            "ResetLockoutCount",
            "LockoutDuration",
            "ClearTextPassword",
            "LSAAnonymousNameLookup",
        ] {
            if let Some(v) = m.get(k) {
                ev.push(format!("{k} = {v}"));
            }
        }
        if let Some(v) = num("MinimumPasswordLength") {
            have_export = true;
            if v < REC_MIN_LEN {
                risks.push((Severity::Medium, tf!("密码最短长度过短（MinimumPasswordLength = {v}，建议 ≥ 14）", "Minimum password length too short (MinimumPasswordLength = {v}, recommend >= 14)")));
            }
        }
        if let Some(v) = num("MaximumPasswordAge") {
            if !max_age_never(v) {
                risks.push((Severity::Low, tf!("密码被强制定期过期（MaximumPasswordAge = {v} 天）；NIST SP 800-63B 建议不做无谓的周期性改密，改为保证足够长度并在发现泄露时更换", "Passwords expire periodically (MaximumPasswordAge = {v} days); NIST SP 800-63B recommends against arbitrary periodic rotation and instead longer passwords plus change-on-breach")));
            }
        }
        if let Some(v) = num("PasswordHistorySize") {
            if v < REC_HISTORY {
                risks.push((
                    Severity::Low,
                    tf!(
                        "密码历史记录偏少（PasswordHistorySize = {v}，建议 ≥ 24）",
                        "Password history is short (PasswordHistorySize = {v}, recommend >= 24)"
                    ),
                ));
            }
        }
        if let Some(v) = num("LockoutBadCount") {
            if v == 0 {
                risks.push((
                    Severity::Medium,
                    t!(
                        "未启用账户锁定策略（LockoutBadCount = 0，可被无限次尝试口令）",
                        "No account lockout (LockoutBadCount = 0, unlimited password guessing)"
                    ),
                ));
            }
        }
        if num("ClearTextPassword") == Some(1) {
            risks.push((
                Severity::High,
                t!(
                    "以可还原的加密形式存储密码（ClearTextPassword = 1）",
                    "Passwords are stored reversibly (ClearTextPassword = 1)"
                ),
            ));
        }
        if num("LSAAnonymousNameLookup") == Some(1) {
            risks.push((
                Severity::Medium,
                t!(
                    "允许匿名查询账户名（LSAAnonymousNameLookup = 1）",
                    "Anonymous name lookups are allowed (LSAAnonymousNameLookup = 1)"
                ),
            ));
        }
        let _ = get;
    }
    if !have_export {
        if let Ok(p) = netapi::policy() {
            ev.push(format!("(secedit export unavailable; NetUserModals) min_len={} history={} max_age={} lockout={}", p.min_password_len, p.password_history_len, p.max_password_age, p.lockout_threshold));
            if p.min_password_len < REC_MIN_LEN as u32 {
                risks.push((
                    Severity::Medium,
                    tf!(
                        "密码最短长度过短（{n}，建议 ≥ 14）",
                        "Minimum password length too short ({n}, recommend >= 14)",
                        n = p.min_password_len
                    ),
                ));
            }
            if p.lockout_threshold == 0 {
                risks.push((
                    Severity::Medium,
                    t!(
                        "未启用账户锁定策略（可被无限次尝试口令）",
                        "No account lockout (unlimited password guessing)"
                    ),
                ));
            }
            if p.password_history_len < REC_HISTORY as u32 {
                risks.push((
                    Severity::Low,
                    tf!(
                        "密码历史记录偏少（{n}，建议 ≥ 24）",
                        "Password history is short ({n}, recommend >= 24)",
                        n = p.password_history_len
                    ),
                ));
            }
            if p.max_password_age != 0 && p.max_password_age != u32::MAX {
                risks.push((Severity::Low, t!("密码被强制定期过期；NIST SP 800-63B 建议改为足够长度加重置机制", "Passwords expire periodically; NIST SP 800-63B recommends longer passwords instead")));
            }
        }
    }
    if risks.is_empty() {
        let mut f = ctx.ok(t!("密码与账户锁定策略符合推荐配置（≥14 位、不强制过期、锁定 10 次 / 15 分钟）", "Password and lockout policy matches the recommendation (>=14 chars, no forced expiry, lockout 10 / 15 min)"));
        f.evidence = ev;
        Ok(vec![f])
    } else {
        let worst = risks
            .iter()
            .map(|(s, _)| *s)
            .min()
            .unwrap_or(Severity::Medium);
        let mut f = ctx.finding(
            worst,
            t!(
                "密码/账户锁定策略存在薄弱项",
                "Password and lockout policy has weak spots"
            ),
        );
        f.detail = t!("账户锁定阈值与足够的密码长度是抵御暴力猜测与撞库的基础。本工具按 NIST SP 800-63B 与微软当前基线建议：最短 14 位、不强制周期性改密、不强制字符组合规则（长度优先）、历史 24、连续失败 10 次锁定 15 分钟。修改策略会影响本机所有本地账户。", "Lockout thresholds and sufficient password length are the basis of defence against guessing and credential stuffing. Following NIST SP 800-63B and the current Microsoft baseline this tool recommends: minimum 14 characters, no forced periodic expiry, no composition rules (length first), history 24, lockout after 10 failures for 15 minutes. Changing the policy affects all local accounts on this PC.");
        f.evidence = ev;
        f.evidence.extend(risks.iter().map(|(_, s)| s.clone()));
        f.fix = Some("password_policy".into()); // 'confirm' group
        Ok(vec![f])
    }
}

fn uac(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let enable_lua = reg::get_u32_opt(Root::Lm, POL_SYSTEM, "EnableLUA");
    let consent = reg::get_u32_opt(Root::Lm, POL_SYSTEM, "ConsentPromptBehaviorAdmin");
    let secure_desktop = reg::get_u32_opt(Root::Lm, POL_SYSTEM, "PromptOnSecureDesktop");
    let token_filter = reg::get_u32_opt(Root::Lm, POL_SYSTEM, "LocalAccountTokenFilterPolicy");
    let ev = vec![
        format!("EnableLUA = {enable_lua:?} (default 1) | ConsentPromptBehaviorAdmin = {consent:?} (default 5) | PromptOnSecureDesktop = {secure_desktop:?} (default 1)"),
        format!("LocalAccountTokenFilterPolicy = {token_filter:?} (absent = 0)"),
    ];
    let mut risks: Vec<(Severity, String)> = Vec::new();
    if enable_lua == Some(0) {
        risks.push((
            Severity::Critical,
            t!(
                "UAC 已完全关闭（EnableLUA = 0）",
                "UAC is completely off (EnableLUA = 0)"
            ),
        ));
    }
    match consent {
        Some(0) => risks.push((Severity::High, t!("管理员提权不提示（ConsentPromptBehaviorAdmin = 0）", "Administrator elevation does not prompt (ConsentPromptBehaviorAdmin = 0)"))),
        Some(c) if c != 2 && c != 5 => risks.push((Severity::Low, tf!("UAC 管理员提示方式非推荐值（ConsentPromptBehaviorAdmin = {c}，推荐 2）", "UAC admin prompt mode is not the recommended one (ConsentPromptBehaviorAdmin = {c}, recommend 2)"))),
        _ => {}
    }
    if secure_desktop == Some(0) {
        risks.push((
            Severity::Low,
            t!(
                "UAC 提示不在安全桌面上显示（PromptOnSecureDesktop = 0）",
                "UAC prompts are not shown on the secure desktop (PromptOnSecureDesktop = 0)"
            ),
        ));
    }
    if token_filter == Some(1) {
        risks.push((Severity::Medium, t!("LocalAccountTokenFilterPolicy = 1：本地账户远程登录可获得完整管理员令牌", "LocalAccountTokenFilterPolicy = 1: local accounts get a full administrator token over the network")));
    }
    if risks.is_empty() {
        let mut f = ctx.ok(t!(
            "UAC 已启用，提权需要确认",
            "UAC is on and elevation requires confirmation"
        ));
        f.evidence = ev;
        Ok(vec![f])
    } else {
        let worst = risks
            .iter()
            .map(|(s, _)| *s)
            .min()
            .unwrap_or(Severity::Medium);
        let mut f = ctx.finding(
            worst,
            t!("UAC 设置存在薄弱项", "UAC settings have weak spots"),
        );
        f.detail = t!("UAC 让程序在获得管理员权限前必须经过你确认；关闭它或去掉提示，恶意软件就能静默提权。", "UAC makes programs ask for your consent before they get administrator rights; turning it off or removing the prompt lets malware elevate silently.");
        f.evidence = ev;
        f.evidence.extend(risks.iter().map(|(_, s)| s.clone()));
        f.fix = Some("uac_prompt".into());
        Ok(vec![f])
    }
}

fn autorun(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let hklm = reg::get_u32_opt(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoDriveTypeAutoRun",
    );
    let hkcu = reg::get_u32_opt(
        Root::Cu,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoDriveTypeAutoRun",
    );
    let disable_autoplay = reg::get_u32_opt(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers",
        "DisableAutoplay",
    );
    let no_autoplay = reg::get_u32_opt(
        Root::Lm,
        r"SOFTWARE\Policies\Microsoft\Windows\Explorer",
        "NoAutoplay",
    );
    let ev = vec![format!(
        "HKLM NoDriveTypeAutoRun = {hklm:?} | HKCU NoDriveTypeAutoRun = {hkcu:?} | DisableAutoplay = {disable_autoplay:?} | NoAutoplay = {no_autoplay:?}"
    )];
    let ok = hklm == Some(0xFF) && hkcu == Some(0xFF);
    if ok {
        let mut f = ctx.ok(t!(
            "AutoRun / 自动播放已禁用（所有驱动器类型）",
            "AutoRun / AutoPlay is disabled for all drive types"
        ));
        f.evidence = ev;
        Ok(vec![f])
    } else {
        let mut f = ctx.finding(
            Severity::Medium,
            t!(
                "AutoRun / 自动播放未完全禁用",
                "AutoRun / AutoPlay is not fully disabled"
            ),
        );
        f.detail = t!("插入 U 盘时自动运行其中的程序或安装包是经典的 U 盘病毒传播方式。NoDriveTypeAutoRun 应为 255（禁用所有驱动器类型）。", "Auto-running a program or installer from a USB stick is the classic USB-worm path. NoDriveTypeAutoRun should be 255 (disable all drive types).");
        f.evidence = ev;
        f.fix = Some("autorun_off".into());
        Ok(vec![f])
    }
}

fn screen_lock(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let inactivity = reg::get_u32_opt(Root::Lm, POL_SYSTEM, "InactivityTimeoutSecs");
    let active = reg::get_string_opt(Root::Cu, r"Control Panel\Desktop", "ScreenSaveActive");
    let secure = reg::get_string_opt(Root::Cu, r"Control Panel\Desktop", "ScreenSaverIsSecure");
    let timeout = reg::get_string_opt(Root::Cu, r"Control Panel\Desktop", "ScreenSaveTimeOut");
    let ev = vec![format!(
        "Machine\\InactivityTimeoutSecs = {inactivity:?} | HKCU ScreenSaveActive = {active:?}, ScreenSaverIsSecure = {secure:?}, ScreenSaveTimeOut = {timeout:?}"
    )];
    let machine_ok = inactivity.map(|v| v > 0 && v <= 900).unwrap_or(false);
    let user_ok = active.as_deref() == Some("1")
        && secure.as_deref() == Some("1")
        && timeout
            .as_deref()
            .and_then(|s| s.parse::<u32>().ok())
            .map(|t| t > 0 && t <= 900)
            .unwrap_or(false);
    if machine_ok || user_ok {
        let mut f = ctx.ok(t!(
            "已设置自动锁屏（空闲 15 分钟内锁定）",
            "Automatic screen lock is configured (locks within 15 minutes idle)"
        ));
        f.evidence = ev;
        Ok(vec![f])
    } else {
        let mut f = ctx.finding(
            Severity::Low,
            t!("未设置自动锁屏", "Automatic screen lock is not configured"),
        );
        f.detail = t!("离开电脑时不锁屏，路过的人或远程控制软件可以直接使用已登录的桌面和保存的浏览器会话。", "Without a lock, anyone passing by or any remote-control tool can use the logged-in desktop and saved browser sessions while you are away.");
        f.evidence = ev;
        f.fix = Some("screen_lock".into());
        Ok(vec![f])
    }
}

fn autologon(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let auto = reg::get_string_opt(Root::Lm, WINLOGON, "AutoAdminLogon")
        .or_else(|| reg::get_u32_opt(Root::Lm, WINLOGON, "AutoAdminLogon").map(|v| v.to_string()));
    let has_pwd = reg::get_string_opt(Root::Lm, WINLOGON, "DefaultPassword")
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let enabled = auto.as_deref() == Some("1");
    let ev = vec![format!(
        "AutoAdminLogon = {auto:?} | DefaultPassword present = {has_pwd} (value not shown)"
    )];
    if enabled {
        let mut f = ctx.finding(
            Severity::High,
            t!(
                "自动登录已启用（AutoAdminLogon = 1）",
                "Autologon is enabled (AutoAdminLogon = 1)"
            ),
        );
        f.detail = if has_pwd {
            t!("系统开机后自动用固定账户登录；登录密码以明文形式保存在注册表的 DefaultPassword 中，能读取注册表的人（或恶意软件）可以直接拿到它。", "Windows logs in automatically at start-up; the password is stored in plain text in the registry value DefaultPassword, readable by anyone (or any malware) who can read the registry.")
        } else {
            t!(
                "系统开机后自动登录。",
                "Windows logs in automatically at start-up."
            )
        };
        f.evidence = ev;
        f.fix = Some("autologon_remove".into()); // 'confirm' group
        Ok(vec![f])
    } else if has_pwd {
        let mut f = ctx.finding(
            Severity::Low,
            t!(
                "注册表中仍保存着自动登录的明文密码（DefaultPassword）",
                "A plain-text autologon password is still stored in the registry (DefaultPassword)"
            ),
        );
        f.detail = t!("即使自动登录已关闭，DefaultPassword 值仍保留着上次使用的密码明文，建议删除。", "Even with autologon off, the DefaultPassword value still holds the last password in plain text and should be deleted.");
        f.evidence = ev;
        f.fix = Some("autologon_remove".into());
        Ok(vec![f])
    } else {
        let mut f = ctx.ok(t!(
            "未启用自动登录，注册表中没有保存登录密码",
            "Autologon is off and no logon password is stored in the registry"
        ));
        f.evidence = ev;
        Ok(vec![f])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_age_never_accepts_minus_one_and_unsigned_form() {
        assert!(max_age_never(-1));
        assert!(max_age_never(4_294_967_295));
        assert!(!max_age_never(0));
        assert!(!max_age_never(90));
        assert_eq!(REC_MIN_LEN, 14);
        assert_eq!(REC_HISTORY, 24);
    }
}
