//! Domain "patches & updates": is the Windows release still serviced, is Windows Update paused or
//! blocked, how old is the newest installed update, is a reboot pending, are updates missing.
use std::time::Duration;

use anyhow::Result;

use crate::catalog::os_release::{release, support_end};
use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::reg::{self, Root};
use crate::sys::wmi::RowExt;
use crate::sys::{scm, sysinfo, wua};
use crate::{t, tf};

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "os_support",
        Domain::Patches,
        1,
        false,
        || {
            t!(
                "系统版本是否仍在安全更新期",
                "Windows release still serviced"
            )
        },
        os_support,
    );
    add(
        v,
        "update_policy",
        Domain::Patches,
        1,
        false,
        || {
            t!(
                "Windows 更新是否被暂停或禁用",
                "Is Windows Update paused or blocked"
            )
        },
        update_policy,
    );
    add(
        v,
        "recent_update",
        Domain::Patches,
        1,
        false,
        || {
            t!(
                "最近一次成功安装更新的时间",
                "Date of the last successful update"
            )
        },
        recent_update,
    );
    add(
        v,
        "pending_reboot",
        Domain::Patches,
        1,
        false,
        || t!("是否有更新等待重启", "Is a reboot pending for updates"),
        pending_reboot,
    );
    add(
        v,
        "missing_updates",
        Domain::Patches,
        8,
        true,
        || {
            t!(
                "联机检查缺失的 Windows 更新",
                "Online check for missing Windows updates"
            )
        },
        missing_updates,
    );
}

fn os_support(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let os = sysinfo::os_info();
    let today = chrono::Local::now().date_naive();
    let rel = release(os.build);
    let (end, how, assumed) = match rel {
        Some(r) => support_end(r, &os.edition_id, &os.product_name),
        None => (None, "", false),
    };

    let mut info = ctx.finding(Severity::Info, t!("系统版本信息", "Windows version"));
    let mut ev = vec![
        format!(
            "{}: {}{}",
            t!("版本", "Edition"),
            os.product_name,
            if os.display_version.is_empty() {
                String::new()
            } else {
                format!(" ({})", os.display_version)
            }
        ),
        format!("{}: {}", t!("内部版本", "Build"), os.full_build),
        format!(
            "{}: {}",
            t!("安装日期", "Installed"),
            if os.install_date.is_empty() {
                "-".to_string()
            } else {
                os.install_date.clone()
            }
        ),
        format!(
            "{}: {}",
            t!("支持截止", "Serviced until"),
            end.map(|d| d.format("%Y-%m-%d").to_string())
                .unwrap_or_else(|| "-".into())
        ),
    ];
    if !how.is_empty() {
        ev.push(how.to_string());
    }
    info.evidence = ev;

    match (end, rel) {
        (Some(d), _) if today > d => {
            let mut f = ctx.finding(
                Severity::Critical,
                t!(
                    "系统版本已停止安全更新",
                    "Windows release is out of support"
                ),
            );
            f.detail = tf!(
                "当前系统（{} {}）已超过微软停止安全更新的日期 {}，此后发现的漏洞不会再有官方补丁。",
                "This Windows release ({} {}) passed its end of support on {}; vulnerabilities found since then no longer get official patches.",
                os.display_version, os.full_build, d.format("%Y-%m-%d")
            );
            f.evidence = info.evidence.clone();
            f.advice = t!(
                "升级到仍在支持期的 Windows 版本（设置 → Windows 更新，或使用安装助手 / 全新安装）。",
                "Upgrade to a Windows release that is still serviced (Settings -> Windows Update, Installation Assistant or a clean install)."
            );
            f.manual = vec![t!(
                "升级前备份文件与 BitLocker 恢复密钥",
                "Back up files and BitLocker recovery keys before upgrading"
            )];
            Ok(vec![f])
        }
        (Some(d), _) if (d - today).num_days() <= 90 => {
            let mut f = ctx.finding(
                Severity::Low,
                t!(
                    "系统版本即将停止安全更新",
                    "Windows release is close to end of support"
                ),
            );
            f.detail = tf!(
                "当前系统版本将在 {} 停止安全更新（剩 {} 天）。",
                "This Windows release stops receiving security updates on {} ({} days left).",
                d.format("%Y-%m-%d"),
                (d - today).num_days()
            );
            f.evidence = info.evidence.clone();
            f.advice = t!(
                "计划升级到更新的版本。",
                "Plan the upgrade to a newer release."
            );
            Ok(vec![f])
        }
        (Some(_), _) => {
            let mut f = ctx.finding(
                Severity::Ok,
                t!("系统版本在安全更新期内", "Windows release is serviced"),
            );
            if assumed {
                f.title = t!(
                    "系统版本按长期服务版周期推算仍在支持期",
                    "Windows release assumed serviced (LTSC life cycle)"
                );
            }
            f.evidence = info.evidence.clone();
            Ok(vec![f])
        }
        (None, Some(_)) => {
            info.title = t!(
                "系统版本信息（服务器版不按此表判定）",
                "Windows version (Server editions are not rated)"
            );
            Ok(vec![info])
        }
        (None, None) => {
            let mut f = ctx.finding(
                Severity::Info,
                t!("无法识别的系统内部版本", "Unknown Windows build"),
            );
            f.detail = tf!(
                "内部版本 {} 不在工具的版本表内（可能是很新的版本或测试版本），无法判断支持周期。",
                "Build {} is not in the tool's release table (a very new or a preview build); support status cannot be determined.",
                os.build
            );
            f.evidence = info.evidence.clone();
            Ok(vec![f])
        }
    }
}

fn update_policy(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut issues: Vec<String> = Vec::new();
    let ux = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
    for name in [
        "PauseUpdatesExpiryTime",
        "PauseUpdatesStartTime",
        "PauseFeatureUpdatesStartTime",
        "PauseFeatureUpdatesEndTime",
        "PauseQualityUpdatesStartTime",
        "PauseQualityUpdatesEndTime",
        "FlightSettingsMaxPauseDays",
    ] {
        if let Some(v) = reg::get_string_opt(Root::Lm, ux, name)
            .or_else(|| reg::get_u32_opt(Root::Lm, ux, name).map(|n| n.to_string()))
        {
            if !v.trim().is_empty() && v.trim() != "0" {
                issues.push(format!("{ux}\\{name} = {v}"));
            }
        }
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
            if let Some(v) = reg::get_u32_opt(Root::Lm, path, n) {
                if v != 0 {
                    issues.push(format!("{path}\\{n} = {v}"));
                }
            }
        }
    }
    let wu = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    let au = format!(r"{wu}\AU");
    let mut notes: Vec<String> = Vec::new();
    for (path, n) in [
        (&wu.to_string(), "DisableWindowsUpdateAccess"),
        (
            &wu.to_string(),
            "DoNotConnectToWindowsUpdateInternetLocations",
        ),
        (&au, "NoAutoUpdate"),
    ] {
        if let Some(v) = reg::get_u32_opt(Root::Lm, path, n) {
            if v != 0 {
                issues.push(format!("{path}\\{n} = {v}"));
            }
        }
    }
    if let Some(v) = reg::get_u32_opt(Root::Lm, &au, "UseWUServer") {
        if v == 1 {
            notes.push(format!(
                "UseWUServer = 1 (WSUS: {})",
                reg::get_string_opt(Root::Lm, wu, "WUServer").unwrap_or_default()
            ));
        }
    }
    // services: wuauserv should be manual, UsoSvc automatic
    if let Ok(s) = scm::query("wuauserv") {
        if s.start == scm::DISABLED {
            issues.push("service wuauserv: Disabled".into());
        }
    }
    if let Ok(s) = scm::query("UsoSvc") {
        if s.start == scm::DISABLED {
            issues.push("service UsoSvc: Disabled".into());
        }
    }

    let mut out = Vec::new();
    if issues.is_empty() {
        let mut f = ctx.ok(t!(
            "Windows 更新未被暂停或禁用",
            "Windows Update is neither paused nor blocked"
        ));
        f.evidence = notes;
        out.push(f);
    } else {
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "Windows 更新被暂停或禁用（{n} 处）",
                "Windows Update is paused or blocked ({n} places)",
                n = issues.len()
            ),
        );
        f.detail = t!("暂停更新到期后系统不会自动装补丁；被改坏的更新服务/策略会让漏洞长期存在。", "While updates are paused Windows does not install patches; broken update services or policies leave vulnerabilities open.");
        f.evidence = issues;
        f.evidence.extend(notes);
        f.fix = Some("updates_unpause".into());
        out.push(f);
    }
    Ok(out)
}

fn parse_dt(s: &str) -> Option<chrono::NaiveDateTime> {
    for f in [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d",
        "%m/%d/%Y",
        "%Y/%m/%d",
    ] {
        if let Ok(d) = chrono::NaiveDateTime::parse_from_str(s, f) {
            return Some(d);
        }
        if let Ok(d) = chrono::NaiveDate::parse_from_str(s, f) {
            return d.and_hms_opt(0, 0, 0);
        }
    }
    None
}

fn recent_update(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let today = chrono::Local::now().date_naive();
    // Windows Update's own "last successful install" record (UTC)
    let last_wu = reg::get_string_opt(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install",
        "LastSuccessTime",
    )
    .and_then(|s| chrono::NaiveDateTime::parse_from_str(s.trim(), "%Y-%m-%d %H:%M:%S").ok())
    .map(|utc| (utc + chrono::Duration::hours(8)).date()); // display only; approximate local date
                                                           // hotfix list
    let w = ctx.wmi()?;
    let rows = w.query_lossy(
        "SELECT HotFixID, InstalledOn, Description, Caption FROM Win32_QuickFixEngineering",
    );
    let mut fixes: Vec<(String, Option<chrono::NaiveDate>)> = Vec::new();
    for r in &rows {
        let id = r.s("HotFixID").unwrap_or_default();
        let on = r
            .s("InstalledOn")
            .and_then(|s| parse_dt(&s))
            .map(|d| d.date());
        fixes.push((id, on));
    }
    // WMI sometimes returns dates as DMTF strings on newer builds
    if fixes.iter().all(|(_, d)| d.is_none()) {
        for r in &rows {
            if let Some(v) = r.get_val("InstalledOn") {
                if let Some(d) = v.dt() {
                    let id = r.s("HotFixID").unwrap_or_default();
                    if let Some(slot) = fixes.iter_mut().find(|(x, _)| *x == id) {
                        slot.1 = Some(d.date());
                    }
                }
            }
        }
    }
    let newest = fixes.iter().filter_map(|(_, d)| *d).chain(last_wu).max();
    let mut ev: Vec<String> = fixes
        .iter()
        .filter(|(_, d)| d.is_some())
        .map(|(id, d)| format!("{id}: {}", d.unwrap().format("%Y-%m-%d")))
        .collect();
    ev.sort();
    if let Some(d) = last_wu {
        ev.push(format!(
            "Windows Update LastSuccessTime: {}",
            d.format("%Y-%m-%d")
        ));
    }
    if let Some(d) = newest {
        let age = (today - d).num_days();
        ev.push(format!(
            "newest = {} ({age} days ago)",
            d.format("%Y-%m-%d")
        ));
        let mut f = if age > 60 {
            ctx.finding(
                Severity::Medium,
                tf!(
                    "已经 {age} 天没有成功安装系统更新",
                    "No successful update install for {age} days"
                ),
            )
        } else if age > 35 {
            ctx.finding(
                Severity::Low,
                tf!(
                    "已经 {age} 天没有成功安装系统更新",
                    "No successful update install for {age} days"
                ),
            )
        } else {
            ctx.ok(tf!(
                "最近一次成功安装更新：{}（{age} 天前）",
                "Last successful update install: {} ({age} days ago)",
                d.format("%Y-%m-%d")
            ))
        };
        f.evidence = ev;
        if f.severity != Severity::Ok {
            f.detail = t!("距上一次成功安装更新已超过一个月。补丁节奏通常是每月一次；长期不更新会积累已公开的漏洞。", "It has been over a month since the last successful update. Patches ship monthly; skipping them accumulates publicly known vulnerabilities.");
            f.fix = Some("updates_unpause".into());
        }
        Ok(vec![f])
    } else {
        let mut f = ctx.finding(
            Severity::Info,
            t!(
                "无法确定最近一次安装更新的时间",
                "The date of the last update could not be determined"
            ),
        );
        f.evidence = ev;
        Ok(vec![f])
    }
}

fn pending_reboot(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let wu = reg::key_exists(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    );
    let cbs = reg::key_exists(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    ) || reg::key_exists(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending",
    );
    let rename = reg::get_multi_sz_opt(
        Root::Lm,
        r"SYSTEM\CurrentControlSet\Control\Session Manager",
        "PendingFileRenameOperations",
    )
    .map(|v| !v.is_empty())
    .unwrap_or(false);
    let mut ev = vec![format!("WU RebootRequired = {wu}, CBS RebootPending = {cbs}, PendingFileRenameOperations = {rename}")];
    if wu || cbs {
        let mut f = ctx.finding(
            Severity::Medium,
            t!(
                "有更新已安装，等待重启后生效",
                "Updates are installed and waiting for a reboot"
            ),
        );
        f.detail = t!("部分更新（含驱动和服务组件）只有在重启后才真正生效；在重启之前相关漏洞仍然存在。", "Some updates (drivers, services) only take effect after a restart; until then the old components are still loaded.");
        if rename {
            ev.push("PendingFileRenameOperations is set as well".into());
        }
        f.evidence = ev;
        f.manual = vec![t!(
            "保存工作后重启电脑。",
            "Save your work and restart the PC."
        )];
        Ok(vec![f])
    } else if rename {
        let mut f = ctx.ok(t!(
            "没有必须重启才能生效的更新（仅有普通的待处理文件改名）",
            "No update is waiting for a reboot (only ordinary pending file renames)"
        ));
        f.evidence = ev;
        Ok(vec![f])
    } else {
        let mut f = ctx.ok(t!("没有等待重启的更新", "No pending reboot for updates"));
        f.evidence = ev;
        Ok(vec![f])
    }
}

fn missing_updates(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        crate::sys::com::init_thread();
        let r = wua::search_missing().map(|f| f.items);
        let _ = tx.send(r);
    });
    let items = match rx.recv_timeout(Duration::from_secs(300)) {
        Ok(Ok(items)) => items,
        Ok(Err(e)) => {
            tracing::warn!("Windows Update search failed: {e:#}");
            let mut f = ctx.finding(
                Severity::Skipped,
                t!(
                    "Windows Update 搜索失败（可能离线或被策略禁用）",
                    "Windows Update search failed (offline or blocked by policy)"
                ),
            );
            f.detail = format!("{e:#}");
            return Ok(vec![f]);
        }
        Err(_) => {
            return Ok(ctx.skipped(t!("Windows Update 搜索超时（300 秒）。可稍后重试或运行 Windows 设置中的更新。", "The Windows Update search timed out after 300 seconds. Try again later or use Windows Update in Settings.")));
        }
    };
    if items.is_empty() {
        let mut f = ctx.ok(t!(
            "Windows Update 没有发现缺失的软件更新",
            "Windows Update reports no missing software updates"
        ));
        f.evidence =
            vec!["search: IsInstalled=0 and IsHidden=0 and Type='Software' -> 0 updates".into()];
        return Ok(vec![f]);
    }
    let mut f = ctx.finding(
        Severity::Medium,
        tf!(
            "有 {n} 个可用更新尚未安装",
            "{n} available updates are not installed",
            n = items.len()
        ),
    );
    f.detail = t!(
        "Windows Update 在线搜索发现缺失的更新；其中可能包含安全补丁。",
        "The online Windows Update search found missing updates, which may include security fixes."
    );
    f.evidence = items
        .iter()
        .take(20)
        .map(|u| {
            let sev = if u.severity.is_empty() {
                "-"
            } else {
                u.severity.as_str()
            };
            format!(
                "{} | {sev} | {}",
                if u.kb.is_empty() {
                    "no KB"
                } else {
                    u.kb.as_str()
                },
                u.title
            )
        })
        .collect();
    f.fix = Some("updates_install".into());
    Ok(vec![f])
}
