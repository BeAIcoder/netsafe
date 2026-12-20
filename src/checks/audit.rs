//! Domain "auditing & logs": audit subcategory policy (compared with the recommended table),
//! event log capacities, command-line / script-block logging and how far back the Security log goes.
use anyhow::Result;

use crate::catalog::audit_policy;
use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::reg::{self, Root};
use crate::sys::{audit as auditapi, evtlog};
use crate::{t, tf};

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "audit_policy",
        Domain::Audit,
        1,
        false,
        || {
            t!(
                "高级审计策略（60 个子类别）",
                "Advanced audit policy (60 subcategories)"
            )
        },
        audit_policy_check,
    );
    add(
        v,
        "log_capacity",
        Domain::Audit,
        1,
        false,
        || {
            t!(
                "安全 / 系统 / PowerShell 日志容量",
                "Security / System / PowerShell log capacity"
            )
        },
        log_capacity,
    );
    add(
        v,
        "ps_logging",
        Domain::Audit,
        1,
        false,
        || {
            t!(
                "脚本块日志与命令行记录",
                "Script-block logging and command-line auditing"
            )
        },
        ps_logging,
    );
    add(
        v,
        "log_coverage",
        Domain::Audit,
        2,
        false,
        || {
            t!(
                "安全日志的回溯范围",
                "How far back the Security log reaches"
            )
        },
        log_coverage,
    );
}

fn audit_policy_check(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let rules = auditapi::query()?;
    let mut mismatches: Vec<String> = Vec::new();
    let mut counted = 0usize;
    let mut both = 0usize;
    let mut succ = 0usize;
    let mut fail = 0usize;
    let mut off = 0usize;
    for r in &rules {
        let guid = match auditapi::guid_from_str(&r.guid) {
            Some(g) => g,
            None => continue,
        };
        let want = match audit_policy::wanted(&guid) {
            Some(w) => w,
            None => continue,
        };
        counted += 1;
        match want {
            audit_policy::MODE_BOTH => both += 1,
            audit_policy::MODE_SUCCESS => succ += 1,
            audit_policy::MODE_FAILURE => fail += 1,
            _ => off += 1,
        }
        if r.mode != want {
            mismatches.push(format!(
                "{}: {} → {}  (guid {})",
                r.name,
                audit_policy::mode_name(r.mode),
                audit_policy::mode_name(want),
                r.guid
            ));
        }
    }
    if counted == 0 {
        return Ok(ctx.skipped(t!(
            "未能读取审计策略。",
            "The audit policy could not be read."
        )));
    }
    if mismatches.is_empty() {
        let mut f = ctx.ok(tf!(
            "审计策略符合推荐配置（{counted} 个子类别：成功+失败 {both} / 仅成功 {succ} / 仅失败 {fail} / 关闭 {off}）",
            "Audit policy matches the recommendation ({counted} subcategories: success+failure {both} / success {succ} / failure {fail} / off {off})",
            counted = counted, both = both, succ = succ, fail = fail, off = off
        ));
        f.evidence = vec![format!(
            "{counted} subcategories checked against the built-in table"
        )];
        Ok(vec![f])
    } else {
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "审计策略与推荐配置不一致：{n} 个子类别",
                "Audit policy differs from the recommendation in {n} subcategories",
                n = mismatches.len()
            ),
        );
        f.detail = t!("推荐表来自一套在真实主机上验证过的配置（系统/登录/共享/计划任务/进程创建/策略与账户变更都记成功+失败，刷屏的过滤平台连接与普通权限使用保持关闭）。缺失关键类别时，暴力破解、账户创建、计划任务等事件不会留下记录。", "The recommended table comes from a configuration validated on a real host (system, logon, share, task, process creation and policy/account changes are audited for success and failure; noisy filter-platform connections and routine privilege use stay off). Without the key categories, brute force, account creation and scheduled-task events leave no record.");
        f.evidence = mismatches.iter().take(18).cloned().collect();
        if mismatches.len() > 18 {
            f.evidence
                .push(format!("... (+{} more)", mismatches.len() - 18));
        }
        f.fix = Some("audit_policy".into());
        Ok(vec![f])
    }
}

const LOGS: &[(&str, &str, u64)] = &[
    (
        "Security",
        r"SYSTEM\CurrentControlSet\Services\EventLog\Security",
        64,
    ),
    (
        "System",
        r"SYSTEM\CurrentControlSet\Services\EventLog\System",
        32,
    ),
    (
        "PowerShell/Operational",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-PowerShell/Operational",
        32,
    ),
];

fn log_capacity(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut ev = Vec::new();
    let mut weak: Vec<String> = Vec::new();
    for (label, key, min_mb) in LOGS {
        let size = reg::get_u32_opt(Root::Lm, key, "MaxSize");
        let mb = size.unwrap_or(0) as u64 / (1024 * 1024);
        ev.push(format!(
            "{label}: MaxSize = {} MB (recommended ≥ {min_mb} MB)",
            if size.is_some() {
                mb.to_string()
            } else {
                "default".into()
            }
        ));
        let too_small = match size {
            Some(v) => (v as u64) < min_mb * 1024 * 1024,
            None => true, // default sizes (15–20 MB) are below the recommendation
        };
        if too_small {
            weak.push(format!(
                "{label}: {} MB",
                if size.is_some() {
                    mb.to_string()
                } else {
                    "default (~20)".into()
                }
            ));
        }
    }
    if weak.is_empty() {
        let mut f = ctx.ok(t!(
            "事件日志容量充足",
            "Event log capacities are sufficient"
        ));
        f.evidence = ev;
        Ok(vec![f])
    } else {
        let mut f = ctx.finding(
            Severity::Low,
            tf!(
                "事件日志容量偏小：{}",
                "Event log capacity is small: {}",
                weak.join(", ")
            ),
        );
        f.detail = t!("默认 20 MB 的日志在事件多时几天就会翻滚覆盖，攻击发生稍早的记录会被冲掉。扩大安全/系统/PowerShell 日志后，回看窗口内的登录失败等事件才能保留。", "Default 20 MB logs roll over within days on a busy machine, wiping records from slightly earlier. Larger Security/System/PowerShell logs keep the events (failed logons etc.) for the whole look-back window.");
        f.evidence = ev;
        f.fix = Some("log_capacity".into());
        Ok(vec![f])
    }
}

fn ps_logging(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let sb = reg::get_u32_opt(
        Root::Lm,
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        "EnableScriptBlockLogging",
    );
    let cmdline = reg::get_u32_opt(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
        "ProcessCreationIncludeCmdLine_Enabled",
    );
    let ev = vec![
        format!("EnableScriptBlockLogging = {sb:?} (policy, default absent)"),
        format!("ProcessCreationIncludeCmdLine_Enabled = {cmdline:?} (default absent)"),
    ];
    if sb == Some(1) && cmdline == Some(1) {
        let mut f = ctx.ok(t!(
            "已开启 PowerShell 脚本块日志和 4688 命令行记录",
            "PowerShell script-block logging and 4688 command-line auditing are on"
        ));
        f.evidence = ev;
        return Ok(vec![f]);
    }
    let mut f = ctx.finding(
        Severity::Low,
        t!(
            "未开启 PowerShell 脚本块日志或命令行记录",
            "PowerShell script-block logging or command-line auditing is off"
        ),
    );
    f.detail = t!("脚本块日志会把混淆的 PowerShell 脚本内容写进日志，4688 命令行记录让进程创建事件带有完整命令行；两者是事后发现“无文件”攻击的关键。", "Script-block logging writes de-obfuscated PowerShell content to the log, and 4688 command-line auditing attaches full command lines to process creation; both are key to finding file-less attacks after the fact.");
    f.evidence = ev;
    f.fix = Some("ps_logging".into());
    Ok(vec![f])
}

fn log_coverage(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let oldest = evtlog::oldest_event_time("Security").ok().flatten();
    let count = evtlog::record_count("Security").unwrap_or(0);
    match oldest {
        Some(t) => {
            let days = chrono::DateTime::parse_from_rfc3339(&t)
                .ok()
                .map(|d| (chrono::Utc::now() - d.with_timezone(&chrono::Utc)).num_days())
                .unwrap_or(-1);
            let mut f = if count == 0 {
                ctx.finding(
                    Severity::Info,
                    t!(
                        "安全日志目前没有记录",
                        "The Security log has no records yet"
                    ),
                )
            } else if days >= 0 && days < ctx.days as i64 {
                ctx.finding(Severity::Info, tf!("安全日志只覆盖最近 {days} 天（记录 {count} 条，回看窗口为 {want} 天）", "The Security log only reaches back {days} days ({count} records; the window is {want} days)", want = ctx.days))
            } else {
                ctx.ok(tf!(
                    "安全日志覆盖最近 {days} 天（记录 {count} 条）",
                    "The Security log reaches back {days} days ({count} records)"
                ))
            };
            f.evidence = vec![format!(
                "oldest event: {t} | records: {count} | look-back window: {} days",
                ctx.days
            )];
            Ok(vec![f])
        }
        None => {
            let mut f = ctx.finding(
                Severity::Info,
                t!(
                    "无法读取安全日志的最早记录时间",
                    "The oldest Security log record could not be read"
                ),
            );
            f.evidence = vec![format!("records: {count}")];
            Ok(vec![f])
        }
    }
}
