//! Domain "security events": failed and successful logons, account/group/policy changes, new
//! services and cleared logs inside the look-back window. All fields are read from the event XML,
//! so the checks do not depend on the Windows display language.
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::Result;

use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::evtlog;
use crate::sys::reg::{self, Root};
use crate::sys::scm;
use crate::{t, tf};

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "failed_logons",
        Domain::Events,
        4,
        false,
        || {
            t!(
                "登录失败与暴力破解尝试",
                "Failed logons and brute-force attempts"
            )
        },
        failed_logons,
    );
    add(
        v,
        "remote_logons",
        Domain::Events,
        3,
        false,
        || t!("远程登录成功记录", "Successful remote logons"),
        remote_logons,
    );
    add(
        v,
        "account_changes",
        Domain::Events,
        2,
        false,
        || {
            t!(
                "账户/组/策略变更与新服务事件",
                "Account, group, policy change and service install events"
            )
        },
        account_changes,
    );
    add(
        v,
        "sysmon_status",
        Domain::Events,
        1,
        false,
        || t!("Sysmon 遥测部署状态", "Sysmon telemetry deployment status"),
        sysmon_status,
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IpClass {
    Local,
    Private,
    External,
}

/// Classifies an `IpAddress` field of a logon event (may carry an `::ffff:` mapped prefix).
pub(crate) fn classify_ip(raw: &str) -> IpClass {
    let t = raw
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let lower = t.to_ascii_lowercase();
    let v4_mapped = lower
        .strip_prefix("::ffff:")
        .map(|s| s.to_string())
        .unwrap_or(t);
    if v4_mapped.is_empty() || v4_mapped == "-" || v4_mapped == "localhost" {
        return IpClass::Local;
    }
    if let Ok(v4) = v4_mapped.parse::<Ipv4Addr>() {
        let o = v4.octets();
        if v4.is_loopback() || v4.is_private() || v4.is_link_local() || o[0] == 0 {
            return IpClass::Private;
        }
        if o[0] == 100 && (64..=127).contains(&o[1]) {
            return IpClass::Private; // CGNAT range used by Tailscale & co.
        }
        return IpClass::External;
    }
    if let Ok(v6) = v4_mapped.parse::<Ipv6Addr>() {
        if v6.is_loopback() || v6.is_unspecified() {
            return IpClass::Local;
        }
        let seg = v6.segments();
        if (seg[0] & 0xfe00) == 0xfc00
            || (seg[0] & 0xffc0) == 0xfe80
            || (seg[0] == 0x2001 && seg[1] == 0)
        {
            return IpClass::Private;
        }
        return IpClass::External;
    }
    IpClass::Private // a NetBIOS name / workstation name, not an IP
}

fn display_ip(raw: &str) -> String {
    let t = raw.trim();
    t.strip_prefix("::ffff:").unwrap_or(t).to_string()
}

fn window_ms(days: u32) -> i64 {
    days.max(1) as i64 * 24 * 3600 * 1000
}

fn xpath_system(conditions: &str, days: u32) -> String {
    format!(
        "*[System[({conditions}) and TimeCreated[timediff(@SystemTime) <= {}]]]",
        window_ms(days)
    )
}

fn failed_logons(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let xp = xpath_system("EventID=4625", ctx.days);
    let events = evtlog::query("Security", &xp, 6000)?;
    struct Agg {
        count: usize,
        users: BTreeSet<String>,
        types: BTreeSet<String>,
        class: IpClass,
    }
    let mut agg: BTreeMap<String, Agg> = BTreeMap::new();
    for e in &events {
        let ip_raw = e.data("IpAddress").unwrap_or_default();
        let class = classify_ip(&ip_raw);
        let key = if class == IpClass::Local {
            "(local)".to_string()
        } else {
            display_ip(&ip_raw)
        };
        let a = agg.entry(key).or_insert(Agg {
            count: 0,
            users: BTreeSet::new(),
            types: BTreeSet::new(),
            class,
        });
        a.count += 1;
        let u = e.data("TargetUserName").unwrap_or_default();
        if !u.is_empty() && a.users.len() < 8 {
            a.users.insert(u);
        }
        let lt = e.data("LogonType").unwrap_or_default();
        if !lt.is_empty() {
            a.types.insert(lt);
        }
    }
    let total: usize = agg.values().map(|a| a.count).sum();
    let local = agg.get("(local)").map(|a| a.count).unwrap_or(0);
    let mut out = Vec::new();
    let line = |ip: &str, a: &Agg| -> String {
        let users: Vec<&String> = a.users.iter().take(4).collect();
        format!(
            "{ip}: {} failures | logon types {:?} | users: {}{}",
            a.count,
            a.types,
            users
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            if a.users.len() > 4 { ", …" } else { "" }
        )
    };
    let ext_big: Vec<(&String, &Agg)> = agg
        .iter()
        .filter(|(_, a)| a.class == IpClass::External)
        .filter(|(_, a)| a.count >= 20)
        .collect();
    let ext_small: Vec<(&String, &Agg)> = agg
        .iter()
        .filter(|(_, a)| a.class == IpClass::External)
        .filter(|(_, a)| a.count < 20)
        .collect();
    let priv_big: Vec<(&String, &Agg)> = agg
        .iter()
        .filter(|(_, a)| a.class == IpClass::Private)
        .filter(|(_, a)| a.count >= 20)
        .collect();

    if !ext_big.is_empty() {
        let mut f = ctx.finding(
            Severity::High,
            tf!(
                "{n} 个外部 IP 反复登录失败（疑似暴力破解）",
                "{n} external IPs repeatedly failed to log on (brute force suspected)",
                n = ext_big.len()
            ),
        );
        f.detail = t!("同一个外部地址在回看期内失败 20 次以上，通常是自动化的口令猜测（爆破 RDP/SMB/远程登录）。请确认远程桌面/共享/远程管理已关闭；如必须开放，请限制来源并启用账户锁定。", "One external address failed 20+ times within the window, typically automated password guessing against RDP/SMB/logon. Confirm Remote Desktop, shares and remote management are off; if they must stay open, restrict sources and enable account lockout.");
        f.evidence = ext_big.iter().take(15).map(|(ip, a)| line(ip, a)).collect();
        f.advice = t!("检查路由器是否把 3389/445/其他管理端口转发到公网；不需要的关闭并对该 IP 限流。", "Check whether the router forwards 3389/445 or other management ports to the internet; close what is not needed and block the IP.");
        out.push(f);
    }
    if !ext_small.is_empty() {
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "来自外部 IP 的登录失败：{n} 个地址",
                "Failed logons from external IPs: {n} addresses",
                n = ext_small.len()
            ),
        );
        f.detail = t!("有外部地址尝试登录本机。次数不多也可能只是零星扫描；同样需要确认没有把远程入口暴露到公网。", "External addresses tried to log on. A few attempts may just be random scans; still confirm no remote entry point is exposed to the internet.");
        f.evidence = ext_small
            .iter()
            .take(15)
            .map(|(ip, a)| line(ip, a))
            .collect();
        out.push(f);
    }
    if !priv_big.is_empty() {
        let mut f = ctx.finding(
            Severity::Low,
            tf!(
                "局域网地址多次登录失败：{n} 个",
                "LAN addresses with many failed logons: {n}",
                n = priv_big.len()
            ),
        );
        f.detail = t!("同一局域网内的设备对账户反复尝试口令，可能是别人的脚本/病毒，也可能是你自己另一个设备的旧凭据。", "A device on the LAN tried passwords repeatedly: another machine's script/virus, or stale credentials from one of your own devices.");
        f.evidence = priv_big
            .iter()
            .take(10)
            .map(|(ip, a)| line(ip, a))
            .collect();
        out.push(f);
    }
    if out.is_empty() {
        let mut f = if total == 0 {
            ctx.ok(tf!(
                "回看 {d} 天内没有登录失败记录（4625）",
                "No failed logon events (4625) in the last {d} days",
                d = ctx.days
            ))
        } else {
            ctx.ok(tf!("回看 {d} 天内 {total} 次登录失败均来自本机（{local} 次）或少量局域网尝试，未见爆破", "{total} failed logons in the last {d} days are local ({local}) or isolated LAN attempts; no brute force seen", d = ctx.days, total = total, local = local))
        };
        f.evidence = agg
            .iter()
            .filter(|(_, a)| a.class == IpClass::Private)
            .take(8)
            .map(|(ip, a)| line(ip, a))
            .collect();
        out.push(f);
    }
    Ok(out)
}

fn remote_logons(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let xp = xpath_system("EventID=4624", ctx.days);
    let events = evtlog::query("Security", &xp, 4000)?;
    let mut ext: Vec<String> = Vec::new();
    let mut rdp_priv: BTreeSet<String> = BTreeSet::new();
    let mut net_priv: BTreeSet<String> = BTreeSet::new();
    for e in &events {
        let lt = e.data("LogonType").unwrap_or_default();
        if lt != "10" && lt != "3" {
            continue;
        }
        let ip_raw = e.data("IpAddress").unwrap_or_default();
        let user = e.data("TargetUserName").unwrap_or_default();
        let class = classify_ip(&ip_raw);
        let ip = display_ip(&ip_raw);
        match class {
            IpClass::External => {
                let when = e
                    .time_local()
                    .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or_default();
                ext.push(format!(
                    "{when} | {} | user {} | {}",
                    if lt == "10" {
                        "RDP (type 10)"
                    } else {
                        "network (type 3)"
                    },
                    user,
                    ip
                ));
            }
            IpClass::Private => {
                if lt == "10" {
                    rdp_priv.insert(ip);
                } else {
                    net_priv.insert(ip);
                }
            }
            IpClass::Local => {}
        }
    }
    if !ext.is_empty() {
        let mut f = ctx.finding(
            Severity::High,
            tf!(
                "来自公网 IP 的远程登录成功 {n} 次",
                "{n} successful remote logons from public IP addresses",
                n = ext.len()
            ),
        );
        f.detail = t!("有公网地址成功登录了这台电脑（网络登录或远程桌面）。如果不是你通过 VPN/端口映射做的，说明口令已泄露或存在未授权的远程入口，应立即修改密码并关闭远程入口。", "Public addresses successfully logged on to this PC (network or RDP). If this was not you via VPN/port forwarding, credentials leaked or an unauthorised remote entry exists: change passwords and close remote entry points now.");
        f.evidence = ext.iter().take(15).cloned().collect();
        return Ok(vec![f]);
    }
    let mut f = ctx.ok(tf!(
        "回看 {d} 天内没有来自公网 IP 的远程登录成功记录",
        "No successful remote logons from public IPs in the last {d} days",
        d = ctx.days
    ));
    if !rdp_priv.is_empty() {
        f.evidence
            .push(format!("RDP (type 10) from LAN: {:?}", rdp_priv));
    }
    if !net_priv.is_empty() {
        f.evidence
            .push(format!("network (type 3) from LAN: {:?}", net_priv));
    }
    if f.evidence.is_empty() {
        f.evidence
            .push("no remote logon events in the window".into());
    }
    Ok(vec![f])
}

fn account_changes(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let ids = "EventID=4720 or EventID=4722 or EventID=4724 or EventID=4725 or EventID=4726 or EventID=4728 or EventID=4732 or EventID=4756 or EventID=4740 or EventID=4781 or EventID=4729 or EventID=4738 or EventID=4719 or EventID=4717 or EventID=4718 or EventID=1102";
    let xp = xpath_system(ids, ctx.days);
    let events = evtlog::query("Security", &xp, 500)?;
    let label = |id: u32| -> &'static str {
        match id {
            4720 => "user account created",
            4722 => "user account enabled",
            4724 => "password reset attempted",
            4725 => "user account disabled",
            4726 => "user account deleted",
            4728 => "member added to global group",
            4732 => "member added to local group",
            4756 => "member added to universal group",
            4740 => "user account locked out",
            4781 => "user account renamed",
            4729 => "member removed from global group",
            4738 => "user account changed",
            4719 => "audit policy changed",
            4717 => "system audit policy changed",
            4718 => "per-user audit policy changed",
            1102 => "audit log cleared",
            _ => "account event",
        }
    };
    let mut serious: Vec<String> = Vec::new();
    let mut routine = 0usize;
    let mut hist: BTreeMap<u32, usize> = BTreeMap::new();
    for e in &events {
        let target = e
            .data("TargetUserName")
            .or_else(|| e.data("MemberName"))
            .or_else(|| e.first_data())
            .unwrap_or_default();
        let member = e.data("MemberName").unwrap_or_default();
        let who = e.data("SubjectUserName").unwrap_or_default();
        let when = e
            .time_local()
            .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_default();
        let line = format!(
            "{when} | #{} {} | target: {} | by: {}",
            e.id,
            label(e.id),
            target,
            who
        );
        let is_serious = matches!(
            e.id,
            4720 | 4722 | 4724 | 4726 | 4728 | 4732 | 4756 | 4719 | 4717 | 4718 | 1102 | 4781
        );
        if is_serious {
            *hist.entry(e.id).or_insert(0) += 1;
            serious.push(if !member.is_empty() && target != member {
                format!("{line} | member: {member}")
            } else {
                line
            });
        } else {
            routine += 1;
        }
    }
    let mut out = Vec::new();
    if !serious.is_empty() {
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "回看 {d} 天内有 {n} 条账户/组/审计策略变更事件",
                "{n} account, group or audit-policy change events in the last {d} days",
                d = ctx.days,
                n = serious.len()
            ),
        );
        f.detail = t!("包括创建/启用账户、改密码、加入管理员组、修改审计策略、清空审计日志等。多数可能是你自己或安装程序做的；若有不认识的目标账户或操作者，请立即排查。", "This covers account creation/enabling, password resets, group additions, audit policy changes and log clearing. Most may be you or installers; any target or actor you do not recognise needs immediate investigation.");
        let mut ev: Vec<String> = vec![format!(
            "counts by event: {}",
            hist.iter()
                .map(|(id, n)| format!("#{id} {}×{n}", label(*id)))
                .collect::<Vec<_>>()
                .join(", ")
        )];
        ev.extend(
            serious
                .iter()
                .filter(|l| !l.contains("#4719") && !l.contains("#4717"))
                .take(18)
                .cloned(),
        );
        if serious.len() > 18 {
            ev.push(format!(
                "... (+{} more, mostly audit policy changes)",
                serious.len() - 18
            ));
        }
        f.evidence = ev;
        f.advice = t!("在“事件查看器 → Windows 日志 → 安全”里按事件 ID 查看详情；特别关注 4720（新建账户）、4732/4728（加入组）、1102（清空日志）。", "In Event Viewer -> Windows Logs -> Security filter by these IDs; pay attention to 4720 (new account), 4732/4728 (group membership) and 1102 (log cleared).");
        out.push(f);
    }
    // service installs (System log)
    let xp7045 = xpath_system("EventID=7045", ctx.days);
    let svc = evtlog::query("System", &xp7045, 200)?;
    if !svc.is_empty() {
        let mut lines: Vec<String> = Vec::new();
        for e in &svc {
            let name = e.data("ServiceName").unwrap_or_default();
            let img = e.data("ImagePath").unwrap_or_default();
            let acct = e.data("AccountName").unwrap_or_default();
            let when = e
                .time_local()
                .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_default();
            lines.push(format!("{when} | {name} | {img} | {acct}"));
        }
        let mut f = ctx.finding(
            Severity::Info,
            tf!(
                "回看 {d} 天内安装了 {n} 个新服务（事件 7045）",
                "{n} new services were installed in the last {d} days (event 7045)",
                d = ctx.days,
                n = svc.len()
            ),
        );
        f.detail = t!("安装驱动/软件时常见；请确认每个服务的名称和路径都是你认识的。", "Common when installing drivers or software; confirm you recognise every service name and path.");
        f.evidence = lines.into_iter().take(15).collect();
        out.push(f);
    }
    // log cleared (System 104)
    let xp104 = xpath_system("EventID=104", ctx.days);
    let clr = evtlog::query("System", &xp104, 50)?;
    if !clr.is_empty() {
        let mut lines: Vec<String> = Vec::new();
        for e in &clr {
            let when = e
                .time_local()
                .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_default();
            lines.push(format!(
                "{when} | log cleared: {} | by {}",
                e.first_data().unwrap_or_default(),
                e.data("SubjectUserName").unwrap_or_default()
            ));
        }
        let mut f = ctx.finding(
            Severity::High,
            t!(
                "有事件日志被清空的记录（事件 104）",
                "Event log clearing was recorded (event 104)"
            ),
        );
        f.detail = t!("清空日志会抹掉攻击痕迹；正常运维几乎不会这么做。若不是你在 事件查看器 中手动清除的，请高度怀疑已被入侵。", "Clearing a log erases traces; normal operation practically never does this. If you did not clear it by hand in Event Viewer, treat the machine as compromised.");
        f.evidence = lines;
        out.push(f);
    }
    if out.is_empty() {
        let mut f = ctx.ok(tf!("回看 {d} 天内没有账户/组/审计策略变更，也没有服务安装或日志清空（期间 {routine} 条锁定/常规账户事件）", "No account, group or audit-policy changes, service installs or log clearing in the last {d} days ({routine} lockout/routine account events)", d = ctx.days));
        if routine > 0 {
            f.evidence.push(format!(
                "routine events (lockout/disabled/changed): {routine}"
            ));
        }
        out.push(f);
    }
    Ok(out)
}

/// Sysmon deployment status (optional endpoint telemetry). Read-only.
fn sysmon_status(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let names = ["Sysmon64", "Sysmon", "SysmonDrv"];
    let svcs: Vec<(&str, Option<scm::ServiceInfo>)> =
        names.iter().map(|n| (*n, scm::query(n).ok())).collect();
    let channel_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Sysmon/Operational";
    let channel = reg::key_exists(Root::Lm, channel_key);
    let channel_enabled = reg::get_u32_opt(Root::Lm, channel_key, "Enabled");
    let win = crate::sys::sysinfo::windows_dir();
    let exe = [format!(r"{win}\Sysmon64.exe"), format!(r"{win}\Sysmon.exe")]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file());
    let svc_lines: Vec<String> = svcs
        .iter()
        .filter_map(|(n, s)| {
            s.as_ref().map(|s| {
                format!(
                    "service {n}: start={} running={}",
                    scm::start_name(s.start),
                    s.running()
                )
            })
        })
        .collect();
    let running = svcs
        .iter()
        .filter(|(n, _)| *n != "SysmonDrv")
        .filter_map(|(_, s)| s.as_ref())
        .any(|s| s.running());
    let installed = svcs.iter().any(|(_, s)| s.is_some()) || exe.is_some();

    if installed && running {
        let mut f = ctx.ok(t!("Sysmon 已安装并运行", "Sysmon is installed and running"));
        let mut ev = svc_lines;
        ev.push(format!(
            "Sysmon channel key: exists={channel}, Enabled={channel_enabled:?} | exe: {}",
            exe.as_deref().unwrap_or("-")
        ));
        f.evidence = ev;
        return Ok(vec![f]);
    }
    if installed {
        let mut f = ctx.finding(
            Severity::Low,
            t!(
                "Sysmon 已安装但服务未运行",
                "Sysmon is installed but its service is not running"
            ),
        );
        f.detail = t!(
            "Sysmon 服务停止时不会记录进程创建、网络连接、驱动加载等遥测事件。请检查服务启动类型与配置，或重新安装/启动 Sysmon。",
            "While the Sysmon service is stopped it records no process creation, network or driver-load telemetry. Check its start type/configuration or start/reinstall Sysmon."
        );
        let mut ev = svc_lines;
        ev.push(format!(
            "channel key exists={channel} | exe: {}",
            exe.as_deref().unwrap_or("-")
        ));
        f.evidence = ev;
        f.advice = t!(
            "以管理员运行 `sysmon64 -i <配置>`（或启动现有服务）；在事件查看器中确认 Microsoft-Windows-Sysmon/Operational 有记录。",
            "As administrator run `sysmon64 -i <config>` (or start the existing service); confirm Microsoft-Windows-Sysmon/Operational receives events in Event Viewer."
        );
        return Ok(vec![f]);
    }
    let mut f = ctx.finding(
        Severity::Info,
        t!(
            "未部署 Sysmon 进程/网络遥测（可选）",
            "Sysmon process/network telemetry is not deployed (optional)"
        ),
    );
    f.detail = t!(
        "Sysmon 是微软 Sysinternals 的免费系统监控驱动/服务，可把进程创建（含哈希）、网络连接、驱动加载、注册表持久化等事件写入 Windows 事件日志，便于事后排查横向移动与恶意软件；它不是杀毒软件，不替代 Defender。NetSafe 已有安全事件、脚本块日志与命令行检查，部署 Sysmon 可进一步增强可见性（可选，个人电脑可不装）。",
        "Sysmon is Microsoft Sysinternals' free monitoring driver/service that logs process creation (with hashes), network connections, driver loads and registry persistence to the Windows event log, helping investigate lateral movement and malware after the fact. It is not antivirus and does not replace Defender. NetSafe already checks security events, script-block logging and command lines; Sysmon adds visibility (optional on a personal PC)."
    );
    f.evidence = vec![format!("services Sysmon64/Sysmon/SysmonDrv: not installed | Sysmon exe: absent | channel key exists: {channel}")];
    f.advice = t!(
        "如需更强的主机审计：从 Microsoft Sysinternals 官方下载 Sysmon，并使用经过审核的配置（如 Microsoft MSTIC-Sysmon 或 sysmon-modular），安装后在事件查看器确认 Microsoft-Windows-Sysmon/Operational 正常写入；NetSafe 不捆绑第三方二进制。",
        "For stronger host auditing: download Sysmon from Microsoft Sysinternals and apply a reviewed configuration (e.g. Microsoft MSTIC-Sysmon or sysmon-modular), then confirm Microsoft-Windows-Sysmon/Operational receives events. NetSafe does not bundle third-party binaries."
    );
    Ok(vec![f])
}
