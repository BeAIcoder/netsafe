//! Domain "firewall": profiles, risky inbound allow rules for the public profile, logging.
use std::collections::HashMap;

use anyhow::Result;

use crate::catalog::fw_rules::{classify, RuleKind};
use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::fw::{Fw, FwRule, PROFILE_DOMAIN, PROFILE_PRIVATE, PROFILE_PUBLIC};
use crate::sys::reg::{self, Root};
use crate::sys::security;
use crate::sys::wmi::RowExt;
use crate::{t, tf};

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "fw_profiles",
        Domain::Firewall,
        1,
        false,
        || t!("防火墙各配置文件状态", "Firewall profiles"),
        profiles,
    );
    add(
        v,
        "fw_public_inbound",
        Domain::Firewall,
        4,
        false,
        || {
            t!(
                "对公用网络生效的入站放行规则",
                "Inbound allow rules open to public networks"
            )
        },
        public_inbound,
    );
    add(
        v,
        "fw_logging",
        Domain::Firewall,
        1,
        false,
        || t!("防火墙拦截日志", "Firewall logging"),
        logging,
    );
}

fn reg_num(path: &str, name: &str) -> Option<u32> {
    reg::get_u32_opt(Root::Lm, path, name)
        .or_else(|| reg::get_string_opt(Root::Lm, path, name).and_then(|s| s.trim().parse().ok()))
}

const FIREWALL_POLICY: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";

fn profiles(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let fw = Fw::open()?;
    let active = fw.current_profiles().unwrap_or(0);
    let mut ev = Vec::new();
    let mut disabled_profiles = Vec::new();
    let mut allow_default = Vec::new();
    for (p, label) in [
        (PROFILE_DOMAIN, "Domain"),
        (PROFILE_PRIVATE, "Private"),
        (PROFILE_PUBLIC, "Public"),
    ] {
        let on = fw.firewall_enabled(p).unwrap_or(false);
        let block = fw.default_inbound_blocked(p).unwrap_or(true);
        let out_block = fw.default_outbound_blocked(p).unwrap_or(false);
        let is_active = active & p != 0;
        ev.push(format!(
            "{label}: {} | default inbound {} | default outbound {} | {}",
            if on { "enabled" } else { "DISABLED" },
            if block { "block" } else { "ALLOW" },
            if out_block { "block" } else { "allow" },
            if is_active {
                "active now"
            } else {
                "not active"
            }
        ));
        if !on {
            disabled_profiles.push(label);
        }
        if !block {
            allow_default.push(label);
        }
    }
    let mut out = Vec::new();
    if disabled_profiles.is_empty() && allow_default.is_empty() {
        let mut f = ctx.ok(t!(
            "防火墙三个配置文件均已启用，默认阻止入站",
            "Firewall is enabled on all three profiles and blocks inbound by default"
        ));
        f.evidence = ev;
        out.push(f);
    } else {
        if !disabled_profiles.is_empty() {
            let mut f = ctx.finding(
                Severity::High,
                tf!(
                    "防火墙已关闭：{}",
                    "Firewall is off: {}",
                    disabled_profiles.join(", ")
                ),
            );
            f.detail = t!("关闭配置文件对应的防火墙后，该网络类型下所有入站连接都不再受规则约束。", "With a profile's firewall off, inbound connections on that network type are no longer constrained by rules.");
            f.evidence = ev.clone();
            f.fix = Some("fw_profiles".into());
            out.push(f);
        }
        if !allow_default.is_empty() {
            let mut f = ctx.finding(
                Severity::High,
                tf!(
                    "防火墙默认入站操作被改为“允许”：{}",
                    "Default inbound action set to allow: {}",
                    allow_default.join(", ")
                ),
            );
            f.detail = t!("默认入站应为“阻止”，再由放行规则逐条开口。设为“允许”等于没有防火墙。", "Default inbound should be block, with allow rules opening specific ports. 'Allow' by default is no firewall at all.");
            f.evidence = ev.clone();
            f.fix = Some("fw_profiles".into());
            out.push(f);
        }
    }
    // third-party firewall products
    let rows = crate::sys::wmi::query_ns(
        crate::sys::wmi::SECURITY_CENTER,
        "SELECT displayName, productState FROM FirewallProduct",
    )
    .unwrap_or_default();
    for r in rows {
        let name = r.s("displayName").unwrap_or_default();
        if !name.to_ascii_lowercase().contains("windows") {
            if let Some(first) = out.first_mut() {
                first
                    .evidence
                    .push(format!("third-party firewall registered: {name}"));
            }
        }
    }
    Ok(out)
}

/// Is the machine's current public-profile rule set relevant and is the backing service running?
fn service_running(name: &str) -> bool {
    crate::sys::scm::query(name)
        .map(|s| s.running())
        .unwrap_or(false)
}

fn public_inbound(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let fw = Fw::open()?;
    let rules = fw.rules()?;
    let admin_sids: Vec<String> = crate::sys::netapi::local_group_members("Administrators")
        .unwrap_or_default()
        .into_iter()
        .map(|m| m.sid)
        .collect();
    // directory -> user-writable? cache
    let mut dir_cache: HashMap<String, bool> = HashMap::new();
    let mut acl_cache: HashMap<String, String> = HashMap::new();
    let is_user_writable_program = |app: &str,
                                    dir_cache: &mut HashMap<String, bool>,
                                    acl_cache: &mut HashMap<String, String>|
     -> bool {
        let p = std::path::Path::new(app);
        let dir = match p.parent() {
            Some(d) => d.to_string_lossy().to_string(),
            None => return false,
        };
        if !p.is_file() {
            // a missing program is a stale rule, not a writable-directory risk
            return false;
        }
        if let Some(v) = dir_cache.get(&dir) {
            return *v;
        }
        let mut v = false;
        if let Ok(dacl) = security::file_dacl(&dir) {
            let acc = security::evaluate(&dacl, &admin_sids, acl_cache);
            v = !acc.write.is_empty() || acc.null_dacl;
        }
        dir_cache.insert(dir, v);
        v
    };

    let mut rc_rules: Vec<FwRule> = Vec::new();
    let mut scope_rules: Vec<&FwRule> = Vec::new(); // system sharing/discovery/cast/dev/other on public
    let mut writable_rules: Vec<(FwRule, String)> = Vec::new();
    let mut wide_rules: Vec<FwRule> = Vec::new();
    let mut admin_rules_live: Vec<String> = Vec::new();
    let mut other_rules: Vec<String> = Vec::new();
    let mut total_inbound_allow_public = 0usize;

    let win_dir = crate::sys::sysinfo::windows_dir().to_ascii_lowercase();
    for r in &rules {
        if !r.enabled || !r.allow || !r.inbound || !r.applies_to(PROFILE_PUBLIC) {
            continue;
        }
        total_inbound_allow_public += 1;
        let kind = classify(&r.name, &r.group, &r.app, &r.service);
        match kind {
            Some(RuleKind::RemoteControl) => {
                rc_rules.push(r.clone());
            }
            Some(RuleKind::RemoteAdmin) => {
                let live = if r.service.eq_ignore_ascii_case("TermService")
                    || r.name.to_ascii_lowercase().contains("remote desktop")
                    || r.name.contains("远程桌面")
                {
                    service_running("TermService")
                } else if r.name.to_ascii_lowercase().contains("winrm")
                    || r.name.to_ascii_lowercase().contains("remote management")
                {
                    service_running("WinRM")
                } else {
                    // Remote Assistance is governed by its own setting; treat as live unless disabled
                    let syskey = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
                    let pol = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
                    reg::get_u32_opt(Root::Lm, syskey, "fAllowToGetHelp").unwrap_or(1) != 0
                        || reg::get_u32_opt(Root::Lm, pol, "fAllowToGetHelp").unwrap_or(1) != 0
                };
                if live {
                    admin_rules_live.push(format!("{} [{}]", r.name, r.profiles_text()));
                }
            }
            Some(RuleKind::FileSharing)
            | Some(RuleKind::Discovery)
            | Some(RuleKind::Casting)
            | Some(RuleKind::MediaSharing)
            | Some(RuleKind::DevTool) => {
                scope_rules.push(r);
            }
            None => {
                if !r.app.is_empty() && r.app != "*" && r.app != "System" {
                    let a = r.app.to_ascii_lowercase();
                    let system_path = a.starts_with(&win_dir)
                        || a.contains(r"\program files\")
                        || a.contains(r"\program files (x86)\");
                    // Programs under AppData / Temp / Downloads / Public can be replaced by any
                    // process running as the user, whatever the ACL of the parent folder says.
                    let user_area = [
                        "\\appdata\\",
                        "\\users\\public\\",
                        "\\temp\\",
                        "\\downloads\\",
                        "\\$recycle.bin",
                    ]
                    .iter()
                    .any(|k| a.contains(k));
                    if user_area
                        || (!system_path
                            && is_user_writable_program(&r.app, &mut dir_cache, &mut acl_cache))
                    {
                        // with a known kind this would have been classified above; here it's an unknown app in a user-writable place
                        writable_rules.push((r.clone(), r.app.clone()));
                    } else if !system_path {
                        other_rules.push(format!("{} → {}", r.name, r.app));
                    }
                } else if r.port_count() >= 1000 && r.protocol != 1 && r.protocol != 58 {
                    wide_rules.push(r.clone());
                }
            }
        }
    }

    let mut out: Vec<Finding> = Vec::new();

    // 1) remote-control rules
    if !rc_rules.is_empty() {
        let mut f = ctx.finding(
            Severity::Low,
            tf!(
                "远控软件有 {n} 条对公用网络生效的入站放行规则",
                "{n} inbound allow rules for remote-control software apply to public networks",
                n = rc_rules.len()
            ),
        );
        f.detail = t!("这些规则允许外部设备连接本机的远控软件（ToDesk / 向日葵 / TeamViewer 等）。如果你在用这些软件，建议把规则限制为“专用网络”或指定来源 IP；不用时关闭软件的自启动。", "These rules let other devices reach remote-control software on this PC (ToDesk / Sunlogin / TeamViewer ...). If you use the software, restrict the rules to private networks or specific source addresses; when not in use, turn its autostart off.");
        f.evidence = rc_rules
            .iter()
            .take(12)
            .map(|r| {
                format!(
                    "{} [{}] {} {}",
                    r.name,
                    r.profiles_text(),
                    r.app,
                    r.local_ports
                )
            })
            .collect();
        f.advice = t!("确认这些远控软件确实在用；为无人值守访问设置强密码并开启双因素认证。", "Confirm you really use this remote-control software; set a strong unattended password and enable two-factor authentication.");
        f.fix = Some("firewall_remote_tools".into()); // 'confirm' group: disables these rules
        out.push(f);
    }

    // 2) live remote-administration rules
    if !admin_rules_live.is_empty() {
        let mut f = ctx.finding(
            Severity::High,
            tf!(
                "远程管理类入站规则对公用网络开放（{n} 条）",
                "Remote-administration inbound rules are open on public networks ({n})",
                n = admin_rules_live.len()
            ),
        );
        f.detail = t!("对应服务当前正在运行，这一条规则让同一网络中的其他设备可以直接尝试连接。", "The matching service is running and the rule lets other devices on the same network try to connect.");
        f.evidence = admin_rules_live.iter().take(10).cloned().collect();
        f.fix = Some("firewall_scope".into());
        out.push(f);
    }

    // 3) sharing / discovery / cast / dev-tool rules on public
    if !scope_rules.is_empty() {
        let any_open: Vec<&FwRule> = scope_rules
            .iter()
            .filter(|r| r.remote_is_any() && !r.remote_is_local_subnet_only())
            .copied()
            .collect();
        let sev = if any_open.is_empty() {
            Severity::Low
        } else {
            Severity::Medium
        };
        let mut f = ctx.finding(sev, tf!("{n} 条共享/发现/投屏/开发工具规则对公用网络开放", "{n} sharing, discovery, casting or developer-tool rules are open on public networks", n = scope_rules.len()));
        f.detail = t!("这些规则在连到咖啡店、酒店等“公用”网络时也会生效。将它们的网络类型去掉“公用”即可，专用/域网络不受影响。", "These rules are active on coffee-shop or hotel ('public') networks too. Removing the Public profile from them keeps private and domain networks unchanged.");
        f.evidence = scope_rules
            .iter()
            .take(14)
            .map(|r| {
                format!(
                    "{} [{}] remote={}",
                    r.name,
                    r.profiles_text(),
                    r.remote_addresses
                )
            })
            .collect();
        f.fix = Some("firewall_scope".into());
        out.push(f);
    }

    // 4) unknown programs in user-writable directories or user profile areas
    if !writable_rules.is_empty() {
        let mut f = ctx.review(
            Severity::High,
            tf!(
                "{n} 条入站规则放行的程序位于用户可写目录",
                "{n} inbound rules allow programs in user-writable directories",
                n = writable_rules.len()
            ),
        );
        f.detail = t!("这些程序位于 AppData/Temp 等用户可写位置，或所在目录对普通用户开放写入：任何以该用户身份运行的进程（包括恶意软件）都能替换这个程序，随后就能通过已放行的规则直接对外提供网络服务。", "These programs live in user-writable places such as AppData/Temp or in a directory ordinary users can write to: any process running as that user (malware included) can replace the program and then serve the network through the already-open rule.");
        f.evidence = writable_rules
            .iter()
            .take(10)
            .map(|(r, app)| {
                format!(
                    "{} → {} [{}] remote={}",
                    r.name,
                    app,
                    r.profiles_text(),
                    r.remote_addresses
                )
            })
            .collect();
        f.fix = Some("firewall_scope".into());
        out.push(f);
    }

    // 5) wide-port rules
    if !wide_rules.is_empty() {
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "{n} 条“所有端口”的入站放行规则对公用网络开放",
                "{n} wide-open (all ports) inbound allow rules apply to public networks",
                n = wide_rules.len()
            ),
        );
        f.detail = t!("这些规则不限制端口（或开放上千个端口），放行的又多是系统进程，风险面很大。", "These rules do not limit ports (or open over a thousand) and mostly cover system processes, which is a large surface.");
        f.evidence = wide_rules
            .iter()
            .take(10)
            .map(|r| {
                format!(
                    "{} [{}] ports={} svc={} remote={}",
                    r.name,
                    r.profiles_text(),
                    r.local_ports,
                    r.service,
                    r.remote_addresses
                )
            })
            .collect();
        f.fix = Some("firewall_scope".into());
        out.push(f);
    }

    // 6) other third-party program rules on public (informational; not changed automatically
    //    because tools such as VPN clients may legitimately rely on them)
    if !other_rules.is_empty() {
        let mut f = ctx.finding(
            Severity::Low,
            tf!(
                "{n} 条第三方程序规则对公用网络开放",
                "{n} third-party program rules are open on public networks",
                n = other_rules.len()
            ),
        );
        f.detail = t!("这些规则放行的是 Program Files 下已签名的程序，风险较低。若这些程序（如 VPN 客户端）不需要在公用网络被访问，可以在“高级安全 Windows 防火墙”里手动把规则的“配置文件”去掉“公用”。", "These rules allow signed programs under Program Files, which is lower risk. If these programs (e.g. VPN clients) do not need to be reachable on public networks, remove the Public profile from the rule in Windows Defender Firewall with Advanced Security.");
        f.evidence = other_rules.iter().take(12).cloned().collect();
        f.advice = t!(
            "确认这些程序确实需要被局域网/外部访问；不需要时打开“高级安全 Windows 防火墙 → 入站规则”，找到对应规则 → 属性 → 高级 → 取消勾选“公用”。",
            "Confirm these programs really need to be reachable from the LAN/outside; otherwise open Windows Defender Firewall with Advanced Security -> Inbound Rules, edit the rule -> Advanced -> untick Public."
        );
        out.push(f);
    }

    if out.is_empty() {
        let mut f = ctx.ok(t!(
            "没有对公用网络生效的高风险入站放行规则",
            "No high-risk inbound allow rules apply to public networks"
        ));
        f.evidence = vec![format!(
            "inbound allow rules on public: {total_inbound_allow_public}, total rules: {}",
            rules.len()
        )];
        out.push(f);
    }
    Ok(out)
}

fn path_dir_writable(
    app: &str,
    admin_sids: &[String],
    dir_cache: &mut HashMap<String, bool>,
    acl_cache: &mut HashMap<String, String>,
) -> bool {
    let p = std::path::Path::new(app);
    let dir = match p.parent() {
        Some(d) => d.to_string_lossy().to_string(),
        None => return false,
    };
    if !p.is_file() {
        return false;
    }
    if let Some(v) = dir_cache.get(&dir) {
        return *v;
    }
    let mut v = false;
    if let Ok(dacl) = security::file_dacl(&dir) {
        let acc = security::evaluate(&dacl, admin_sids, acl_cache);
        v = !acc.write.is_empty() || acc.null_dacl;
    }
    dir_cache.insert(dir, v);
    v
}

/// Rules that the `firewall_scope` fix takes off the Public profile: the same groups the
/// `fw_public_inbound` check flags (sharing / discovery / casting / media / dev-tool / remote
/// administration, unknown programs in user-writable places, wide-port system rules).
/// Remote-control rules are handled by the separate `firewall_remote_tools` fix.
/// Returns the rule with its COM object so the fix mutates exactly the enumerated rule.
pub fn scope_candidates(
    fw: &Fw,
) -> Vec<(
    FwRule,
    windows::Win32::NetworkManagement::WindowsFirewall::INetFwRule,
)> {
    let rules = match fw.rules_obj() {
        Ok(r) => r,
        Err(_) => return vec![],
    };
    let admin_sids: Vec<String> = crate::sys::netapi::local_group_members("Administrators")
        .unwrap_or_default()
        .into_iter()
        .map(|m| m.sid)
        .collect();
    let mut dir_cache: HashMap<String, bool> = HashMap::new();
    let mut acl_cache: HashMap<String, String> = HashMap::new();
    let win_dir = crate::sys::sysinfo::windows_dir().to_ascii_lowercase();
    let mut out = Vec::new();
    for (r, obj) in rules {
        if !r.enabled || !r.allow || !r.inbound || !r.applies_to(PROFILE_PUBLIC) {
            continue;
        }
        let take = match classify(&r.name, &r.group, &r.app, &r.service) {
            Some(RuleKind::RemoteControl) => false,
            Some(_) => true,
            None => {
                if !r.app.is_empty() && r.app != "*" && r.app != "System" {
                    let a = r.app.to_ascii_lowercase();
                    let system_path = a.starts_with(&win_dir)
                        || a.contains(r"\program files\")
                        || a.contains(r"\program files (x86)\");
                    let user_area = [
                        "\\appdata\\",
                        "\\users\\public\\",
                        "\\temp\\",
                        "\\downloads\\",
                        "\\$recycle.bin",
                    ]
                    .iter()
                    .any(|k| a.contains(k));
                    user_area
                        || (!system_path
                            && path_dir_writable(
                                &r.app,
                                &admin_sids,
                                &mut dir_cache,
                                &mut acl_cache,
                            ))
                } else {
                    r.port_count() >= 1000 && r.protocol != 1 && r.protocol != 58
                }
            }
        };
        if take {
            out.push((r, obj));
        }
    }
    out
}

/// Inbound allow rules of remote-control software that apply to the Public profile (for the
/// `firewall_remote_tools` fix, which disables them).
pub fn remote_tool_candidates(
    fw: &Fw,
) -> Vec<(
    FwRule,
    windows::Win32::NetworkManagement::WindowsFirewall::INetFwRule,
)> {
    let rules = match fw.rules_obj() {
        Ok(r) => r,
        Err(_) => return vec![],
    };
    rules
        .into_iter()
        .filter(|(r, _)| r.enabled && r.allow && r.inbound && r.applies_to(PROFILE_PUBLIC))
        .filter(|(r, _)| {
            classify(&r.name, &r.group, &r.app, &r.service) == Some(RuleKind::RemoteControl)
        })
        .collect()
}

fn logging(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut on_profiles = Vec::new();
    let mut off_profiles = Vec::new();
    let mut ev = Vec::new();
    for (key, label) in [
        ("DomainProfile", "Domain"),
        ("StandardProfile", "Private"),
        ("PublicProfile", "Public"),
    ] {
        let path = format!(r"{FIREWALL_POLICY}\{key}\Logging");
        let dropped = reg_num(&path, "LogDroppedPackets").unwrap_or(0) != 0;
        let size = reg_num(&path, "LogFileSize").unwrap_or(0);
        ev.push(format!(
            "{label}: LogDroppedPackets = {}, LogFileSize = {size} KB",
            dropped as u32
        ));
        if dropped {
            on_profiles.push(label);
        } else {
            off_profiles.push(label);
        }
    }
    let mut out = Vec::new();
    if off_profiles.is_empty() {
        let mut f = ctx.ok(t!(
            "防火墙已开启被拦截连接的日志",
            "Firewall logs dropped connections on every profile"
        ));
        f.evidence = ev;
        out.push(f);
    } else {
        let sev = if on_profiles.is_empty() {
            Severity::Low
        } else {
            Severity::Info
        };
        let mut f = ctx.finding(
            sev,
            tf!(
                "防火墙未记录被拦截的连接：{}",
                "Firewall does not log dropped connections: {}",
                off_profiles.join(", ")
            ),
        );
        f.detail = t!("开启拦截日志后，被拒绝的入站连接会记录到 pfirewall.log，便于事后发现扫描和爆破。", "With dropped-connection logging on, rejected inbound connections are written to pfirewall.log, which helps spot scans and brute force after the fact.");
        f.evidence = ev;
        f.fix = Some("fw_logging".into());
        out.push(f);
    }
    Ok(out)
}
