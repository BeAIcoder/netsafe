//! Domain "ports & protocol protection": high-risk worm / trojan / malware ports and discovery
//! protocols. Cross-checks the catalog (`crate::catalog::ports`, built from CISA KEV,
//! #StopRansomware Guide, Microsoft KB832017 / MS17-010 and NVD) against live listeners and
//! Windows Firewall rules.
use std::collections::HashMap;

use anyhow::Result;

use crate::catalog::ports as catalog;
use crate::catalog::ports::Proto;
use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::cmdline::{is_under_windows, is_user_area};
use crate::sys::fw::{Fw, FwRule, PROFILE_PUBLIC};
use crate::sys::ports as netports;
use crate::sys::process::{self, Proc};
use crate::sys::reg::{self, Root};
use crate::sys::scm;
use crate::{t, tf};

pub fn register(v: &mut Vec<CheckDef>) {
    add(v, "ports_public_exposure", Domain::Ports, 4, false, || t!("公用网络放行的高危端口", "High-risk ports allowed on public networks"), public_exposure);
    add(v, "ports_malware_activity", Domain::Ports, 3, false, || t!("木马/后门常用端口的监听与外联", "Listeners and outbound connections on malware/backdoor ports"), malware_activity);
    add(v, "ports_discovery_protocols", Domain::Ports, 3, false, || t!("发现协议与 UPnP 服务", "Discovery protocols and UPnP services"), discovery_protocols);
    add(v, "ports_listeners", Domain::Ports, 1, false, || t!("高危端口监听清单", "High-risk port listener inventory"), listeners);
}

/// Does an `INetFwRule::LocalPorts` value cover `port`? `*`, `Any` or an empty value means every
/// port; otherwise a comma separated list of single ports and `a-b` ranges.
pub fn rule_ports_cover(local_ports: &str, port: u16) -> bool {
    let s = local_ports.trim();
    if s.is_empty() || s == "*" || s.eq_ignore_ascii_case("Any") {
        return true;
    }
    for tok in s.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((a, b)) = t.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if port >= lo && port <= hi {
                    return true;
                }
            }
        } else if let Ok(p) = t.parse::<u16>() {
            if p == port {
                return true;
            }
        }
    }
    false
}

/// Does a firewall rule's protocol value cover this transport? 6 = TCP, 17 = UDP, 256 = any.
fn rule_proto_covers(protocol: i32, proto: &str) -> bool {
    match protocol {
        6 => proto.eq_ignore_ascii_case("TCP"),
        17 => proto.eq_ignore_ascii_case("UDP"),
        256 => true,
        _ => false,
    }
}

/// Does `rule` cover the endpoint (transport protocol `proto`, local port `port`)?
pub fn rule_covers(rule: &FwRule, proto: &str, port: u16) -> bool {
    rule_proto_covers(rule.protocol, proto) && rule_ports_cover(&rule.local_ports, port)
}

/// (proto, port) -> listener lines, for non-loopback endpoints. Identical lines are collapsed and
/// at most 8 lines are kept per port (UDP sockets enumerate once per interface address).
fn listener_map(rows: &[netports::PortRow], procs: &[Proc]) -> HashMap<(String, u16), Vec<String>> {
    let by_pid: HashMap<u32, &Proc> = procs.iter().map(|p| (p.pid, p)).collect();
    let mut m: HashMap<(String, u16), Vec<String>> = HashMap::new();
    for r in rows.iter().filter(|r| !r.loopback_only()) {
        let pname = by_pid.get(&r.pid).map(|p| p.name.clone()).unwrap_or_else(|| "?".into());
        let line = format!("{} {}:{} {} (pid {})", r.proto, r.local_addr, r.local_port, pname, r.pid);
        let e = m.entry((r.proto.to_ascii_uppercase(), r.local_port)).or_default();
        if e.len() < 8 && !e.contains(&line) {
            e.push(line);
        }
    }
    m
}

/// (proto, port) -> unique listener process names (non-loopback).
fn listener_names(rows: &[netports::PortRow], procs: &[Proc]) -> HashMap<(String, u16), Vec<String>> {
    let by_pid: HashMap<u32, &Proc> = procs.iter().map(|p| (p.pid, p)).collect();
    let mut m: HashMap<(String, u16), Vec<String>> = HashMap::new();
    for r in rows.iter().filter(|r| !r.loopback_only()) {
        let Some(p) = by_pid.get(&r.pid) else { continue };
        if p.name.is_empty() {
            continue;
        }
        let e = m.entry((r.proto.to_ascii_uppercase(), r.local_port)).or_default();
        if !e.iter().any(|x| x.eq_ignore_ascii_case(&p.name)) {
            e.push(p.name.clone());
        }
    }
    m
}

fn app_is_any(app: &str) -> bool {
    let a = app.trim();
    a.is_empty() || a == "*" || a.eq_ignore_ascii_case("Any")
}

/// Does a rule's program filter refer to one of the processes listening on the port? `any` (empty,
/// `*`, `Any`) matches everything; `System` matches the kernel/System process; a path matches by
/// file name (e.g. `svchost.exe`).
fn app_matches_listener(app: &str, listeners: &[String]) -> bool {
    let a = app.trim();
    if app_is_any(a) {
        return true;
    }
    if a.eq_ignore_ascii_case("System") {
        return listeners.iter().any(|n| n.eq_ignore_ascii_case("System"));
    }
    let base = a.rsplit(['\\', '/']).next().unwrap_or(a);
    listeners.iter().any(|n| n.eq_ignore_ascii_case(base))
}

/// An allow rule exposes a port when it covers it on the Public profile and either applies to any
/// program (empty / `*` / `Any`) or its program filter matches a process that is actually listening
/// on the port (e.g. `%SystemRoot%\system32\svchost.exe` for RPC 135 or `System` for SMB 445).
///
/// Rules with program = any AND protocol = any are how Windows stores packaged-app (UWP)
/// capability rules (e.g. "Microsoft Store"): the package scope is not visible through
/// `INetFwRule`, so such a rule must not be read as "every program on every port".
fn allow_rule_exposes(r: &FwRule, proto: &str, port: u16, listeners: &[String]) -> bool {
    if !(r.enabled && r.allow && r.inbound && r.applies_to(PROFILE_PUBLIC) && rule_covers(r, proto, port)) {
        return false;
    }
    if app_is_any(&r.app) {
        // only a concrete transport protocol can make it a port-wide allow rule
        return r.protocol == 6 || r.protocol == 17;
    }
    app_matches_listener(&r.app, listeners)
}

/// Only a port-wide block rule protects other programs: an application-scoped block rule (for
/// example a chat client blocking inbound traffic to its own exe on Public) does not protect SMB
/// or RPC. Requires: no program filter, no service filter, any local/remote address, covers port.
pub fn block_rule_protects(r: &FwRule, proto: &str, port: u16) -> bool {
    let svc = r.service.trim();
    let svc_any = svc.is_empty() || svc.eq_ignore_ascii_case("Any");
    let local = r.local_addresses.trim();
    let local_any = local.is_empty() || local == "*" || local.eq_ignore_ascii_case("Any");
    r.enabled
        && !r.allow
        && r.inbound
        && r.applies_to(PROFILE_PUBLIC)
        && app_is_any(&r.app)
        && svc_any
        && local_any
        && r.remote_is_any()
        && rule_covers(r, proto, port)
}

fn protos_of(p: Proto) -> &'static [&'static str] {
    match p {
        Proto::Tcp => &["TCP"],
        Proto::Udp => &["UDP"],
        Proto::TcpUdp => &["TCP", "UDP"],
    }
}

/// High-risk catalog ports that are allowed inbound on the Public profile (and not covered by an
/// explicit enabled inbound block rule).
fn public_exposure(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let fw = Fw::open()?;
    let rules = fw.rules()?;
    let pub_enabled = fw.firewall_enabled(PROFILE_PUBLIC).unwrap_or(true);
    let pub_default_block = fw.default_inbound_blocked(PROFILE_PUBLIC).unwrap_or(true);
    let default_open = !pub_enabled || !pub_default_block;
    let lis_rows = netports::endpoints(true)?;
    let procs = process::list(ctx.wmi()?).unwrap_or_default();
    let lis = listener_map(&lis_rows, &procs);
    let lis_names = listener_names(&lis_rows, &procs);

    let mut exposed: Vec<(Severity, String)> = Vec::new();
    let mut protected_notes: Vec<String> = Vec::new();
    let mut checked = 0usize;
    for rp in catalog::RISK_PORTS.iter().filter(|p| p.shield) {
        let svc = if crate::i18n::zh() { rp.service_zh } else { rp.service_en };
        let threat = if crate::i18n::zh() { rp.threat_zh } else { rp.threat_en };
        for proto in protos_of(rp.proto) {
            checked += 1;
            let blocks: Vec<&FwRule> = rules.iter().filter(|r| block_rule_protects(r, proto, rp.port)).collect();
            if !blocks.is_empty() && !default_open {
                protected_notes.push(format!("{proto} {} ({svc}): blocked by rule {:?}", rp.port, blocks[0].name));
                continue;
            }
            let names: Vec<String> = lis_names.get(&(proto.to_string(), rp.port)).cloned().unwrap_or_default();
            let allows: Vec<&FwRule> = rules
                .iter()
                .filter(|r| {
                    !catalog::is_shield_rule(&r.name) && allow_rule_exposes(r, proto, rp.port, &names)
                })
                .collect();
            if allows.is_empty() && !default_open {
                continue;
            }
            let mut ev = format!("{proto} {port} {svc} — {threat}", port = rp.port);
            if default_open {
                ev.push_str(&format!(
                    " | public profile: firewall {} / default inbound {}",
                    if pub_enabled { "enabled" } else { "DISABLED" },
                    if pub_default_block { "block" } else { "ALLOW" }
                ));
            }
            for r in allows.iter().take(3) {
                let app = if app_is_any(&r.app) { String::new() } else { format!(" app={}", r.app) };
                ev.push_str(&format!(" | allowed by {:?} [{}]{} remote={}", r.name, r.profiles_text(), app, r.remote_addresses));
            }
            if allows.len() > 3 {
                ev.push_str(&format!(" (+{} more rules)", allows.len() - 3));
            }
            match lis.get(&(proto.to_string(), rp.port)) {
                Some(l) => ev.push_str(&format!(" | listening: {}", l.join("; "))),
                None => ev.push_str(" | not listening now"),
            }
            let sev = match rp.severity {
                Severity::High => Severity::High,
                Severity::Medium => Severity::Medium,
                _ => Severity::Low,
            };
            exposed.push((sev, ev));
        }
    }

    let mut out = Vec::new();
    if exposed.is_empty() {
        let mut f = ctx.ok(tf!(
            "公用网络未放行端口目录中的 {n} 个高危端口（默认阻止或已有显式阻止规则）",
            "None of the {n} high-risk catalog ports is allowed inbound on public networks (default block or explicit block rule)",
            n = checked
        ));
        f.evidence = protected_notes.into_iter().take(10).collect();
        if f.evidence.is_empty() {
            f.evidence = vec![format!("checked {checked} port/protocol pairs; public firewall enabled={pub_enabled} default_block={pub_default_block}")];
        }
        out.push(f);
        return Ok(out);
    }
    let worst = exposed.iter().map(|(s, _)| *s).min().unwrap_or(Severity::Medium);
    let high_n = exposed.iter().filter(|(s, _)| *s == Severity::High).count();
    let mut f = ctx.finding(
        worst,
        tf!(
            "{n} 个高危端口在“公用”网络被防火墙放行（其中高危 {h} 个）",
            "{n} high-risk ports are allowed inbound on public networks ({h} high)",
            n = exposed.len(),
            h = high_n
        ),
    );
    f.detail = t!(
        "以下端口被防火墙入站放行规则对“公用”网络（咖啡店、酒店、访客网络等不可信网络）开放。SMB 445/139、RPC 135、RDP 3389 等是 WannaCry / BlueKeep / 勒索软件常用入口（CISA KEV 与 #StopRansomware Guide 明确要求阻断）。应用修复会创建显式入站阻止规则（阻止优先于放行）；它会同时阻断公用网络下的局域网共享——若你在受信任的局域网使用共享，请把该网络配置改为“专用”，或先手工配置例外。",
        "These ports are allowed inbound on the Public profile (untrusted networks such as cafes, hotels or guest LANs). SMB 445/139, RPC 135 and RDP 3389 are classic entry points for WannaCry / BlueKeep / ransomware (CISA KEV and the #StopRansomware Guide say to block them). The fix adds explicit inbound block rules (block wins over allow); it also blocks LAN sharing on public networks — if you share files on a trusted LAN, set that network profile to Private or configure an exception manually."
    );
    f.evidence = exposed.iter().take(24).map(|(_, e)| e.clone()).collect();
    f.advice = t!(
        "确认当前网络是否受信任（受信任就在“设置 → 网络和 Internet”里改为“专用”）；公用网络不需要局域网共享时执行修复。也可先执行“把共享/发现/投屏/开发工具等入站规则从公用网络移除”(firewall_scope)。",
        "Check whether the current network is trusted (set it to Private in Settings → Network & Internet); apply the fix when LAN sharing is not needed on public networks. Alternatively run firewall_scope first to take sharing/discovery rules off the Public profile."
    );
    f.fix = Some("block_highrisk_ports_public".into());
    out.push(f);
    Ok(out)
}

/// Listeners and established outbound connections on classic malware / backdoor default ports.
fn malware_activity(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let all = netports::endpoints(false)?;
    let procs = process::list(ctx.wmi()?).unwrap_or_default();
    let by_pid: HashMap<u32, Proc> = procs.into_iter().map(|p| (p.pid, p)).collect();
    let mut hits: Vec<(Severity, String)> = Vec::new();
    for r in &all {
        let (mp, kind) = if (r.proto == "TCP" && r.state == "LISTEN") || r.proto == "UDP" {
            if r.loopback_only() {
                continue;
            }
            match catalog::malware(r.local_port) {
                Some(m) if m.proto.matches(&r.proto) => (m, "listen"),
                _ => continue,
            }
        } else if r.proto == "TCP" && r.state == "ESTABLISHED" {
            match catalog::malware(r.remote_port) {
                Some(m) if m.proto.matches("TCP") => (m, "outbound"),
                _ => continue,
            }
        } else {
            continue;
        };
        let proc = by_pid.get(&r.pid);
        let pname = proc.map(|p| p.name.clone()).unwrap_or_else(|| "?".into());
        let ppath = proc.map(|p| p.path.clone()).unwrap_or_default();
        let user_area = !ppath.is_empty() && is_user_area(&ppath);
        let system_bin = !ppath.is_empty() && is_under_windows(&ppath);
        let sev = if kind == "listen" {
            if mp.severity == Severity::High {
                if system_bin {
                    Severity::Medium
                } else {
                    Severity::High
                }
            } else if system_bin {
                Severity::Low
            } else {
                Severity::Medium
            }
        } else if mp.severity == Severity::High {
            if system_bin {
                Severity::Low
            } else {
                Severity::Medium
            }
        } else {
            Severity::Low
        };
        let note = if crate::i18n::zh() { mp.note_zh } else { mp.note_en };
        let line = if kind == "listen" {
            format!(
                "{sev} {kind}: {} {}:{} → {pname} (pid {}){} | {}: {}",
                r.proto,
                r.local_addr,
                r.local_port,
                r.pid,
                if ppath.is_empty() { String::new() } else { format!(" — {ppath}") },
                mp.name,
                note,
                sev = sev.name()
            )
        } else {
            format!(
                "{sev} {kind}: {} {}:{} → {}:{} → {pname} (pid {}){} | {}: {}",
                r.proto,
                r.local_addr,
                r.local_port,
                r.remote_addr,
                r.remote_port,
                r.pid,
                if ppath.is_empty() { String::new() } else { format!(" — {ppath}") },
                mp.name,
                note,
                sev = sev.name()
            )
        };
        let line = if user_area { format!("{line} [process is in a user-writable directory]") } else { line };
        hits.push((sev, line));
    }

    let mut out = Vec::new();
    if hits.is_empty() {
        return Ok(vec![ctx.ok(t!(
            "未发现木马/后门常用端口（4444、31337、12345、27374 等）的监听或活动外联",
            "No listeners or active outbound connections on common malware/backdoor ports (4444, 31337, 12345, 27374 ...)"
        ))]);
    }
    let worst = hits.iter().map(|(s, _)| *s).min().unwrap_or(Severity::Low);
    if worst <= Severity::Medium {
        let mut f = ctx.finding(
            worst,
            tf!(
                "发现木马/后门常用端口的活动（{n} 处）",
                "Activity on common malware/backdoor ports ({n} hits)",
                n = hits.len()
            ),
        );
        f.detail = t!(
            "下面列出的端口是 Metasploit、Back Orifice、NetBus、SubSeven、IRC 僵尸网络等常用默认端口。命中只是启发式信号，不等于一定被感染（开发工具、IRC 客户端也可能使用），但需要人工核查对应进程；系统进程出站连接或正常软件使用请结合路径与用途判断。",
            "These are default ports used by Metasploit, Back Orifice, NetBus, SubSeven and IRC botnets. A hit is a heuristic signal, not proof of infection (dev tools or IRC clients may use them), but the process should be checked; judge system-process outbound connections or normal software by path and purpose."
        );
        f.evidence = hits.iter().take(20).map(|(_, l)| l.clone()).collect();
        f.advice = t!(
            "如果进程名/路径不认识：先断开网络，用“Windows 安全中心 → 病毒和威胁防护 → 扫描选项 → Microsoft Defender 离线扫描”全盘查杀，再检查自启动项、计划任务与账户变化；不要把密码或验证码输入给可疑程序。",
            "If you do not recognise the process name/path: disconnect from the network, run a full scan with Windows Security → Virus & threat protection → Scan options → Microsoft Defender Offline scan, then review autoruns, scheduled tasks and accounts; do not type passwords or codes into suspicious programs."
        );
        f.manual = vec![
            t!(
                "在任务管理器中查看该 PID 的进程与命令行；记录后结束不认识的进程。",
                "In Task Manager inspect the PID's process and command line; note it down and end unknown processes."
            ),
            t!(
                "运行 Microsoft Defender 离线扫描；若仍反复出现，考虑重装系统并修改常用密码。",
                "Run Microsoft Defender Offline scan; if it keeps coming back, consider reinstalling Windows and changing passwords."
            ),
        ];
        out.push(f);
    } else {
        // only Low hits (e.g. a system process talking to IRC range): keep it informational
        let mut f = ctx.finding(
            Severity::Info,
            tf!(
                "检测到低可信度的木马端口活动（{n} 处，系统进程）",
                "Low-confidence malware-port activity ({n}, system processes)",
                n = hits.len()
            ),
        );
        f.detail = t!(
            "这些连接来自 Windows 系统目录中的进程，可能属于正常软件或系统组件；列出仅供核对。",
            "These connections come from processes in the Windows directory and may be normal software or system components; listed for review."
        );
        f.evidence = hits.iter().take(20).map(|(_, l)| l.clone()).collect();
        out.push(f);
    }
    Ok(out)
}

/// Discovery / legacy broadcast protocols: SSDP, UPnP, WS-Discovery / Function Discovery, mDNS.
fn discovery_protocols(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let services: [(&str, &str); 4] = [
        ("FDResPub", "Function Discovery Resource Publication / WS-Discovery"),
        ("fdPHost", "Function Discovery Provider Host"),
        ("SSDPSRV", "SSDP Discovery"),
        ("upnphost", "UPnP Device Host"),
    ];
    let mut ev = Vec::new();
    let mut active: Vec<String> = Vec::new();
    for (name, label) in services {
        match scm::query(name) {
            Ok(s) => {
                let on = s.running() || s.start == scm::AUTO_START;
                ev.push(format!(
                    "{name} ({label}): start={} running={}",
                    scm::start_name(s.start),
                    s.running()
                ));
                if on {
                    active.push(format!("{name} ({label})"));
                }
            }
            Err(_) => ev.push(format!("{name} ({label}): not installed")),
        }
    }
    let mdns_val = reg::get_u32_opt(Root::Lm, r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", "EnableMDNS");
    let mdns_on = mdns_val != Some(0);
    ev.push(format!("Dnscache\\Parameters\\EnableMDNS = {mdns_val:?} (absent/non-zero = mDNS responder enabled)"));
    if !mdns_on && active.is_empty() {
        let mut f = ctx.ok(t!("SSDP / UPnP / WS-Discovery / mDNS 发现服务均已禁用", "SSDP / UPnP / WS-Discovery / mDNS discovery services are disabled"));
        f.evidence = ev;
        return Ok(vec![f]);
    }
    let mut f = ctx.finding(
        Severity::Low,
        tf!(
            "发现协议/UPnP 服务仍启用（{n} 个发现服务 + mDNS={m}）",
            "Discovery / UPnP services are still enabled ({n} services + mDNS={m})",
            n = active.len(),
            m = if mdns_on { "on" } else { "off" }
        ),
    );
    f.detail = t!(
        "SSDP、UPnP、WS-Discovery（功能发现）与 mDNS 会向局域网广播本机的主机名、共享和服务信息，可被用来探测设备或做放大攻击；UPnP 组件有在野利用记录（CVE-2019-1405，CISA KEV）。如果你不使用“网络发现”、投屏或 UPnP，建议关闭以缩小暴露面。",
        "SSDP, UPnP, WS-Discovery (Function Discovery) and mDNS broadcast the host name, shares and services on the LAN and can be used for probing or amplification; UPnP components have known exploited bugs (CVE-2019-1405, CISA KEV). If you do not use network discovery, casting or UPnP, disable them to reduce exposure."
    );
    f.evidence = ev;
    f.advice = t!(
        "关闭后“网络”里可能看不到本机设备，投屏/局域网发现可能受影响；需要时可用同一修复的 undo 恢复。",
        "After disabling, this PC may not appear in the network list and casting/LAN discovery may be affected; use undo to restore when needed."
    );
    f.fix = Some("discovery_services_off".into());
    Ok(vec![f])
}

/// Informational inventory of high-risk catalog ports that are listening on a non-loopback address.
fn listeners(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let rows = netports::endpoints(true)?;
    let procs = process::list(ctx.wmi()?).unwrap_or_default();
    let lis = listener_map(&rows, &procs);
    let lis_names = listener_names(&rows, &procs);
    let fw_rules = match Fw::open() {
        Ok(fw) => fw.rules().unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    let mut lines: Vec<String> = Vec::new();
    for rp in catalog::RISK_PORTS.iter().filter(|p| p.shield) {
        let svc = if crate::i18n::zh() { rp.service_zh } else { rp.service_en };
        for proto in protos_of(rp.proto) {
            let key = (proto.to_string(), rp.port);
            let Some(l) = lis.get(&key) else { continue };
            let names: Vec<String> = lis_names.get(&key).cloned().unwrap_or_default();
            let block_pub = fw_rules.iter().any(|r| block_rule_protects(r, proto, rp.port));
            let allow_pub = fw_rules.iter().any(|r| !catalog::is_shield_rule(&r.name) && allow_rule_exposes(r, proto, rp.port, &names));
            let state = if block_pub {
                "public: blocked by rule".to_string()
            } else if allow_pub {
                "public: ALLOWED by rule".to_string()
            } else {
                "public: not allowed".to_string()
            };
            lines.push(format!("{proto} {} ({svc}) — {} | {state}", rp.port, l.join("; ")));
        }
    }
    if lines.is_empty() {
        return Ok(vec![ctx.ok(t!("端口目录中没有任何高危端口对非回环地址监听", "No port from the high-risk catalog is listening on a non-loopback address"))]);
    }
    let mut f = ctx.finding(
        Severity::Info,
        tf!(
            "{n} 个高危端口目录中的端口正在本机监听（清单，输入信息）",
            "{n} ports from the high-risk catalog are listening locally (inventory)",
            n = lines.len()
        ),
    );
    f.detail = t!(
        "这些端口在本机有服务监听（例如 Windows 自带的 RPC 135 / SMB 445 / NetBIOS 137-139 默认就会监听）。是否构成风险取决于防火墙是否对不可信网络放行——请结合“公用网络放行的高危端口”检查结果一起看。",
        "Services are listening on these ports (Windows itself listens on RPC 135, SMB 445 and NetBIOS 137-139 by default). Whether that is a risk depends on whether the firewall allows them on untrusted networks — read this together with the public-network exposure check."
    );
    f.evidence = lines.into_iter().take(30).collect();
    Ok(vec![f])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_firewall_port_lists() {
        assert!(rule_ports_cover("*", 445));
        assert!(rule_ports_cover("Any", 445));
        assert!(rule_ports_cover("", 445));
        assert!(rule_ports_cover("139,445", 445));
        assert!(rule_ports_cover("139, 445, 3389", 139));
        assert!(rule_ports_cover("5000-5100", 5050));
        assert!(rule_ports_cover("5000-5100", 5000));
        assert!(rule_ports_cover("5000-5100", 5100));
        assert!(!rule_ports_cover("5000-5100", 5101));
        assert!(!rule_ports_cover("80,443", 445));
        assert!(!rule_ports_cover("RPC", 135));
    }

    fn rule(proto: i32, ports: &str) -> FwRule {
        FwRule {
            name: "test".into(),
            group: String::new(),
            description: String::new(),
            app: String::new(),
            service: String::new(),
            protocol: proto,
            local_ports: ports.into(),
            remote_ports: String::new(),
            local_addresses: String::new(),
            remote_addresses: "*".into(),
            inbound: true,
            enabled: true,
            allow: true,
            profiles: 7,
            edge_traversal: false,
        }
    }

    #[test]
    fn rule_coverage_matches_protocol_and_port() {
        let tcp = rule(6, "445,139");
        assert!(rule_covers(&tcp, "TCP", 445));
        assert!(!rule_covers(&tcp, "UDP", 445));
        let udp = rule(17, "137-138");
        assert!(rule_covers(&udp, "UDP", 138));
        assert!(!rule_covers(&udp, "UDP", 139));
        let any = rule(256, "*");
        assert!(rule_covers(&any, "TCP", 3389));
        assert!(rule_covers(&any, "UDP", 3389));
        let icmp = rule(1, "*");
        assert!(!rule_covers(&icmp, "TCP", 445));
    }

    #[test]
    fn program_scoped_rules_do_not_count_as_global_protection() {
        // like WeComAgentFirewall: blocks only its own exe, not SMB/RPC for other programs
        let mut block = rule(6, "Any");
        block.allow = false;
        block.app = r"C:\Program Files (x86)\WXWork\WeComAgent\wecom.exe".into();
        assert!(!block_rule_protects(&block, "TCP", 445));
        block.app = String::new();
        assert!(block_rule_protects(&block, "TCP", 445));
        assert!(!block_rule_protects(&block, "UDP", 445));
        block.remote_addresses = "10.0.0.0/8".into();
        assert!(!block_rule_protects(&block, "TCP", 445));

        let mut sysallow = rule(6, "445");
        sysallow.app = "System".into();
        assert!(allow_rule_exposes(&sysallow, "TCP", 445, &["System".into()]));
        assert!(!allow_rule_exposes(&sysallow, "TCP", 445, &["chrome.exe".into()]));

        let mut anyallow = rule(6, "445");
        anyallow.app = String::new();
        assert!(allow_rule_exposes(&anyallow, "TCP", 445, &[]));

        // packaged-app capability rule (Microsoft Store): protocol Any + program Any is not a
        // port-wide allow rule
        let mut package = rule(256, "*");
        package.app = String::new();
        package.remote_addresses = "*".into();
        assert!(!allow_rule_exposes(&package, "TCP", 445, &[]));
        assert!(!allow_rule_exposes(&package, "UDP", 137, &["svchost.exe".into()]));

        let mut svchost = rule(6, "135");
        svchost.app = r"%SystemRoot%\system32\svchost.exe".into();
        assert!(allow_rule_exposes(&svchost, "TCP", 135, &["svchost.exe".into()]));
        assert!(!allow_rule_exposes(&svchost, "TCP", 135, &["System".into()]));
    }
}
