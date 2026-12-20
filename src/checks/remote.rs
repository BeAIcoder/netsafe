//! Domain "remote access": RDP, Remote Assistance, WinRM, OpenSSH / VNC services and third-party
//! remote-control software that is installed or running.
use std::collections::BTreeMap;

use anyhow::Result;

use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::reg::{self, Root};
use crate::sys::{ports, process, scm};
use crate::{t, tf};

const TS: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
const TS_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
const RDP_TCP: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
const WSMAN_SERVICE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service";

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "rdp",
        Domain::Remote,
        1,
        false,
        || t!("远程桌面 (RDP)", "Remote Desktop (RDP)"),
        rdp,
    );
    add(
        v,
        "remote_assistance",
        Domain::Remote,
        1,
        false,
        || t!("远程协助", "Remote Assistance"),
        remote_assistance,
    );
    add(
        v,
        "winrm",
        Domain::Remote,
        1,
        false,
        || t!("WinRM 远程管理", "WinRM remote management"),
        winrm,
    );
    add(
        v,
        "ssh_vnc",
        Domain::Remote,
        1,
        false,
        || t!("SSH / VNC 服务", "SSH / VNC servers"),
        ssh_vnc,
    );
    add(
        v,
        "remote_tools",
        Domain::Remote,
        2,
        false,
        || t!("第三方远控软件", "Third-party remote-control software"),
        remote_tools,
    );
}

pub fn listening(port: u16) -> bool {
    ports::endpoints(true)
        .map(|l| l.iter().any(|r| r.local_port == port))
        .unwrap_or(false)
}

fn rdp(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let pol_deny = reg::get_u32_opt(Root::Lm, TS_POLICY, "fDenyTSConnections");
    let ts_deny = reg::get_u32_opt(Root::Lm, TS, "fDenyTSConnections");
    let enabled = match (pol_deny, ts_deny) {
        (Some(1), _) => false,
        (Some(0), _) => true,
        (None, Some(0)) => true,
        _ => false,
    };
    let nla = reg::get_u32_opt(Root::Lm, RDP_TCP, "UserAuthentication");
    let layer = reg::get_u32_opt(Root::Lm, RDP_TCP, "SecurityLayer");
    let port = reg::get_u32_opt(Root::Lm, RDP_TCP, "PortNumber").unwrap_or(3389) as u16;
    let is_listening = listening(port);
    let ev = vec![
        format!("Policy\\Terminal Services\\fDenyTSConnections = {pol_deny:?} | Terminal Server\\fDenyTSConnections = {ts_deny:?}"),
        format!("UserAuthentication(NLA) = {nla:?} (default 1) | SecurityLayer = {layer:?} (default 2 = TLS) | PortNumber = {port}"),
        format!("listening on {port}: {is_listening}"),
    ];
    if !enabled {
        let mut f = ctx.ok(t!("远程桌面未启用", "Remote Desktop is not enabled"));
        f.evidence = ev;
        return Ok(vec![f]);
    }
    let mut out = Vec::new();
    let mut f = ctx.finding(
        Severity::High,
        t!("远程桌面 (RDP) 已启用", "Remote Desktop (RDP) is enabled"),
    );
    f.detail = t!("开启远程桌面后，同一网络（或端口被转发到公网时的任何地方）的设备都能尝试登录。如果不需要远程桌面，关闭它最安全；需要时请确认已开启网络级别身份验证 (NLA) 并使用强密码。", "With Remote Desktop on, devices on the same network (or anywhere, if the port is forwarded) can try to log in. Turning it off is safest; if you need it, make sure Network Level Authentication (NLA) is on and passwords are strong.");
    f.evidence = ev.clone();
    f.fix = Some("rdp_off".into());
    out.push(f);
    if nla == Some(0) {
        let mut f = ctx.finding(
            Severity::High,
            t!(
                "RDP 未要求网络级别身份验证 (NLA)",
                "RDP does not require Network Level Authentication (NLA)"
            ),
        );
        f.detail = t!("没有 NLA 时，登录界面在认证前就出现在远程会话中，历史上被 WannaCry 等蠕虫利用。", "Without NLA the logon screen is shown before authentication, a weakness exploited by WannaCry and other worms.");
        f.fix = Some("rdp_off".into());
        out.push(f);
    }
    if let Some(l) = layer {
        if l < 2 {
            let mut f = ctx.finding(
                Severity::Low,
                tf!(
                    "RDP 安全层未使用 TLS（SecurityLayer = {l}）",
                    "RDP security layer is not TLS (SecurityLayer = {l})"
                ),
            );
            f.fix = Some("rdp_off".into());
            out.push(f);
        }
    }
    Ok(out)
}

fn remote_assistance(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let pol = reg::get_u32_opt(Root::Lm, TS_POLICY, "fAllowToGetHelp");
    let sys = reg::get_u32_opt(Root::Lm, TS, "fAllowToGetHelp");
    let enabled = match pol {
        Some(0) => false,
        Some(_) => true,
        None => sys != Some(0),
    };
    let ev = vec![format!("Policy\\Terminal Services\\fAllowToGetHelp = {pol:?} | Terminal Server\\fAllowToGetHelp = {sys:?}")];
    if enabled {
        let mut f = ctx.finding(
            Severity::Medium,
            t!("远程协助可用", "Remote Assistance is available"),
        );
        f.detail = t!("远程协助允许他人（或伪装成支持人员的攻击者）向本机发送邀请并远程操作。不需要时应当关闭。", "Remote Assistance lets others (or an attacker posing as support) send invitations to control this PC. Turn it off when not needed.");
        f.evidence = ev;
        f.fix = Some("remote_assist_off".into());
        Ok(vec![f])
    } else {
        let mut f = ctx.ok(t!("远程协助已关闭", "Remote Assistance is off"));
        f.evidence = ev;
        Ok(vec![f])
    }
}

fn winrm(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let allow = reg::get_u32_opt(Root::Lm, WSMAN_SERVICE, "allow_remote_requests");
    let svc = scm::query("WinRM").ok();
    let l5985 = listening(5985);
    let l5986 = listening(5986);
    let ev = vec![format!(
        "WSMAN\\Service\\allow_remote_requests = {allow:?} | WinRM service: {} | listening 5985={l5985} 5986={l5986}",
        svc.as_ref().map(|s| format!("start={}, running={}", scm::start_name(s.start), s.running())).unwrap_or_else(|| "not installed".into())
    )];
    let running = svc.as_ref().map(|s| s.running()).unwrap_or(false);
    let enabled = l5985 || l5986 || (running && allow != Some(0));
    if !enabled {
        let mut f = ctx.ok(t!(
            "WinRM 未接受远程请求",
            "WinRM does not accept remote requests"
        ));
        f.evidence = ev;
        return Ok(vec![f]);
    }
    let mut f = ctx.finding(
        Severity::Medium,
        t!("WinRM 远程管理已启用", "WinRM remote management is enabled"),
    );
    f.detail = t!("WinRM 允许其他机器通过 HTTP(5985) 远程执行命令和读取配置，是局域网横向移动的常用入口。本机作为个人电脑通常不需要它。", "WinRM lets other machines run commands and read configuration over HTTP(5985); it is a common lateral-movement entry on a LAN and a personal PC rarely needs it.");
    f.evidence = ev;
    f.fix = Some("winrm_off".into());
    Ok(vec![f])
}

fn read_sshd_config() -> Vec<String> {
    let path = r"%ProgramData%\ssh\sshd_config".to_string();
    let real = crate::sys::sysinfo::expand_env(&path);
    let text = match std::fs::read_to_string(&real) {
        Ok(t) => t,
        Err(_) => return vec![],
    };
    let mut notes = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let low = l.to_ascii_lowercase();
        let weak = (low.starts_with("passwordauthentication") && low.ends_with("yes"))
            || (low.starts_with("permitemptypasswords") && low.ends_with("yes"))
            || (low.starts_with("permitrootlogin") && !low.ends_with("no"))
            || (low.starts_with("allowtcpforwarding") && !low.ends_with("no"))
            || (low.starts_with("gatewayports") && low.ends_with("yes"));
        if weak {
            notes.push(format!("sshd_config: {l}"));
        }
    }
    notes
}

fn ssh_vnc(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let sshd = scm::query("sshd").ok();
    let l22 = listening(22);
    let vnc_services: Vec<scm::ServiceInfo> = scm::query_all()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| {
            let n = s.name.to_ascii_lowercase();
            ["winvnc", "tvnserver", "uvnc", "vncserver"]
                .iter()
                .any(|k| n.contains(k))
        })
        .collect();
    let vnc_ports: Vec<u16> = ports::endpoints(true)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| (5900..=5910).contains(&r.local_port))
        .map(|r| r.local_port)
        .collect();

    let mut out = Vec::new();
    let ssh_active = l22
        || sshd
            .as_ref()
            .map(|s| s.running() || s.start == scm::AUTO_START)
            .unwrap_or(false);
    if ssh_active {
        let state = sshd
            .as_ref()
            .map(|s| {
                format!(
                    "service sshd: start={}, running={}",
                    scm::start_name(s.start),
                    s.running()
                )
            })
            .unwrap_or_else(|| "no sshd service".into());
        let mut f = ctx.finding(
            Severity::Medium,
            t!(
                "OpenSSH 服务器正在运行（端口 22）",
                "OpenSSH server is active (port 22)"
            ),
        );
        f.detail = t!("SSH 服务对局域网（或公网）开放远程登录 shell。个人电脑一般不需要；如确需使用，请只用密钥登录并限制来源。", "SSH opens a remote login shell to the LAN (or internet). A personal PC usually does not need it; if you do, use key-only authentication and restrict sources.");
        f.evidence = vec![state, format!("listening 22 = {l22}")];
        f.evidence.extend(read_sshd_config());
        f.fix = Some("ssh_off".into());
        out.push(f);
    }
    if !vnc_services.is_empty() || !vnc_ports.is_empty() {
        let mut f = ctx.finding(
            Severity::High,
            t!(
                "发现 VNC 远程桌面服务",
                "A VNC remote desktop service was found"
            ),
        );
        f.detail = t!("VNC 服务常被公网扫描器重点爆破，且很多版本的口令校验很弱。若确需使用，请只监听 127.0.0.1 并通过 SSH 隧道访问，并设置 8 位以上强口令。", "VNC services are heavily brute-forced from the internet and many versions have weak password checks. If needed, bind to 127.0.0.1 only, tunnel over SSH and use a long password.");
        f.evidence = vnc_services
            .iter()
            .map(|s| {
                format!(
                    "service {}: start={}, running={}",
                    s.name,
                    scm::start_name(s.start),
                    s.running()
                )
            })
            .collect();
        if !vnc_ports.is_empty() {
            f.evidence
                .push(format!("listening on VNC ports: {vnc_ports:?}"));
        }
        out.push(f);
    }
    if out.is_empty() {
        let mut f = ctx.ok(t!(
            "没有发现运行的 SSH 或 VNC 服务",
            "No SSH or VNC service is running"
        ));
        f.evidence = vec![format!(
            "sshd service: {} | port 22 listening: {l22}",
            sshd.as_ref()
                .map(|s| format!("start={}", scm::start_name(s.start)))
                .unwrap_or_else(|| "absent".into())
        )];
        out.push(f);
    }
    Ok(out)
}

fn remote_tools(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let services = scm::query_all().unwrap_or_default();
    let procs = {
        let w = ctx.wmi()?;
        process::list(w).unwrap_or_default()
    };
    let rules = match crate::sys::fw::Fw::open() {
        Ok(fw) => fw.rules().unwrap_or_default(),
        Err(_) => vec![],
    };
    // per tool: evidences
    let mut found: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for s in &services {
        let txt = format!("{} {}", s.name, s.display);
        if let Some(tool) = crate::catalog::remote_tools::by_text(&s.name)
            .or_else(|| crate::catalog::remote_tools::by_text(&s.display))
            .or_else(|| crate::catalog::remote_tools::by_text(&txt))
        {
            found.entry(tool.name).or_default().push(format!(
                "service \"{}\" ({}): start={}, running={}",
                s.name,
                s.display,
                scm::start_name(s.start),
                s.running()
            ));
        }
    }
    for p in &procs {
        if let Some(tool) = crate::catalog::remote_tools::by_exe(&p.name) {
            found.entry(tool.name).or_default().push(format!(
                "process {} (pid {}) [session {}]",
                p.name, p.pid, p.session
            ));
        }
    }
    for r in &rules {
        if !r.enabled || !r.inbound {
            continue;
        }
        let hit = crate::catalog::fw_rules::classify(&r.name, &r.group, &r.app, &r.service);
        let tool = crate::catalog::remote_tools::by_text(&r.name)
            .or_else(|| {
                let base = r.app.rsplit(['\\', '/']).next().unwrap_or("");
                crate::catalog::remote_tools::by_exe(base)
            })
            .or_else(|| crate::catalog::remote_tools::by_text(&r.app));
        if tool.is_some() || hit == Some(crate::catalog::fw_rules::RuleKind::RemoteControl) {
            let name = tool.map(|t| t.name).unwrap_or("未知远控软件");
            found.entry(name).or_default().push(format!(
                "inbound firewall rule \"{}\" [{}] → {}",
                r.name,
                r.profiles_text(),
                r.app
            ));
        }
    }
    // autoruns
    for (hive, path) in [
        (Root::Lm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (Root::Cu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ] {
        for (name, val) in reg::enum_values(hive, path) {
            if let crate::sys::reg::REG_SZ | crate::sys::reg::REG_EXPAND_SZ =
                crate::sys::reg::kind(&val)
            {
                let data: Vec<u16> = val
                    .bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let s = String::from_utf16_lossy(&data);
                if let Some(tool) = crate::catalog::remote_tools::by_text(&name)
                    .or_else(|| crate::catalog::remote_tools::by_text(&s))
                {
                    found.entry(tool.name).or_default().push(format!(
                        "autorun {}\\{} → {}",
                        if hive == Root::Lm { "HKLM" } else { "HKCU" },
                        name,
                        s.trim_end_matches('\0')
                    ));
                }
            }
        }
    }
    if found.is_empty() {
        return Ok(vec![ctx.ok(t!("没有发现第三方远控软件（服务/进程/防火墙规则/自启动）", "No third-party remote-control software found (services, processes, firewall rules, autoruns)"))]);
    }
    let mut out = Vec::new();
    for (name, ev) in found {
        let mut f = ctx.finding(
            Severity::Info,
            tf!(
                "检测到远控软件：{}",
                "Remote-control software found: {}",
                name
            ),
        );
        f.detail = t!("这类软件能远程控制本机。若为你本人使用，请设置强无人值守密码、开启双因素认证、保持升级；若你不认识它，请立即卸载并检查是否已被他人控制。", "Software like this can control the PC remotely. If you use it, set a strong unattended password, enable two-factor authentication and keep it updated; if you do not recognise it, uninstall it and check whether someone else has access.");
        f.evidence = ev;
        f.advice = t!("在设置中确认“无人值守/固定密码”足够强，并开启“仅允许本机确认”或白名单之类的安全选项；不用时退出并关闭自启动。", "In its settings make sure the unattended/fixed password is strong and enable options like 'only allow with local confirmation' or a device whitelist; close it and turn off autostart when not in use.");
        out.push(f);
    }
    Ok(out)
}
