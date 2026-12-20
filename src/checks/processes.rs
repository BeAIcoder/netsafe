//! Domain "processes & network": signatures of running programs, suspicious command lines,
//! listening ports and their owners, active connections, hosts file / DNS / proxy / LLMNR / NetBIOS.
use std::collections::{BTreeMap, HashMap};

use anyhow::Result;

use crate::catalog::patterns::suspicious_hits;
use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::cmdline::{is_under_windows, is_user_area};
use crate::sys::ports;
use crate::sys::process::{self, Sig};
use crate::sys::reg::{self, Root};
use crate::sys::wmi::RowExt;
use crate::{t, tf};

/// Ports that are commonly attacked when exposed (FTP, Telnet, LPD, databases, message brokers,
/// WinRM, Docker API). RDP / SSH / VNC have their own checks.
const RISKY_PORTS: &[u16] = &[
    21, 23, 515, 1433, 1521, 2375, 2376, 3306, 5432, 6379, 8500, 9200, 11211, 27017, 5985, 5986,
];

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "proc_signature",
        Domain::Processes,
        5,
        false,
        || {
            t!(
                "运行中进程的签名与来源",
                "Signatures and origin of running processes"
            )
        },
        proc_signature,
    );
    add(
        v,
        "proc_cmdline",
        Domain::Processes,
        2,
        false,
        || t!("可疑的进程命令行", "Suspicious process command lines"),
        proc_cmdline,
    );
    add(
        v,
        "ports_listen",
        Domain::Processes,
        2,
        false,
        || t!("监听端口及属主进程", "Listening ports and owning processes"),
        ports_listen,
    );
    add(
        v,
        "outbound_conns",
        Domain::Processes,
        1,
        false,
        || t!("当前对外连接", "Active outbound connections"),
        outbound_conns,
    );
    add(
        v,
        "net_config",
        Domain::Processes,
        2,
        false,
        || {
            t!(
                "hosts / DNS / 代理 / 名称解析",
                "hosts, DNS, proxy, name resolution"
            )
        },
        net_config,
    );
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() > n {
        format!("{}…", s.chars().take(n).collect::<String>())
    } else {
        s.to_string()
    }
}

fn process_map(ctx: &mut Ctx) -> Result<Vec<process::Proc>> {
    let w = ctx.wmi()?;
    process::list(w)
}

fn proc_signature(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let procs = process_map(ctx)?;
    // path (lower) -> (pids, name, path, signature description, company, signer)
    type UnsignedProc = (Vec<u32>, String, String, String, String, String);
    let mut unsigned: BTreeMap<String, UnsignedProc> = BTreeMap::new();
    let mut user_area: Vec<String> = Vec::new();
    let mut signed = 0usize;
    let mut system = 0usize;
    let me = std::process::id();
    for p in &procs {
        if p.pid == me {
            continue; // NetSafe itself is not signed
        }
        let path = p.path.trim();
        if path.is_empty() {
            system += 1;
            continue;
        }
        if is_under_windows(path) {
            system += 1;
            continue;
        }
        if is_user_area(path) {
            user_area.push(format!("{} (pid {}) → {}", p.name, p.pid, path));
        }
        let sig = process::verify_cached(path, true);
        match sig.sig {
            Sig::None | Sig::Invalid => {
                let e = unsigned.entry(path.to_ascii_lowercase()).or_insert((
                    vec![],
                    p.name.clone(),
                    path.to_string(),
                    format!("{:?} (0x{:08X})", sig.sig, sig.code as u32),
                    sig.company.clone(),
                    sig.signer.clone(),
                ));
                e.0.push(p.pid);
            }
            _ => signed += 1,
        }
    }
    let mut out = Vec::new();
    for (_, (pids, name, path, desc, company, signer)) in unsigned {
        let mut f = ctx.review(
            Severity::Medium,
            tf!(
                "无有效签名的进程：{}",
                "Process without a valid signature: {}",
                name
            ),
        );
        f.detail = t!("正在运行的进程来自 Windows 目录之外，且可执行文件没有有效数字签名（可能被篡改，或本来就是脚本/绿色软件）。请确认它属于你信任并安装的软件；不确定时可在任务管理器中结束它并查杀。", "A running process comes from outside the Windows directory and its executable has no valid signature (tampered, or a script/portable program). Confirm it belongs to software you trust; if unsure end it in Task Manager and scan.");
        f.evidence = vec![format!(
            "{} | pid {:?} | signature: {} | company: {} | signer: {}",
            path,
            pids,
            desc,
            if company.is_empty() {
                "-"
            } else {
                company.as_str()
            },
            if signer.is_empty() {
                "-"
            } else {
                signer.as_str()
            }
        )];
        f.advice = t!("无签名不等于恶意，但需要你能认领：在 任务管理器 → 详细信息 中右键“打开文件所在的位置”查看来源。", "Unsigned is not the same as malicious, but you should recognise it: in Task Manager -> Details right-click 'Open file location' to see where it comes from.");
        out.push(f);
    }
    if !user_area.is_empty() {
        let mut f = ctx.finding(
            Severity::Info,
            tf!(
                "{n} 个进程从用户可写目录运行",
                "{n} processes run from user-writable directories",
                n = user_area.len()
            ),
        );
        f.detail = t!("AppData/Temp 等目录下的程序很常见（商店应用、Electron 软件、自动更新器），它们更容易被替换；出现不认识的名称时请留意。", "Programs under AppData/Temp are common (Store apps, Electron software, updaters) and easier to replace; watch for names you do not recognise.");
        f.evidence = user_area.into_iter().take(30).collect();
        out.push(f);
    }
    if !out.iter().any(|f| f.severity == Severity::Medium) {
        let mut ok = ctx.ok(tf!(
            "{n} 个非系统进程均有有效签名（另有 {m} 个受保护/系统进程）",
            "{n} non-system processes are validly signed ({m} protected/system processes)",
            n = signed,
            m = system
        ));
        ok.evidence = vec![format!(
            "signed: {signed}, system/protected: {system}, total processes: {}",
            procs.len()
        )];
        out.insert(0, ok);
    }
    Ok(out)
}

fn proc_cmdline(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let procs = process_map(ctx)?;
    let me = std::process::id();
    let mut out = Vec::new();
    for p in &procs {
        if p.pid == me {
            continue;
        }
        let name_lower = p.name.to_ascii_lowercase();
        if let Some(rat) = crate::catalog::patterns::rat_name(&name_lower) {
            let mut f = ctx.finding(
                Severity::High,
                tf!(
                    "进程名匹配已知远控木马/窃密家族：{} (PID {})",
                    "Process name matches a known RAT / stealer family: {} (PID {})",
                    p.name,
                    p.pid
                ),
            );
            f.detail = t!("该进程名与已知的远控木马或信息窃取家族（如 Nanocore、Remcos、AgentTesla 等）特征匹配。恶意软件也可能伪装或随机改名，请结合文件路径、签名与命令行核实。", "This process name matches a known remote-access trojan or stealer family (Nanocore, Remcos, AgentTesla ...). Malware may also rename itself, so verify with the path, signature and command line.");
            f.evidence = vec![
                format!(
                    "process: {} (pid {}) | matched family keyword: {rat}",
                    p.name, p.pid
                ),
                format!(
                    "path: {}",
                    if p.path.is_empty() {
                        "(protected)"
                    } else {
                        p.path.as_str()
                    }
                ),
                format!("cmdline: {}", truncate(&p.cmdline, 260)),
            ];
            f.advice = t!("先断开网络，结束该进程，用 Windows Defender 离线/完整扫描；检查自启动项、计划任务与账户变化，并修改常用密码。若确认是误报（例如安全分析工具），请核对来源。", "Disconnect from the network, end the process, run a Windows Defender offline/full scan, review autoruns, scheduled tasks and accounts, and change passwords. If it is a false positive (e.g. a security analysis tool), verify its origin.");
            out.push(f);
            continue;
        }
        if p.cmdline.is_empty() {
            continue;
        }
        let lower = p.cmdline.to_ascii_lowercase();
        let hits: Vec<crate::catalog::patterns::Hit> = suspicious_hits(&lower)
            .into_iter()
            .filter(|h| h.strong)
            .collect();
        if hits.is_empty() {
            continue;
        }
        let labels: Vec<&str> = hits.iter().map(|h| h.label).collect();
        let mut f = ctx.finding(
            Severity::High,
            tf!(
                "可疑的命令行：{} (PID {})",
                "Suspicious command line: {} (PID {})",
                p.name,
                p.pid
            ),
        );
        f.detail = t!("正在运行的进程命令行包含脚本编码执行、下载执行或破坏性命令等特征。正规软件很少这样启动；请确认它的来源，必要时结束进程并检查自启动项和计划任务。", "A running process has encoded script execution, download cradle or destructive-command features on its command line. Legitimate software rarely starts like this; confirm where it came from and, if in doubt, end it and check autostart entries and scheduled tasks.");
        f.evidence = vec![
            format!("cmdline: {}", truncate(&p.cmdline, 300)),
            format!("matched: {}", labels.join("; ")),
            format!(
                "path: {}",
                if p.path.is_empty() {
                    "(protected)"
                } else {
                    p.path.as_str()
                }
            ),
            format!("parent pid: {} | session: {}", p.ppid, p.session),
        ];
        out.push(f);
    }
    if out.is_empty() {
        out.push(ctx.ok(t!("未发现可疑的命令行特征（编码执行 / 下载 / 破坏性命令）", "No suspicious command-line patterns (encoded execution, downloaders, destructive commands)")));
    }
    Ok(out)
}

fn ports_listen(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let listeners = ports::endpoints(true)?;
    let procs = process_map(ctx)?;
    let by_pid: HashMap<u32, (String, String)> = procs
        .iter()
        .map(|p| (p.pid, (p.name.clone(), p.path.clone())))
        .collect();
    let mut risky: Vec<String> = Vec::new();
    let mut user_area: Vec<String> = Vec::new();
    let mut third: Vec<String> = Vec::new();
    let mut system: Vec<String> = Vec::new();
    let mut udp_count = 0usize;
    for r in listeners.iter().filter(|r| !r.loopback_only()) {
        let (pname, ppath) = by_pid
            .get(&r.pid)
            .cloned()
            .unwrap_or_else(|| ("?".to_string(), String::new()));
        let line = format!(
            "{} {}:{} → {} (pid {})",
            r.proto, r.local_addr, r.local_port, pname, r.pid
        );
        if r.proto == "UDP" {
            udp_count += 1;
            continue;
        }
        if RISKY_PORTS.contains(&r.local_port) || (5900..=5905).contains(&r.local_port) {
            risky.push(format!("port {} — {}", r.local_port, line));
        }
        if !ppath.is_empty() && is_user_area(&ppath) {
            user_area.push(format!("{line} — {}", ppath));
        } else if !ppath.is_empty() && !is_under_windows(&ppath) {
            third.push(format!("{line} — {}", ppath));
        } else {
            system.push(line);
        }
    }
    let mut out = Vec::new();
    if !risky.is_empty() {
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "{n} 个常见高风险端口对所有网卡开放",
                "{n} commonly attacked ports are listening on all interfaces",
                n = risky.len()
            ),
        );
        f.detail = t!("数据库、远程管理、消息队列等服务的默认端口对所有网卡开放：同一局域网（或端口被转发时的公网）都能直接尝试连接。如不需要远程访问，请让服务只监听 127.0.0.1 或在防火墙中阻止入站。", "Default ports of databases, remote administration or message brokers are open on every interface: the LAN (or the internet if the port is forwarded) can try to connect. If remote access is not needed, bind the service to 127.0.0.1 or block inbound in the firewall.");
        f.evidence = risky.into_iter().take(15).collect();
        out.push(f);
    }
    if !user_area.is_empty() {
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "{n} 个用户目录下的程序正在对局域网监听端口",
                "{n} programs from user-writable directories listen on LAN interfaces",
                n = user_area.len()
            ),
        );
        f.detail = t!("这些监听端口的程序放在普通用户可写的位置（AppData/Temp 等）。常见于开发服务器、本地 AI 服务（Jupyter、Ollama、Node/Python 脚本）；请确认是你在用。如果只在用，建议让它只监听 127.0.0.1，或结束它。", "These programs listening on ports live in user-writable locations (AppData/Temp): common for dev servers and local AI services (Jupyter, Ollama, Node/Python scripts). Confirm you are using them; if so, bind them to 127.0.0.1 or stop them.");
        f.evidence = user_area.into_iter().take(15).collect();
        out.push(f);
    }
    if !third.is_empty() {
        let mut f = ctx.finding(
            Severity::Info,
            tf!(
                "{n} 个第三方程序（Program Files）监听的端口",
                "{n} ports listened on by third-party programs (Program Files)",
                n = third.len()
            ),
        );
        f.evidence = third.into_iter().take(15).collect();
        out.push(f);
    }
    if out.iter().all(|f| f.severity != Severity::Medium) {
        let mut ok = ctx.ok(tf!("没有高风险端口或用户目录程序对局域网开放（系统服务监听 {n} 个 TCP / {udp_count} 个 UDP）", "No risky port or user-directory program is open to the LAN ({n} system TCP / {udp_count} UDP listeners)", n = system.len()));
        system.sort();
        ok.evidence = system.into_iter().take(14).collect();
        out.insert(0, ok);
    }
    Ok(out)
}

fn outbound_conns(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let all = ports::endpoints(false)?;
    let procs = process_map(ctx)?;
    let by_pid: HashMap<u32, (String, String)> = procs
        .iter()
        .map(|p| (p.pid, (p.name.clone(), p.path.clone())))
        .collect();
    let mut per: BTreeMap<u32, (usize, Vec<String>)> = BTreeMap::new();
    let mut total = 0usize;
    for r in all
        .iter()
        .filter(|r| r.proto == "TCP" && r.state == "ESTABLISHED")
    {
        total += 1;
        let e = per.entry(r.pid).or_insert((0, vec![]));
        e.0 += 1;
        let remote = format!("{}:{}", r.remote_addr, r.remote_port);
        if e.1.len() < 2 && !e.1.contains(&remote) {
            e.1.push(remote);
        }
    }
    let mut lines = Vec::new();
    for (pid, (cnt, remotes)) in per {
        let (name, path) = by_pid
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| ("?".into(), String::new()));
        if pid == 0 || pid == 4 || is_under_windows(&path) {
            continue;
        }
        lines.push(format!(
            "{name} (pid {pid}): {cnt} conn(s) → {}",
            remotes.join(", ")
        ));
    }
    let mut out = Vec::new();
    if lines.is_empty() {
        let f = ctx.ok(tf!(
            "当前 {total} 个已建立的对外连接均来自系统进程",
            "All {total} established outbound connections belong to system processes"
        ));
        out.push(f);
    } else {
        let mut f = ctx.finding(
            Severity::Info,
            tf!(
                "{n} 个第三方进程有活动的外部连接",
                "{n} third-party processes have active outbound connections",
                n = lines.len()
            ),
        );
        f.detail = t!("这里只列出“谁在连外面”的摘要；正常的浏览器、聊天和同步软件都会出现。发现陌生进程名时再深入排查。", "This is only a summary of who is connected; browsers, chat and sync software normally appear here. Only dig deeper when a process name looks unfamiliar.");
        f.evidence = lines.into_iter().take(25).collect();
        if let Some(last) = out.last_mut() {
            last.title = last.title.clone();
        }
        out.insert(0, f);
    }
    Ok(out)
}

fn read_hosts() -> (Vec<String>, Vec<String>) {
    // (blocking entries count, redirect lines)
    let path = format!(
        r"{}\System32\drivers\etc\hosts",
        crate::sys::sysinfo::windows_dir()
    );
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let mut redirects = Vec::new();
    let mut blocked = 0usize;
    for line in text.lines() {
        let l = line.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        let mut it = l.split_whitespace();
        let ip = match it.next() {
            Some(x) => x,
            None => continue,
        };
        let names: Vec<&str> = it.collect();
        if names.is_empty() || (!ip.contains('.') && !ip.contains(':')) {
            continue;
        }
        let is_block = matches!(
            ip,
            "0.0.0.0" | "127.0.0.1" | "::1" | "::" | "0:0:0:0:0:0:0:0"
        );
        if is_block {
            blocked += 1;
        } else {
            redirects.push(format!("{ip} → {}", names.join(" ")));
        }
    }
    (vec![format!("{blocked} blocking entries")], redirects)
}

fn net_config(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut out: Vec<Finding> = Vec::new();
    let (block_lines, redirects) = read_hosts();
    if !redirects.is_empty() {
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "hosts 文件把 {n} 个域名指向了指定 IP",
                "The hosts file maps {n} names to specific IP addresses",
                n = redirects.len()
            ),
        );
        f.detail = t!("hosts 文件里的重定向会覆盖正常 DNS 解析：可能是你自己配的（内网测试），也可能是恶意软件/激活工具劫持了更新服务器或安全厂商域名。", "Entries in the hosts file override DNS: you may have added them (internal testing), or malware/activation tools may have hijacked update servers or security vendor domains.");
        f.evidence = redirects.into_iter().take(15).collect();
        f.advice = t!("用管理员记事本打开 C:\\Windows\\System32\\drivers\\etc\\hosts 检查每一条是否是你自己添加的。", "Open C:\\Windows\\System32\\drivers\\etc\\hosts as administrator and check that each line is something you added.");
        out.push(f);
    }

    // DNS / gateway / active adapters
    let w = ctx.wmi()?;
    let rows = w.query_lossy("SELECT Description, DNSServerSearchOrder, DefaultIPGateway, IPAddress, DHCPEnabled FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=TRUE");
    let mut ev = Vec::new();
    let mut local_dns = false;
    for r in &rows {
        let desc = r.s("Description").unwrap_or_default();
        let dns = r.arr_str("DNSServerSearchOrder");
        let gw = r.arr_str("DefaultIPGateway");
        let ips = r.arr_str("IPAddress");
        if dns.iter().any(|d| d == "127.0.0.1" || d == "::1") {
            local_dns = true;
        }
        ev.push(format!("{desc}: ip={:?} gw={:?} dns={:?}", ips, gw, dns));
    }

    // Proxies (per loaded user)
    let mut proxies: Vec<String> = Vec::new();
    let isp = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let mut hives: Vec<(Root, String, String)> = Vec::new();
    let sids = reg::loaded_user_sids();
    if sids.is_empty() {
        hives.push((Root::Cu, String::new(), "HKCU".into()));
    } else {
        for s in sids {
            hives.push((Root::U, format!("{s}\\"), format!("HKU\\{s}")));
        }
    }
    for (hive, prefix, label) in &hives {
        let path = format!("{prefix}{isp}");
        if reg::get_u32_opt(*hive, &path, "ProxyEnable") == Some(1) {
            let server = reg::get_string_opt(*hive, &path, "ProxyServer").unwrap_or_default();
            if !server.trim().is_empty() {
                proxies.push(format!(
                    "{label}: ProxyEnable=1 ProxyServer={server} Override={}",
                    reg::get_string_opt(*hive, &path, "ProxyOverride").unwrap_or_default()
                ));
            }
        }
        if let Some(pac) = reg::get_string_opt(*hive, &path, "AutoConfigURL") {
            if !pac.trim().is_empty() {
                proxies.push(format!("{label}: AutoConfigURL={pac}"));
            }
        }
    }
    if !proxies.is_empty() {
        let mut f = ctx.finding(
            Severity::Info,
            t!("已配置系统代理 / PAC", "A system proxy / PAC is configured"),
        );
        f.detail = t!("浏览器流量会经过所列的代理服务器。代理软件（Clash 等）或企业策略都会这样配置；如果不是你自己设置的，请检查。", "Browser traffic goes through the listed proxy. Proxy tools (Clash etc.) or corporate policy configure this; if you did not set it up, investigate.");
        f.evidence = proxies;
        out.push(f);
    }
    if !ev.is_empty() {
        let mut f = ctx.finding(
            Severity::Info,
            t!(
                "网络配置（DNS / 网关 / hosts）",
                "Network configuration (DNS, gateway, hosts)"
            ),
        );
        f.evidence = ev;
        f.evidence.extend(block_lines);
        f.evidence.push(format!(
            "local DNS proxy (127.0.0.1) configured: {local_dns}"
        ));
        out.push(f);
    }

    // LLMNR / mDNS / NetBIOS
    let mut spoof: Vec<String> = Vec::new();
    let multicast = reg::get_u32_opt(
        Root::Lm,
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "EnableMulticast",
    );
    let mdns = reg::get_u32_opt(
        Root::Lm,
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        "EnableMDNS",
    );
    if multicast != Some(0) {
        spoof.push(format!(
            "EnableMulticast = {multicast:?} (absent = LLMNR on)"
        ));
    }
    let nbt_root = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces";
    for iface in reg::enum_keys(Root::Lm, nbt_root) {
        let v = reg::get_u32_opt(Root::Lm, &format!(r"{nbt_root}\{iface}"), "NetbiosOptions");
        if v != Some(2) {
            spoof.push(format!(
                "{iface}\\NetbiosOptions = {v:?} (absent/0 = NetBIOS over TCP/IP on)"
            ));
        }
    }
    if spoof.is_empty() {
        let mut f = ctx.ok(t!(
            "LLMNR 多播与 NetBIOS over TCP/IP 均已禁用（防局域网名称投毒）",
            "LLMNR multicast and NetBIOS over TCP/IP are disabled (no name-poisoning surface)"
        ));
        f.evidence = vec![format!("EnableMulticast = 0, EnableMDNS = {mdns:?}")];
        out.push(f);
    } else {
        let mut f = ctx.finding(
            Severity::Low,
            t!(
                "LLMNR / NetBIOS 名称解析仍启用（可被局域网投毒）",
                "LLMNR / NetBIOS name resolution is still enabled (LAN poisoning possible)"
            ),
        );
        f.detail = t!("LLMNR 和 NetBIOS 名称服务会在局域网内广播查询，同网段的攻击者可以抢先应答，把共享路径、更新服务器等引到自己机器上（Responder 类攻击）。DNS 已足够解析时建议关闭。", "LLMNR and NetBIOS broadcast name queries on the LAN; an attacker on the same segment can answer first and redirect share paths or update servers (Responder-style attacks). Disable them when DNS is sufficient.");
        f.evidence = spoof;
        f.fix = Some("name_resolution_harden".into());
        out.push(f);
    }
    Ok(out)
}
