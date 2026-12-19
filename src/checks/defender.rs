//! Domain "antivirus & protection": Defender status, policies that disable it, its services and
//! drivers, threat history, SmartScreen / Mark-of-the-Web, third-party antivirus registration.
use anyhow::Result;

use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::reg::{self, Root};
use crate::sys::scm;
use crate::sys::wmi::{Row, RowExt, DEFENDER, SECURITY_CENTER};
use crate::{t, tf};

const POLICIES: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
const WD_RT: &str = r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection";

pub fn register(v: &mut Vec<CheckDef>) {
    add(v, "defender_status", Domain::Defender, 2, false, || t!("Defender 实时防护与病毒库", "Defender real-time protection and signatures"), status);
    add(v, "defender_policy", Domain::Defender, 1, false, || t!("禁用 Defender 的策略与排除项", "Policies disabling Defender and exclusions"), policy);
    add(v, "defender_services", Domain::Defender, 1, false, || t!("Defender 服务与驱动启动类型", "Defender services and drivers"), services);
    add(v, "defender_history", Domain::Defender, 1, false, || t!("Defender 威胁历史", "Defender threat history"), history);
    add(v, "smartscreen", Domain::Defender, 1, false, || t!("SmartScreen 与下载来源标记", "SmartScreen and download warnings"), smartscreen);
    add(v, "other_av", Domain::Defender, 1, false, || t!("第三方杀毒软件注册", "Third-party antivirus registration"), other_av);
}

/// Names of non-Defender antivirus products Windows currently reports as enabled.
fn active_third_party_av() -> Vec<String> {
    let rows = crate::sys::wmi::query_ns(SECURITY_CENTER, "SELECT displayName, productState FROM AntiVirusProduct").unwrap_or_default();
    let mut out = vec![];
    for r in &rows {
        let name = r.s("displayName").unwrap_or_default();
        let state = r.u("productState").unwrap_or(0);
        let on = state & 0x1000 != 0;
        if on && !name.to_ascii_lowercase().contains("defender") && !name.is_empty() {
            out.push(name);
        }
    }
    out
}

fn status(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let w = match ctx.wmi_ns(DEFENDER) {
        Ok(w) => w,
        Err(e) => {
            tracing::debug!("Defender WMI namespace: {e:#}");
            return Ok(ctx.skipped(t!("Defender 管理接口不可用（未安装 Defender 或系统版本不含该接口）。", "The Defender management interface is not available (Defender not installed or not part of this Windows edition).")));
        }
    };
    let row = match w.query_lossy("SELECT * FROM MSFT_MpComputerStatus").into_iter().next() {
        Some(r) => r,
        None => return Ok(ctx.skipped(t!("无法读取 Defender 状态。", "Defender status could not be read."))),
    };
    let av = row.b("AntivirusEnabled").unwrap_or(false);
    let rt = row.b("RealTimeProtectionEnabled").unwrap_or(false);
    let bm = row.b("BehaviorMonitorEnabled").unwrap_or(false);
    let ioav = row.b("IoavProtectionEnabled").unwrap_or(false);
    let svc = row.b("AMServiceEnabled").unwrap_or(true);
    let tamper = row.b("IsTamperProtected").unwrap_or(false);
    let mode = row.s("AMRunningMode").unwrap_or_default();
    let sig_age = row.i("AntivirusSignatureAge");
    let sig_ver = row.s("AntivirusSignatureVersion").unwrap_or_default();
    let engine = row.s("AMEngineVersion").unwrap_or_default();
    let product = row.s("AMProductVersion").unwrap_or_default();
    let sig_time = row.get_val("AntivirusSignatureLastUpdated").and_then(|v| v.dt()).map(|d| d.format("%Y-%m-%d %H:%M").to_string()).unwrap_or_default();

    let mut out = Vec::new();
    if !av || !rt {
        let third = active_third_party_av();
        if !third.is_empty() && !av {
            let mut f = ctx.finding(Severity::Info, tf!("Defender 由第三方杀毒软件接管（{}）", "Defender is taken over by third-party antivirus ({})", third.join(", ")));
            f.detail = t!("系统里安装了正在工作的第三方杀毒软件，Windows Defender 退居被动。请确认这是你自己安装的。", "A third-party antivirus product is active, so Windows Defender stays passive. Confirm that you installed it yourself.");
            f.evidence = vec![format!("AntivirusEnabled = {av}, RealTimeProtectionEnabled = {rt}, AMRunningMode = {mode}")];
            return Ok(vec![f]);
        }
        let mut f = ctx.finding(Severity::Critical, t!("Windows Defender 实时防护已关闭", "Windows Defender real-time protection is off"));
        f.detail = t!("系统没有其他正在工作的第三方杀毒软件，而 Defender 的实时防护处于关闭状态：新出现的病毒、木马文件不会被拦截。", "No third-party antivirus is active and Defender's real-time protection is off: new malware files are not intercepted.");
        f.evidence = vec![
            format!("AntivirusEnabled = {av}"),
            format!("RealTimeProtectionEnabled = {rt}"),
            format!("BehaviorMonitorEnabled = {bm}"),
            format!("IoavProtectionEnabled = {ioav}"),
            format!("AMRunningMode = {mode}"),
        ];
        f.advice = t!("启用 Defender 实时防护并重启（如策略键被删除后仍被关闭，请检查是否有安全软件注册）。", "Turn Defender real-time protection back on and restart. If it stays off after the policy values are removed, check for other registered security software.");
        f.fix = Some("defender_enable".into());
        out.push(f);
        // still report the remaining details below as one combined finding
        return Ok(out);
    }

    // Core status is on; report details.
    let age_text = match sig_age {
        Some(a) if a >= 0 => {
            if a == 0 {
                t!("今天更新", "updated today")
            } else {
                tf!("{n} 天前更新", "{n} days old", n = a)
            }
        }
        _ => t!("更新时间未知", "age unknown"),
    };
    let mut ok = ctx.ok(t!("Defender 实时防护运行中", "Defender real-time protection is running"));
    ok.evidence = vec![
        format!("{}: {} {} | {}", t!("引擎 / 平台", "Engine / platform"), engine, product, format!("AMRunningMode = {mode}")),
        format!("{}: {} ({age_text})", t!("病毒库", "Signatures"), sig_ver),
        format!("{}: {}", t!("更新时间", "Updated"), if sig_time.is_empty() { "-".into() } else { sig_time.clone() }),
        format!("RealTime={rt} Behavior={bm} IOAV={ioav} AMService={svc}"),
    ];
    out.push(ok);

    if !bm {
        let mut f = ctx.finding(Severity::Medium, t!("Defender 行为监控已关闭", "Defender behaviour monitoring is off"));
        f.fix = Some("defender_enable".into());
        out.push(f);
    }
    if !ioav {
        let mut f = ctx.finding(Severity::Medium, t!("Defender 下载/附件扫描（IOAV）已关闭", "Defender IOAV protection is off"));
        f.fix = Some("defender_enable".into());
        out.push(f);
    }
    if !svc {
        let mut f = ctx.finding(Severity::High, t!("Defender 服务未就绪（AMServiceEnabled = false）", "Defender service is not ready (AMServiceEnabled = false)"));
        f.fix = Some("defender_enable".into());
        out.push(f);
    }
    match sig_age {
        Some(age) if age > 30 => {
            let mut f = ctx.finding(Severity::Medium, tf!("Defender 病毒库已过期 {age} 天", "Defender signatures are {age} days old"));
            f.detail = t!("超过 30 天没有更新病毒库，新出现的恶意软件可能无法识别。", "Signatures have not been updated for more than 30 days; new malware may not be recognised.");
            f.evidence = vec![format!("AntivirusSignatureVersion = {sig_ver}, age = {age} days, last = {sig_time}")];
            f.fix = Some("defender_update".into());
            out.push(f);
        }
        Some(age) if age > 7 => {
            let mut f = ctx.finding(Severity::Low, tf!("Defender 病毒库 {age} 天未更新", "Defender signatures not updated for {age} days"));
            f.evidence = vec![format!("AntivirusSignatureVersion = {sig_ver}, last = {sig_time}")];
            f.fix = Some("defender_update".into());
            out.push(f);
        }
        None => {
            let mut f = ctx.finding(Severity::Low, t!("无法读取 Defender 病毒库更新时间", "Defender signature age could not be read"));
            f.fix = Some("defender_update".into());
            out.push(f);
        }
        _ => {}
    }
    if tamper {
        // fine; noted as evidence on the OK line
        if let Some(last) = out.first_mut() {
            last.evidence.push(format!("{}: {}", t!("篡改防护", "Tamper protection"), "on"));
        }
    } else {
        let mut f = ctx.finding(Severity::Low, t!("Defender 篡改防护未开启", "Defender tamper protection is off"));
        f.detail = t!("篡改防护防止病毒或脚本关闭 Defender、修改排除项。它不能在程序里自动打开，需要在 Windows 安全中心手动开启。", "Tamper protection stops malware and scripts from turning Defender off or changing exclusions. It cannot be switched on by a program; it has to be enabled by hand in Windows Security.");
        f.evidence = vec!["IsTamperProtected = false".into()];
        f.manual = vec![t!("打开 Windows 安全中心 → 病毒和威胁防护 → 管理设置 → 打开“篡改防护”。", "Open Windows Security -> Virus & threat protection -> Manage settings -> turn Tamper protection on.")];
        out.push(f);
    }
    Ok(out)
}

fn read_disables(root: Root, path: &str, names: &[&str], found: &mut Vec<String>) {
    for n in names {
        if let Some(v) = reg::get_u32_opt(root, path, n) {
            if v != 0 {
                found.push(format!("{}\\{} = {v}", path, n));
            }
        }
    }
}

fn policy(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut disables = Vec::new();
    read_disables(Root::Lm, POLICIES, &["DisableAntiSpyware", "DisableAntiVirus"], &mut disables);
    let rt_names = ["DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableOnAccessProtection", "DisableIOAVProtection", "DisableScanOnRealtimeEnable"];
    read_disables(Root::Lm, &format!(r"{POLICIES}\Real-Time Protection"), &rt_names, &mut disables);
    read_disables(Root::Lm, WD_RT, &rt_names, &mut disables);

    let mut out = Vec::new();
    if disables.is_empty() {
        let mut f = ctx.ok(t!("未发现禁用 Defender 的策略或注册表项", "No policy or registry value disables Defender"));
        if let Some(v) = reg::get_u32_opt(Root::Lm, &format!(r"{POLICIES}\SmartScreen"), "EnableSmartScreen") {
            f.evidence.push(format!("Policies\\...\\Defender\\SmartScreen\\EnableSmartScreen = {v}"));
        }
        out.push(f);
    } else {
        let mut f = ctx.finding(Severity::High, tf!("发现 {n} 个禁用 Defender 的策略/注册表项", "{n} policy or registry values disable Defender", n = disables.len()));
        f.detail = t!("这些值会让 Windows Defender 的实时防护、行为监控或下载扫描失效，常见于“优化工具”、激活脚本或恶意软件。", "These values switch off Defender real-time protection, behaviour monitoring or download scanning. They are commonly written by 'optimiser' tools, activation scripts or malware.");
        f.evidence = disables.clone();
        f.advice = t!("删除这些值并在 Windows 安全中心确认篡改防护已开启。", "Remove these values and confirm in Windows Security that tamper protection is on.");
        f.fix = Some("defender_enable".into());
        out.push(f);
    }

    // exclusions (registry based; both admin and policy locations)
    let mut excl: Vec<String> = Vec::new();
    for sub in ["Paths", "Extensions", "Processes", "IPAddresses"] {
        for base in [r"SOFTWARE\Microsoft\Windows Defender\Exclusions", r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions"] {
            let path = format!(r"{base}\{sub}");
            for (name, _) in reg::enum_values(Root::Lm, &path) {
                if !name.is_empty() {
                    excl.push(format!("{sub}: {name}"));
                }
            }
        }
    }
    if !excl.is_empty() {
        let mut f = ctx.finding(Severity::Low, tf!("Defender 存在 {n} 个排除项", "Defender has {n} exclusions", n = excl.len()));
        f.detail = t!("被排除的文件/目录/进程不会被 Defender 扫描。请确认每一条都是你自己添加的；来历不明的排除项是恶意软件常用的绕过手段。", "Excluded files, folders and processes are not scanned. Confirm every entry was added by you; exclusions you do not recognise are a common way malware stays unnoticed.");
        f.evidence = excl.iter().take(20).cloned().collect();
        if excl.len() > 20 {
            f.evidence.push(format!("... (+{} more)", excl.len() - 20));
        }
        out.push(f);
    }
    Ok(out)
}

/// `(name, expected start, severity-if-wrong, label)`
const DEFENDER_SERVICES: &[(&str, u32, &str)] = &[
    ("WinDefend", scm::AUTO_START, "high"),
    ("WdNisSvc", scm::DEMAND_START, "medium"),
    ("wscsvc", scm::AUTO_START, "high"),
    ("SecurityHealthService", scm::DEMAND_START, "medium"),
    ("WdFilter", scm::BOOT_START, "high"),
    ("WdBoot", scm::BOOT_START, "high"),
    ("WdNisDrv", scm::DEMAND_START, "medium"),
];

fn services(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut wrong = Vec::new();
    let mut summary = Vec::new();
    let mut missing = Vec::new();
    for (name, want, sev) in DEFENDER_SERVICES {
        match scm::query(name) {
            Ok(s) => {
                // WdFilter is a boot-start file system filter; System start is fine too.
                let ok = s.start == *want || (*name == "WdFilter" && s.start == scm::SYSTEM_START);
                if !ok {
                    wrong.push((name.to_string(), s.start, *want, *sev));
                }
                summary.push(format!("{name}: {} (start={})", scm::start_name(s.start), if s.running() { "running" } else { "stopped" }));
            }
            Err(_) => missing.push(name.to_string()),
        }
    }
    let mut out = Vec::new();
    if wrong.is_empty() {
        let mut f = ctx.ok(t!("Defender 服务与驱动启动类型正常", "Defender services and drivers have the right start type"));
        f.evidence = summary;
        if !missing.is_empty() {
            f.evidence.push(format!("not installed: {}", missing.join(", ")));
        }
        out.push(f);
    } else {
        let mut f = ctx.finding(Severity::High, tf!("有 {n} 个 Defender 服务/驱动的启动类型被改动", "{n} Defender services or drivers have an altered start type", n = wrong.len()));
        f.detail = t!("Defender 依赖这些服务和驱动在开机时加载（WinDefend 自动、WdFilter/WdBoot 引导启动）。被改成“禁用”或“手动”通常意味着有人或某个工具刻意让它失效。开启篡改防护时系统会阻止修改这些项。", "Defender needs these services and drivers at boot (WinDefend automatic, WdFilter/WdBoot boot-start). Being set to Disabled or Manual usually means something deliberately disabled them. With tamper protection on, Windows blocks changes to them.");
        f.evidence = wrong.iter().map(|(n, actual, want, _)| format!("{n}: {} -> {want_name}", scm::start_name(*actual), want_name = scm::start_name(*want))).collect();
        f.fix = Some("defender_enable".into());
        out.push(f);
    }
    Ok(out)
}

fn history(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let w = match ctx.wmi_ns(DEFENDER) {
        Ok(w) => w,
        Err(_) => return Ok(vec![]),
    };
    let rows = w.query_lossy("SELECT ThreatID, InitialDetectionTime, ProcessName, ActionSuccess, CleaningActionID, CurrentThreatExecutionStatusID, Resources FROM MSFT_MpThreatDetection");
    if rows.is_empty() {
        return Ok(vec![ctx.ok(t!("没有 Defender 威胁检测记录", "No Defender threat detections on record"))]);
    }
    let unresolved: Vec<&Row> = rows.iter().filter(|r| !r.b("ActionSuccess").unwrap_or(true)).collect();
    let describe = |r: &Row| -> String {
        let t = r.get_val("InitialDetectionTime").and_then(|v| v.dt()).map(|d| d.format("%Y-%m-%d %H:%M").to_string()).unwrap_or_else(|| r.s("InitialDetectionTime").unwrap_or_default());
        let res: Vec<String> = r.arr_str("Resources");
        format!(
            "{t} | ThreatID {} | {} | ActionSuccess={} | {}",
            r.i("ThreatID").unwrap_or(0),
            r.s("ProcessName").unwrap_or_default(),
            r.b("ActionSuccess").unwrap_or(false),
            res.first().cloned().unwrap_or_default()
        )
    };
    let mut out = Vec::new();
    if !unresolved.is_empty() {
        let mut f = ctx.finding(Severity::Medium, tf!("Defender 有 {n} 条未成功处置的威胁记录", "Defender has {n} detections that were not remediated", n = unresolved.len()));
        f.detail = t!("这些记录显示 Defender 检测到了恶意软件但没有成功清除（可能是正在运行的文件或权限不足）。请打开 Windows 安全中心 → 病毒和威胁防护 → 保护历史记录查看并处理。", "Defender detected malware but did not fully remove it (a running file or missing rights). Open Windows Security -> Virus & threat protection -> Protection history to review and act.");
        f.evidence = unresolved.iter().take(15).map(|r| describe(r)).collect();
        f.manual = vec![t!("在 Windows 安全中心查看“保护历史记录”，必要时运行完整扫描：Start-MpScan -ScanType FullScan。", "Review Protection history in Windows Security and run a full scan if needed: Start-MpScan -ScanType FullScan.")];
        out.push(f);
    } else {
        let mut f = ctx.ok(t!("Defender 历史检测记录均已处置", "All Defender detections on record were handled"));
        f.evidence = rows.iter().take(8).map(|r| describe(r)).collect();
        out.push(f);
    }
    Ok(out)
}

fn smartscreen(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut risks: Vec<String> = Vec::new();
    let syspol = r"SOFTWARE\Policies\Microsoft\Windows\System";
    let pol_enable = reg::get_u32_opt(Root::Lm, syspol, "EnableSmartScreen");
    let explorer = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer";
    let ss_enabled = reg::get_string_opt(Root::Lm, explorer, "SmartScreenEnabled").unwrap_or_default();
    let dp_ss = reg::get_u32_opt(Root::Lm, &format!(r"{POLICIES}\SmartScreen"), "EnableSmartScreen");
    if let Some(0) = dp_ss {
        risks.push(format!(r"{POLICIES}\SmartScreen\EnableSmartScreen = 0"));
    }
    if let Some(0) = pol_enable {
        risks.push(format!(r"{syspol}\EnableSmartScreen = 0"));
    }
    if pol_enable.is_none() && ss_enabled.eq_ignore_ascii_case("Off") {
        risks.push(format!(r"{explorer}\SmartScreenEnabled = Off"));
    }
    let ifeo = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\smartscreen.exe";
    if reg::value_exists(Root::Lm, ifeo, "Debugger") {
        risks.push(format!(r"{ifeo}\Debugger = {}", reg::get_string_opt(Root::Lm, ifeo, "Debugger").unwrap_or_default()));
    }
    for hive in [Root::Lm, Root::Cu] {
        let a = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Associations";
        if let Some(v) = reg::get_string_opt(hive, a, "LowRiskFileTypes") {
            if !v.trim().is_empty() {
                risks.push(format!("{}\\Associations\\LowRiskFileTypes = {v}", hive.display()));
            }
        }
    }
    let att = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments";
    if let Some(1) = reg::get_u32_opt(Root::Lm, att, "SaveZoneInformation") {
        risks.push(format!(r"{att}\SaveZoneInformation = 1"));
    }

    let mut out = Vec::new();
    if risks.is_empty() {
        let mut f = ctx.ok(t!("SmartScreen 与下载来源标记正常", "SmartScreen and download warnings are in place"));
        f.evidence.push(format!(
            "EnableSmartScreen(policy) = {} | SmartScreenEnabled = {} | SmartScreenPuaEnabled = {}",
            pol_enable.map(|v| v.to_string()).unwrap_or_else(|| "not set (system default on)".into()),
            if ss_enabled.is_empty() { "not set (system default on)".into() } else { ss_enabled.clone() },
            reg::get_u32_opt(Root::Lm, syspol, "SmartScreenPuaEnabled").map(|v| v.to_string()).unwrap_or_else(|| "not set".into())
        ));
        out.push(f);
    } else {
        let mut f = ctx.finding(Severity::High, t!("SmartScreen 或下载来源标记被关闭", "SmartScreen or download warnings are disabled"));
        f.detail = t!("SmartScreen 会在运行下载的未知程序前拦截，Mark-of-the-Web 让系统知道文件来自网络（Office 宏、脚本会因此受限）。上面的配置关闭了其中一道防线。", "SmartScreen blocks unknown downloaded programs before they run, and Mark-of-the-Web tells Windows a file came from the internet (Office macros and scripts respect it). The settings above turn one of these defences off.");
        f.evidence = risks;
        f.fix = Some("smartscreen_restore".into());
        out.push(f);
    }
    Ok(out)
}

fn other_av(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let rows = crate::sys::wmi::query_ns(SECURITY_CENTER, "SELECT displayName, productState, pathToSignedProductExe FROM AntiVirusProduct").unwrap_or_default();
    if rows.is_empty() {
        return Ok(vec![]);
    }
    let mut ev = Vec::new();
    let mut third = 0;
    for r in &rows {
        let name = r.s("displayName").unwrap_or_default();
        let st = r.u("productState").unwrap_or(0);
        let on = st & 0x1000 != 0;
        let uptodate = st & 0x100 != 0;
        if !name.to_ascii_lowercase().contains("defender") {
            third += 1;
        }
        ev.push(format!("{name}: {} | {}", if on { "enabled" } else { "disabled" }, if uptodate { "up to date" } else { "out of date" }));
    }
    let mut f = ctx.finding(Severity::Info, tf!("已注册的杀毒软件：{n} 个", "Registered antivirus products: {n}", n = rows.len()));
    f.evidence = ev;
    if third > 0 {
        f.detail = t!("除 Windows Defender 外还注册了第三方杀毒软件；请确认它是你自己安装且正在更新的。", "Besides Windows Defender a third-party antivirus product is registered; confirm you installed it and that it updates.");
    }
    Ok(vec![f])
}
