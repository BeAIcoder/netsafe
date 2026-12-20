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
    add(
        v,
        "defender_status",
        Domain::Defender,
        2,
        false,
        || {
            t!(
                "Defender 实时防护与病毒库",
                "Defender real-time protection and signatures"
            )
        },
        status,
    );
    add(
        v,
        "defender_policy",
        Domain::Defender,
        1,
        false,
        || {
            t!(
                "禁用 Defender 的策略与排除项",
                "Policies disabling Defender and exclusions"
            )
        },
        policy,
    );
    add(
        v,
        "defender_services",
        Domain::Defender,
        1,
        false,
        || {
            t!(
                "Defender 服务与驱动启动类型",
                "Defender services and drivers"
            )
        },
        services,
    );
    add(
        v,
        "defender_history",
        Domain::Defender,
        1,
        false,
        || t!("Defender 威胁历史", "Defender threat history"),
        history,
    );
    add(
        v,
        "smartscreen",
        Domain::Defender,
        1,
        false,
        || {
            t!(
                "SmartScreen 与下载来源标记",
                "SmartScreen and download warnings"
            )
        },
        smartscreen,
    );
    add(
        v,
        "other_av",
        Domain::Defender,
        1,
        false,
        || t!("第三方杀毒软件注册", "Third-party antivirus registration"),
        other_av,
    );
    add(
        v,
        "defender_firewall_blocks",
        Domain::Defender,
        1,
        false,
        || {
            t!(
                "阻止安全软件进程的防火墙规则",
                "Firewall rules blocking security software"
            )
        },
        firewall_blocks,
    );
    add(
        v,
        "defender_protection",
        Domain::Defender,
        2,
        false,
        || {
            t!(
                "Defender 攻击面缩减 (ASR) 与云/网络防护",
                "Defender attack surface reduction (ASR), cloud and network protection"
            )
        },
        protection,
    );
}

/// ASR rule GUIDs suggested in the report (Microsoft Defender attack surface reduction rules).
const ASR_SUGGESTIONS: &[(&str, &str)] = &[
    (
        "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2",
        "阻止凭据窃取（保护 LSASS 不被注入）",
    ),
    (
        "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550",
        "阻止来自邮件/Web 邮件的可执行内容",
    ),
    (
        "D4F940AB-401B-4EFC-AADC-AD5F3C50688A",
        "阻止 Office 应用创建子进程",
    ),
    (
        "7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C",
        "阻止 Adobe Reader 创建子进程",
    ),
    (
        "D1E49AAC-8F56-4280-B9BA-993A6D77406C",
        "阻止 PSExec / WMI 创建的进程",
    ),
    (
        "B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4",
        "阻止不受信任的 USB 设备",
    ),
    ("33DDEDF1-C6E0-47CB-833E-E391701B72F6", "阻止从安全模式重启"),
    (
        "E6DB77E5-3DF2-4CF1-B95A-636979351E5B",
        "阻止 WMI 事件订阅持久化",
    ),
];

/// Counts attack surface reduction rules that are active: action 1 = block, 2 = audit, 6 = warn.
pub fn asr_active(ids: &[String], actions: &[String]) -> usize {
    ids.iter()
        .enumerate()
        .filter(|(i, id)| {
            !id.trim().is_empty()
                && matches!(
                    actions.get(*i).and_then(|a| a.trim().parse::<u32>().ok()),
                    Some(1 | 2 | 6)
                )
        })
        .count()
}

/// Defender protection features beyond real-time protection: attack surface reduction rules,
/// cloud-delivered protection level, sample submission, network protection and controlled folder
/// access. Read-only: none of these preferences is changed automatically.
fn protection(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let w = match ctx.wmi_ns(DEFENDER) {
        Ok(w) => w,
        Err(e) => {
            return Ok(ctx.skipped(tf!(
                "Defender 管理接口不可用：{e:#}",
                "Defender management interface is unavailable: {e:#}"
            )))
        }
    };
    let rows = w.query_lossy(
        "SELECT AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions, EnableControlledFolderAccess, MAPSReporting, SubmitSamplesConsent, CloudBlockLevel, EnableNetworkProtection, PUAProtection FROM MSFT_MpPreference",
    );
    let Some(r) = rows.first() else {
        return Ok(ctx.skipped(t!(
            "无法读取 Defender 偏好设置（MSFT_MpPreference 无数据）。",
            "Defender preferences could not be read (MSFT_MpPreference returned no row)."
        )));
    };
    let ids = r.arr_str("AttackSurfaceReductionRules_Ids");
    let actions = r.arr_str("AttackSurfaceReductionRules_Actions");
    let active = asr_active(&ids, &actions);
    let maps = r.u("MAPSReporting").unwrap_or(0) as u32; // 0 off, 1 basic, 2 advanced
    let samples = r.u("SubmitSamplesConsent").unwrap_or(0) as u32; // 0 prompt, 1 safe, 2 never, 3 all
    let cloud = r.u("CloudBlockLevel").unwrap_or(0) as u32;
    let cfa = r.u("EnableControlledFolderAccess").unwrap_or(0) as u32; // 0 off, 1 block, 2 audit
    let net = r.u("EnableNetworkProtection").unwrap_or(0) as u32; // 0 off, 1 block, 2 audit
    let pua = r.u("PUAProtection").unwrap_or(0) as u32;
    let summary = format!(
        "ASR rules active={active}/{} | MAPSReporting={maps} (0 off/1 basic/2 advanced) | SubmitSamplesConsent={samples} (1 safe/2 never/3 all) | CloudBlockLevel={cloud} | EnableNetworkProtection={net} (0 off/1 block/2 audit) | EnableControlledFolderAccess={cfa} (0 off/1 block/2 audit) | PUAProtection={pua}",
        ids.len()
    );

    let mut out: Vec<Finding> = Vec::new();
    if active == 0 {
        let mut f = ctx.finding(
            Severity::Low,
            t!(
                "未配置攻击面缩减 (ASR) 规则",
                "No attack surface reduction (ASR) rules are configured"
            ),
        );
        f.detail = t!(
            "ASR 在恶意行为发生前由 Defender 直接拦截（如 Office/PDF 阅读器创建子进程、脚本下载执行、LSASS 凭据窃取、WMI 持久化等），是低成本的勒索软件/钓鱼防线。Windows 默认不启用这些规则；可按需在“Windows 安全中心 → 应用和浏览器控制 → 攻击防护”中逐项评估启用。部分规则可能影响旧版宏/脚本业务，启用前请结合自己的软件情况。",
            "ASR lets Defender block malicious behaviours before they run (Office/PDF readers spawning child processes, script downloads, LSASS credential theft, WMI persistence ...), a low-cost ransomware/phishing defence. Windows does not enable these rules by default; evaluate them in Windows Security -> App & browser control -> Exploit protection/Attack surface reduction. Some rules may affect legacy macros/scripts, so consider your own software first."
        );
        let mut ev = vec![summary.clone()];
        for (guid, text) in ASR_SUGGESTIONS {
            ev.push(format!("建议评估：{guid} — {text}"));
        }
        f.evidence = ev;
        f.advice = t!(
            "在 Windows 安全中心手动逐项开启，或用 PowerShell（管理员）Add-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions Enabled 为确认兼容的规则启用；NetSafe 不自动修改。",
            "Enable the rules you have verified as compatible in Windows Security, or with an elevated PowerShell: Add-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions Enabled. NetSafe does not change them automatically."
        );
        out.push(f);
    }
    if maps < 2 {
        let mut f = ctx.finding(
            Severity::Low,
            if maps == 0 {
                t!(
                    "Defender 云保护（MAPS）已关闭",
                    "Defender cloud-delivered protection (MAPS) is off"
                )
                .to_string()
            } else {
                t!(
                    "Defender 云保护仅为基本模式（建议高级）",
                    "Defender cloud protection is only basic (advanced recommended)"
                )
                .to_string()
            },
        );
        f.detail = t!(
            "云保护让 Defender 用微软云端模型实时判断可疑文件与行为；关闭或仅基本模式会降低对新出现/无文件攻击的识别率。",
            "Cloud-delivered protection lets Defender query Microsoft's cloud model in real time; turning it off or leaving only the basic mode lowers detection of new or fileless attacks."
        );
        f.evidence = vec![summary.clone()];
        f.advice = t!("在“Windows 安全中心 → 病毒和威胁防护 → 管理设置”开启云提供的保护并选择高级级别。", "In Windows Security -> Virus & threat protection -> Manage settings, turn on cloud-delivered protection and choose the advanced level.");
        out.push(f);
    }
    if samples == 2 {
        let mut f = ctx.finding(
            Severity::Info,
            t!(
                "Defender 未允许发送安全样本（SubmitSamplesConsent = 从未发送）",
                "Defender is not allowed to send safe samples (SubmitSamplesConsent = never send)"
            ),
        );
        f.detail = t!("发送安全样本有助于微软更快识别新恶意软件；不会上传个人文档。该设置可选项。", "Allowing safe sample submission helps Microsoft identify new malware faster; personal documents are not uploaded. This setting is optional.");
        f.evidence = vec![summary.clone()];
        f.advice = t!("可在“病毒和威胁防护 → 管理设置 → 改进安全保护”中开启“发送安全样本”。", "Enable 'Send safe samples' under Virus & threat protection -> Manage settings -> Security intelligence updates.");
        out.push(f);
    }
    if net == 0 {
        let mut f = ctx.finding(
            Severity::Low,
            t!(
                "Defender 网络保护未开启（可选）",
                "Defender network protection is off (optional)"
            ),
        );
        f.detail = t!("网络保护（Network Protection）可在 Edge/Chrome 等浏览器及任意程序访问恶意 IP/域名时拦截钓鱼、漏洞利用与下载站点；Windows 默认关闭，开启后通常不影响正常上网。", "Network protection blocks access to malicious IPs/domains from browsers (Edge/Chrome and others) and any program, stopping phishing, exploit and download sites. It is off by default on Windows and usually does not affect normal browsing.");
        f.evidence = vec![summary.clone()];
        f.advice = t!("可在 Windows 安全中心 → 应用和浏览器控制 → 基于声誉的保护 → 网络保护 中开启；或按组织建议配置。", "Enable it in Windows Security -> App & browser control -> Reputation-based protection -> Network protection, or per your organisation's policy.");
        out.push(f);
    }
    if cfa == 0 {
        let mut f = ctx.finding(
            Severity::Info,
            t!(
                "受控文件夹访问 (CFA) 未开启（可选，勒索软件防护）",
                "Controlled folder access (CFA) is off (optional ransomware protection)"
            ),
        );
        f.detail = t!("CFA 只允许受信任程序写入受保护的文件夹（文档、图片等），可阻止勒索软件加密文件；开启后某些旧程序保存文件时可能被拦截，需要手动允许。", "CFA only lets trusted programs write to protected folders (Documents, Pictures ...), blocking ransomware encryption; when enabled some older programs may be blocked from saving until allowed.");
        f.evidence = vec![summary.clone()];
        f.advice = t!("如担心勒索软件，可在“Windows 安全中心 → 病毒和威胁防护 → 勒索软件防护 → 管理勒索软件防护”中开启受控文件夹访问。", "If ransomware is a concern, enable Controlled folder access under Windows Security -> Virus & threat protection -> Ransomware protection -> Manage ransomware protection.");
        out.push(f);
    }
    if out.is_empty() {
        let mut f = ctx.ok(t!(
            "Defender 防护特性配置良好（ASR / 云保护 / 网络保护 / 受控文件夹访问已启用或为可选默认）",
            "Defender protection features look good (ASR, cloud protection, network protection and controlled folder access are enabled or optional defaults)"
        ));
        f.evidence = vec![summary];
        return Ok(vec![f]);
    }
    Ok(out)
}

/// Names of non-Defender antivirus products Windows currently reports as enabled.
fn active_third_party_av() -> Vec<String> {
    let rows = crate::sys::wmi::query_ns(
        SECURITY_CENTER,
        "SELECT displayName, productState FROM AntiVirusProduct",
    )
    .unwrap_or_default();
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
            let third = active_third_party_av();
            if !third.is_empty() {
                return Ok(ctx.skipped(tf!(
                    "Defender 管理接口不可用，但检测到第三方杀毒软件正在工作：{}",
                    "The Defender management interface is unavailable, but third-party antivirus is active: {}",
                    third.join(", ")
                )));
            }
            let mut f = ctx.finding(
                Severity::High,
                t!("Windows Defender 接口不可用（Defender 可能已被移除或禁用）", "Windows Defender interface is unavailable (Defender may have been removed or disabled)"),
            );
            f.detail = t!(
                "系统里没有正在工作的第三方杀毒软件，同时 Windows Defender 的管理接口（root\\Microsoft\\Windows\\Defender）不可用或查询失败。常见原因包括：使用“移除/禁用 Defender”类工具（如 windows-defender-remover、defendnot、no-defender 等）破坏了 Defender、服务被删除、或系统是缺少 Defender 的特殊版本。没有杀毒防护会显著增加被木马/勒索软件感染的风险。",
                "No third-party antivirus is active and the Windows Defender management interface (root\\Microsoft\\Windows\\Defender) is unavailable or the query failed. Common causes: a 'Defender remover/disable' tool (windows-defender-remover, defendnot, no-defender ...) damaged Defender, its services were deleted, or this is a special edition without Defender. Running without antivirus greatly raises the risk of trojan/ransomware infection."
            );
            f.evidence = vec![
                format!("WMI namespace root\\Microsoft\\Windows\\Defender: {e:#}"),
                "no active third-party antivirus registered in SecurityCenter2".into(),
            ];
            f.manual = vec![
                t!("打开 Windows 安全中心，查看“病毒和威胁防护”是否可用；如被移除，请通过“设置 → 系统 → 恢复”或系统文件修复（DISM /Online /Cleanup-Image /RestoreHealth）恢复，必要时重装系统。", "Open Windows Security and check whether Virus & threat protection is available; if it was removed, restore it via Settings -> System -> Recovery or system file repair (DISM /Online /Cleanup-Image /RestoreHealth), or reinstall Windows if needed."),
                t!("不要运行来源不明的“移除/禁用 Defender”工具；如安装了此类工具，请卸载并用 Defender 完整/离线扫描。", "Do not run unknown 'remove/disable Defender' tools; uninstall them and run a Defender full/offline scan."),
            ];
            return Ok(vec![f]);
        }
    };
    let row = match w
        .query_lossy("SELECT * FROM MSFT_MpComputerStatus")
        .into_iter()
        .next()
    {
        Some(r) => r,
        None => {
            return Ok(ctx.skipped(t!(
                "无法读取 Defender 状态。",
                "Defender status could not be read."
            )))
        }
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
    let sig_time = row
        .get_val("AntivirusSignatureLastUpdated")
        .and_then(|v| v.dt())
        .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default();

    let mut out = Vec::new();
    if !av || !rt {
        let third = active_third_party_av();
        if !third.is_empty() && !av {
            let mut f = ctx.finding(
                Severity::Info,
                tf!(
                    "Defender 由第三方杀毒软件接管（{}）",
                    "Defender is taken over by third-party antivirus ({})",
                    third.join(", ")
                ),
            );
            f.detail = t!("系统里安装了正在工作的第三方杀毒软件，Windows Defender 退居被动。请确认这是你自己安装的。", "A third-party antivirus product is active, so Windows Defender stays passive. Confirm that you installed it yourself.");
            f.evidence = vec![format!(
                "AntivirusEnabled = {av}, RealTimeProtectionEnabled = {rt}, AMRunningMode = {mode}"
            )];
            return Ok(vec![f]);
        }
        let mut f = ctx.finding(
            Severity::Critical,
            t!(
                "Windows Defender 实时防护已关闭",
                "Windows Defender real-time protection is off"
            ),
        );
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
    let mut ok = ctx.ok(t!(
        "Defender 实时防护运行中",
        "Defender real-time protection is running"
    ));
    ok.evidence = vec![
        format!(
            "{}: {} {} | {}",
            t!("引擎 / 平台", "Engine / platform"),
            engine,
            product,
            format!("AMRunningMode = {mode}")
        ),
        format!("{}: {} ({age_text})", t!("病毒库", "Signatures"), sig_ver),
        format!(
            "{}: {}",
            t!("更新时间", "Updated"),
            if sig_time.is_empty() {
                "-".into()
            } else {
                sig_time.clone()
            }
        ),
        format!("RealTime={rt} Behavior={bm} IOAV={ioav} AMService={svc}"),
    ];
    out.push(ok);

    if !bm {
        let mut f = ctx.finding(
            Severity::Medium,
            t!(
                "Defender 行为监控已关闭",
                "Defender behaviour monitoring is off"
            ),
        );
        f.fix = Some("defender_enable".into());
        out.push(f);
    }
    if !ioav {
        let mut f = ctx.finding(
            Severity::Medium,
            t!(
                "Defender 下载/附件扫描（IOAV）已关闭",
                "Defender IOAV protection is off"
            ),
        );
        f.fix = Some("defender_enable".into());
        out.push(f);
    }
    if !svc {
        let mut f = ctx.finding(
            Severity::High,
            t!(
                "Defender 服务未就绪（AMServiceEnabled = false）",
                "Defender service is not ready (AMServiceEnabled = false)"
            ),
        );
        f.fix = Some("defender_enable".into());
        out.push(f);
    }
    match sig_age {
        Some(age) if age > 30 => {
            let mut f = ctx.finding(
                Severity::Medium,
                tf!(
                    "Defender 病毒库已过期 {age} 天",
                    "Defender signatures are {age} days old"
                ),
            );
            f.detail = t!("超过 30 天没有更新病毒库，新出现的恶意软件可能无法识别。", "Signatures have not been updated for more than 30 days; new malware may not be recognised.");
            f.evidence = vec![format!(
                "AntivirusSignatureVersion = {sig_ver}, age = {age} days, last = {sig_time}"
            )];
            f.fix = Some("defender_update".into());
            out.push(f);
        }
        Some(age) if age > 7 => {
            let mut f = ctx.finding(
                Severity::Low,
                tf!(
                    "Defender 病毒库 {age} 天未更新",
                    "Defender signatures not updated for {age} days"
                ),
            );
            f.evidence = vec![format!(
                "AntivirusSignatureVersion = {sig_ver}, last = {sig_time}"
            )];
            f.fix = Some("defender_update".into());
            out.push(f);
        }
        None => {
            let mut f = ctx.finding(
                Severity::Low,
                t!(
                    "无法读取 Defender 病毒库更新时间",
                    "Defender signature age could not be read"
                ),
            );
            f.fix = Some("defender_update".into());
            out.push(f);
        }
        _ => {}
    }
    if tamper {
        // fine; noted as evidence on the OK line
        if let Some(last) = out.first_mut() {
            last.evidence
                .push(format!("{}: {}", t!("篡改防护", "Tamper protection"), "on"));
        }
    } else {
        let mut f = ctx.finding(
            Severity::Low,
            t!(
                "Defender 篡改防护未开启",
                "Defender tamper protection is off"
            ),
        );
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
    read_disables(
        Root::Lm,
        POLICIES,
        &["DisableAntiSpyware", "DisableAntiVirus"],
        &mut disables,
    );
    let rt_names = [
        "DisableRealtimeMonitoring",
        "DisableBehaviorMonitoring",
        "DisableOnAccessProtection",
        "DisableIOAVProtection",
        "DisableScanOnRealtimeEnable",
    ];
    read_disables(
        Root::Lm,
        &format!(r"{POLICIES}\Real-Time Protection"),
        &rt_names,
        &mut disables,
    );
    read_disables(Root::Lm, WD_RT, &rt_names, &mut disables);

    let mut out = Vec::new();
    if disables.is_empty() {
        let mut f = ctx.ok(t!(
            "未发现禁用 Defender 的策略或注册表项",
            "No policy or registry value disables Defender"
        ));
        if let Some(v) = reg::get_u32_opt(
            Root::Lm,
            &format!(r"{POLICIES}\SmartScreen"),
            "EnableSmartScreen",
        ) {
            f.evidence.push(format!(
                "Policies\\...\\Defender\\SmartScreen\\EnableSmartScreen = {v}"
            ));
        }
        out.push(f);
    } else {
        let mut f = ctx.finding(
            Severity::High,
            tf!(
                "发现 {n} 个禁用 Defender 的策略/注册表项",
                "{n} policy or registry values disable Defender",
                n = disables.len()
            ),
        );
        f.detail = t!("这些值会让 Windows Defender 的实时防护、行为监控或下载扫描失效，常见于“优化工具”、激活脚本或恶意软件。", "These values switch off Defender real-time protection, behaviour monitoring or download scanning. They are commonly written by 'optimiser' tools, activation scripts or malware.");
        f.evidence = disables.clone();
        f.advice = t!(
            "删除这些值并在 Windows 安全中心确认篡改防护已开启。",
            "Remove these values and confirm in Windows Security that tamper protection is on."
        );
        f.fix = Some("defender_enable".into());
        out.push(f);
    }

    // exclusions (registry based; both admin and policy locations)
    let mut excl: Vec<String> = Vec::new();
    for sub in ["Paths", "Extensions", "Processes", "IPAddresses"] {
        for base in [
            r"SOFTWARE\Microsoft\Windows Defender\Exclusions",
            r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions",
        ] {
            let path = format!(r"{base}\{sub}");
            for (name, _) in reg::enum_values(Root::Lm, &path) {
                if !name.is_empty() {
                    excl.push(format!("{sub}: {name}"));
                }
            }
        }
    }
    if !excl.is_empty() {
        let mut f = ctx.finding(
            Severity::Low,
            tf!(
                "Defender 存在 {n} 个排除项",
                "Defender has {n} exclusions",
                n = excl.len()
            ),
        );
        f.detail = t!("被排除的文件/目录/进程不会被 Defender 扫描。请确认每一条都是你自己添加的；来历不明的排除项是恶意软件常用的绕过手段。", "Excluded files, folders and processes are not scanned. Confirm every entry was added by you; exclusions you do not recognise are a common way malware stays unnoticed.");
        f.evidence = excl.iter().take(20).cloned().collect();
        if excl.len() > 20 {
            f.evidence.push(format!("... (+{} more)", excl.len() - 20));
        }
        f.advice = t!(
            "逐条核对排除项：只保留你本人或可信软件添加的路径；不认识的排除项请在“Windows 安全中心 → 病毒和威胁防护 → 管理设置 → 排除项”中移除，然后运行一次完整扫描。",
            "Check every exclusion: keep only paths added by you or trusted software; remove unknown ones in Windows Security -> Virus & threat protection -> Manage settings -> Exclusions, then run a full scan."
        );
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
                summary.push(format!(
                    "{name}: {} (start={})",
                    scm::start_name(s.start),
                    if s.running() { "running" } else { "stopped" }
                ));
            }
            Err(_) => missing.push(name.to_string()),
        }
    }
    let mut out = Vec::new();
    if wrong.is_empty() {
        let mut f = ctx.ok(t!(
            "Defender 服务与驱动启动类型正常",
            "Defender services and drivers have the right start type"
        ));
        f.evidence = summary;
        if !missing.is_empty() {
            f.evidence
                .push(format!("not installed: {}", missing.join(", ")));
        }
        out.push(f);
    } else {
        let mut f = ctx.finding(
            Severity::High,
            tf!(
                "有 {n} 个 Defender 服务/驱动的启动类型被改动",
                "{n} Defender services or drivers have an altered start type",
                n = wrong.len()
            ),
        );
        f.detail = t!("Defender 依赖这些服务和驱动在开机时加载（WinDefend 自动、WdFilter/WdBoot 引导启动）。被改成“禁用”或“手动”通常意味着有人或某个工具刻意让它失效。开启篡改防护时系统会阻止修改这些项。", "Defender needs these services and drivers at boot (WinDefend automatic, WdFilter/WdBoot boot-start). Being set to Disabled or Manual usually means something deliberately disabled them. With tamper protection on, Windows blocks changes to them.");
        f.evidence = wrong
            .iter()
            .map(|(n, actual, want, _)| {
                format!(
                    "{n}: {} -> {want_name}",
                    scm::start_name(*actual),
                    want_name = scm::start_name(*want)
                )
            })
            .collect();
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
        return Ok(vec![ctx.ok(t!(
            "没有 Defender 威胁检测记录",
            "No Defender threat detections on record"
        ))]);
    }
    let unresolved: Vec<&Row> = rows
        .iter()
        .filter(|r| !r.b("ActionSuccess").unwrap_or(true))
        .collect();
    let describe = |r: &Row| -> String {
        let t = r
            .get_val("InitialDetectionTime")
            .and_then(|v| v.dt())
            .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_else(|| r.s("InitialDetectionTime").unwrap_or_default());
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
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "Defender 有 {n} 条未成功处置的威胁记录",
                "Defender has {n} detections that were not remediated",
                n = unresolved.len()
            ),
        );
        f.detail = t!("这些记录显示 Defender 检测到了恶意软件但没有成功清除（可能是正在运行的文件或权限不足）。请打开 Windows 安全中心 → 病毒和威胁防护 → 保护历史记录查看并处理。", "Defender detected malware but did not fully remove it (a running file or missing rights). Open Windows Security -> Virus & threat protection -> Protection history to review and act.");
        f.evidence = unresolved.iter().take(15).map(|r| describe(r)).collect();
        f.manual = vec![t!("在 Windows 安全中心查看“保护历史记录”，必要时运行完整扫描：Start-MpScan -ScanType FullScan。", "Review Protection history in Windows Security and run a full scan if needed: Start-MpScan -ScanType FullScan.")];
        out.push(f);
    } else {
        let mut f = ctx.ok(t!(
            "Defender 历史检测记录均已处置",
            "All Defender detections on record were handled"
        ));
        f.evidence = rows.iter().take(8).map(describe).collect();
        out.push(f);
    }
    Ok(out)
}

fn smartscreen(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut risks: Vec<String> = Vec::new();
    let syspol = r"SOFTWARE\Policies\Microsoft\Windows\System";
    let pol_enable = reg::get_u32_opt(Root::Lm, syspol, "EnableSmartScreen");
    let explorer = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer";
    let ss_enabled =
        reg::get_string_opt(Root::Lm, explorer, "SmartScreenEnabled").unwrap_or_default();
    let dp_ss = reg::get_u32_opt(
        Root::Lm,
        &format!(r"{POLICIES}\SmartScreen"),
        "EnableSmartScreen",
    );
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
        risks.push(format!(
            r"{ifeo}\Debugger = {}",
            reg::get_string_opt(Root::Lm, ifeo, "Debugger").unwrap_or_default()
        ));
    }
    for hive in [Root::Lm, Root::Cu] {
        let a = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Associations";
        if let Some(v) = reg::get_string_opt(hive, a, "LowRiskFileTypes") {
            if !v.trim().is_empty() {
                risks.push(format!(
                    "{}\\Associations\\LowRiskFileTypes = {v}",
                    hive.display()
                ));
            }
        }
    }
    let att = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments";
    if let Some(1) = reg::get_u32_opt(Root::Lm, att, "SaveZoneInformation") {
        risks.push(format!(r"{att}\SaveZoneInformation = 1"));
    }

    let mut out = Vec::new();
    if risks.is_empty() {
        let mut f = ctx.ok(t!(
            "SmartScreen 与下载来源标记正常",
            "SmartScreen and download warnings are in place"
        ));
        f.evidence.push(format!(
            "EnableSmartScreen(policy) = {} | SmartScreenEnabled = {} | SmartScreenPuaEnabled = {}",
            pol_enable
                .map(|v| v.to_string())
                .unwrap_or_else(|| "not set (system default on)".into()),
            if ss_enabled.is_empty() {
                "not set (system default on)".into()
            } else {
                ss_enabled.clone()
            },
            reg::get_u32_opt(Root::Lm, syspol, "SmartScreenPuaEnabled")
                .map(|v| v.to_string())
                .unwrap_or_else(|| "not set".into())
        ));
        out.push(f);
    } else {
        let mut f = ctx.finding(
            Severity::High,
            t!(
                "SmartScreen 或下载来源标记被关闭",
                "SmartScreen or download warnings are disabled"
            ),
        );
        f.detail = t!("SmartScreen 会在运行下载的未知程序前拦截，Mark-of-the-Web 让系统知道文件来自网络（Office 宏、脚本会因此受限）。上面的配置关闭了其中一道防线。", "SmartScreen blocks unknown downloaded programs before they run, and Mark-of-the-Web tells Windows a file came from the internet (Office macros and scripts respect it). The settings above turn one of these defences off.");
        f.evidence = risks;
        f.fix = Some("smartscreen_restore".into());
        out.push(f);
    }
    Ok(out)
}

fn other_av(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let rows = crate::sys::wmi::query_ns(
        SECURITY_CENTER,
        "SELECT displayName, productState, pathToSignedProductExe FROM AntiVirusProduct",
    )
    .unwrap_or_default();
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
        ev.push(format!(
            "{name}: {} | {}",
            if on { "enabled" } else { "disabled" },
            if uptodate {
                "up to date"
            } else {
                "out of date"
            }
        ));
    }
    let mut f = ctx.finding(
        Severity::Info,
        tf!(
            "已注册的杀毒软件：{n} 个",
            "Registered antivirus products: {n}",
            n = rows.len()
        ),
    );
    f.evidence = ev;
    if third > 0 {
        f.detail = t!("除 Windows Defender 外还注册了第三方杀毒软件；请确认它是你自己安装且正在更新的。", "Besides Windows Defender a third-party antivirus product is registered; confirm you installed it and that it updates.");
    }
    Ok(vec![f])
}

// ---------------------------------------------------------------------------------------------
// Security software blocked by firewall rules (EDRSilencer / BlockEDRTraffic style)
// ---------------------------------------------------------------------------------------------

const SECURITY_PROCESSES: &[&str] = &[
    "msmpeng.exe",
    "mpdefendercore.exe",
    "nissrv.exe",
    "mpcmdrun.exe",
    "smartscreen.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "mssense.exe",
    "senseir.exe",
    "sensecncproxy.exe",
    "msseces.exe",
];

fn exe_base(app: &str) -> String {
    app.trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// A firewall Block rule aimed at a security product process (or carrying a known EDR-blocker
/// name). Covers the Windows Firewall (WDF) part of tools like EDRSilencer / BlockEDRTraffic.
pub fn is_edr_block_rule(r: &crate::sys::fw::FwRule) -> bool {
    if r.allow || !r.enabled {
        return false;
    }
    let n = r.name.to_ascii_lowercase();
    if n.contains("edrsilencer") || n.contains("blockedrtraffic") || n.contains("block edr") {
        return true;
    }
    let base = exe_base(&r.app);
    !base.is_empty() && SECURITY_PROCESSES.contains(&base.as_str())
}

/// Enabled firewall Block rules that target security software processes, with their COM objects
/// (for the `disable_edr_block_rules` fix).
pub fn edr_block_candidates(
    fw: &crate::sys::fw::Fw,
) -> Vec<(
    crate::sys::fw::FwRule,
    windows::Win32::NetworkManagement::WindowsFirewall::INetFwRule,
)> {
    match fw.rules_obj() {
        Ok(rules) => rules
            .into_iter()
            .filter(|(r, _)| is_edr_block_rule(r))
            .collect(),
        Err(_) => vec![],
    }
}

fn firewall_blocks(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let fw = crate::sys::fw::Fw::open()?;
    let rules = fw.rules()?;
    let block_total = rules.iter().filter(|r| r.enabled && !r.allow).count();
    let hits: Vec<&crate::sys::fw::FwRule> =
        rules.iter().filter(|r| is_edr_block_rule(r)).collect();
    if hits.is_empty() {
        let mut f = ctx.ok(t!(
            "未发现阻止安全软件（Defender / EDR）进程的防火墙规则",
            "No firewall rule blocks security software (Defender / EDR) processes"
        ));
        f.evidence = vec![format!(
            "checked {block_total} enabled block rule(s) of {} total",
            rules.len()
        )];
        return Ok(vec![f]);
    }
    let mut f = ctx.finding(
        Severity::High,
        tf!(
            "发现 {n} 条阻止安全软件进程的防火墙规则（疑似 EDR 屏蔽）",
            "{n} firewall rule(s) block security software processes (possible EDR silencing)",
            n = hits.len()
        ),
    );
    f.detail = t!(
        "这些启用的防火墙阻止规则针对 Windows Defender / EDR 的可执行文件（如 MsMpEng.exe、NisSrv.exe、MpCmdRun.exe、SenseIR.exe）。攻击者或“EDR 屏蔽”工具（如 EDRSilencer、BlockEDRTraffic）会用这种方式让杀毒/EDR 无法上报、无法更新或无法云端查询，从而在感染后不被发现。除非这是你所在单位受管 EDR 的明确策略，否则应禁用/删除这些规则。",
        "These enabled firewall Block rules target Windows Defender / EDR executables (e.g. MsMpEng.exe, NisSrv.exe, MpCmdRun.exe, SenseIR.exe). Attackers and 'EDR silencing' tools (EDRSilencer, BlockEDRTraffic) use this to stop antivirus/EDR reporting, updating or cloud lookups so infections stay hidden. Disable/remove these rules unless they are an explicit policy from your organisation's managed EDR."
    );
    f.evidence = hits
        .iter()
        .take(12)
        .map(|r| {
            format!(
                "rule {:?} | app={} | {} | profiles={} | enabled={} action=BLOCK",
                r.name,
                if r.app.is_empty() { "-" } else { &r.app },
                if r.inbound { "inbound" } else { "outbound" },
                r.profiles_text(),
                r.enabled
            )
        })
        .collect();
    f.fix = Some("disable_edr_block_rules".into());
    f.advice = t!(
        "如确认不是单位 EDR 管理策略：执行修复以禁用这些规则（可回滚），随后运行 Defender 完整/离线扫描，并检查是哪个程序添加了这些规则。",
        "If this is not a managed EDR policy: apply the fix to disable these rules (reversible), then run a Defender full/offline scan and find out which program created them."
    );
    Ok(vec![f])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::fw::FwRule;

    fn rule(name: &str, app: &str, allow: bool, enabled: bool) -> FwRule {
        FwRule {
            name: name.into(),
            group: String::new(),
            description: String::new(),
            app: app.into(),
            service: String::new(),
            protocol: 6,
            local_ports: String::new(),
            remote_ports: String::new(),
            local_addresses: String::new(),
            remote_addresses: "*".into(),
            inbound: false,
            enabled,
            allow,
            profiles: 7,
            edge_traversal: false,
        }
    }

    #[test]
    fn detects_edr_block_rules_without_false_positives() {
        assert!(is_edr_block_rule(&rule(
            "x",
            r"C:\Program Files\Windows Defender\MsMpEng.exe",
            false,
            true
        )));
        assert!(is_edr_block_rule(&rule(
            "x",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\SenseIR.exe",
            false,
            true
        )));
        // allow rules, disabled rules and unrelated programs are not flagged
        assert!(!is_edr_block_rule(&rule(
            "x",
            r"C:\Program Files\Windows Defender\MsMpEng.exe",
            true,
            true
        )));
        assert!(!is_edr_block_rule(&rule(
            "x",
            r"C:\Program Files\Windows Defender\MsMpEng.exe",
            false,
            false
        )));
        assert!(!is_edr_block_rule(&rule(
            "x",
            r"C:\Program Files\Google\Chrome\chrome.exe",
            false,
            true
        )));
        assert!(!is_edr_block_rule(&rule("x", "", false, true)));
        // known tool rule names
        assert!(is_edr_block_rule(&rule(
            "EDRSilencer-rule",
            "",
            false,
            true
        )));
        assert!(is_edr_block_rule(&rule(
            "BlockEDRTraffic",
            r"C:\Windows\System32\netsh.exe",
            false,
            true
        )));
    }

    #[test]
    fn counts_active_asr_rules() {
        let ids = vec!["{A}".into(), "{B}".into(), "{C}".into(), "".into()];
        let actions = vec!["1".into(), "2".into(), "0".into(), "1".into()];
        assert_eq!(asr_active(&ids, &actions), 2);
        assert_eq!(
            asr_active(&ids, &["6".into(), "Enabled".into(), "".into()]),
            1
        );
        assert_eq!(asr_active(&[], &[]), 0);
        assert_eq!(asr_active(&["{A}".into()], &[]), 0);
    }
}
