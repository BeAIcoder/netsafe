//! Domain "system security features": Secure Boot, BitLocker, TPM, virtualisation-based security
//! (VBS / HVCI / Credential Guard), LSA protection, test signing mode, activation, legacy components.
use anyhow::Result;

use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::reg::{self, Root};
use crate::sys::wmi::{self, Row, RowExt};
use crate::t;
use crate::tf;

const SECURE_BOOT_STATE: &str = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
const CONTROL: &str = r"SYSTEM\CurrentControlSet\Control";
const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";
const DEVGUARD: &str = r"SYSTEM\CurrentControlSet\Control\DeviceGuard";
const START_OPTIONS: &str = r"SYSTEM\CurrentControlSet\Control\SystemStartOptions";
const WDIGEST: &str = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "secure_boot",
        Domain::SystemSecurity,
        1,
        false,
        || t!("Secure Boot 与固件模式", "Secure Boot & firmware mode"),
        secure_boot,
    );
    add(
        v,
        "bitlocker",
        Domain::SystemSecurity,
        2,
        false,
        || t!("BitLocker 系统盘加密", "BitLocker system drive encryption"),
        bitlocker,
    );
    add(
        v,
        "tpm",
        Domain::SystemSecurity,
        1,
        false,
        || t!("TPM 可信平台模块", "TPM"),
        tpm,
    );
    add(
        v,
        "vbs_hvci",
        Domain::SystemSecurity,
        1,
        false,
        || {
            t!(
                "VBS / 内存完整性 / LSA 保护",
                "VBS, memory integrity, LSA protection"
            )
        },
        vbs_hvci,
    );
    add(
        v,
        "credential_caching",
        Domain::SystemSecurity,
        1,
        false,
        || {
            t!(
                "WDigest 明文凭据缓存",
                "WDigest plain-text credential caching"
            )
        },
        credential_caching,
    );
    add(
        v,
        "test_mode",
        Domain::SystemSecurity,
        1,
        false,
        || {
            t!(
                "测试签名模式与启动选项",
                "Test signing mode and boot options"
            )
        },
        test_mode,
    );
    add(
        v,
        "activation",
        Domain::SystemSecurity,
        3,
        false,
        || t!("Windows 激活状态", "Windows activation status"),
        activation,
    );
    add(
        v,
        "legacy_features",
        Domain::SystemSecurity,
        2,
        false,
        || {
            t!(
                "遗留组件（PowerShell 2.0 / Telnet）",
                "Legacy components (PowerShell 2.0 / Telnet)"
            )
        },
        legacy_features,
    );
    add(
        v,
        "app_control",
        Domain::SystemSecurity,
        1,
        false,
        || {
            t!(
                "应用控制基线（AppLocker / SRP / WDAC）",
                "Application control baseline (AppLocker / SRP / WDAC)"
            )
        },
        app_control,
    );
    add(
        v,
        "managed_policy",
        Domain::SystemSecurity,
        1,
        false,
        || t!("域 / MDM 受管状态", "Domain / MDM management status"),
        managed_policy,
    );
}

fn managed_policy(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let st = crate::sys::sysinfo::managed_status();
    let mut ev = vec![
        format!("domain = {:?}", st.domain),
        format!("mdm = {}", st.mdm),
    ];
    if st.domain.is_some() || st.mdm {
        let mut f = ctx.finding(
            Severity::Info,
            t!(
                "受管设备：本地修复可能被组策略或 MDM 策略覆盖",
                "Managed device: local fixes may be overridden by Group Policy or MDM"
            ),
        );
        f.detail = t!(
            "这台电脑已加入域或存在 MDM 注册。组策略 / MDM 可以在下次刷新时覆盖本工具做的本地修复（例如密码策略、审计策略、防火墙规则、Defender 设置），企业安全软件也可能拦截这些修改。",
            "This PC is domain-joined or MDM-enrolled. Group Policy / MDM can overwrite local fixes on the next refresh (password policy, audit policy, firewall rules, Defender settings), and corporate security software may block the changes."
        );
        ev.push(crate::sys::sysinfo::managed_environment_hint().unwrap_or_default());
        f.evidence = ev;
        f.advice = t!(
            "只读体检结果仍可参考；执行修复前请确认目标设置不在 GPO / MDM 强制范围内，或由管理员在策略层统一调整。受管设备不建议执行“需确认”组中与策略冲突的项目。",
            "Read-only scan results are still useful; before applying fixes confirm the setting is not enforced by GPO / MDM, or have the administrator change it at the policy level. On managed devices avoid Confirm-group fixes that conflict with policy."
        );
        Ok(vec![f])
    } else {
        let mut f = ctx.ok(t!(
            "未加入域，也未检测到 MDM 注册（非受管设备）",
            "Not domain-joined and no MDM enrollment detected (unmanaged device)"
        ));
        f.evidence = ev;
        Ok(vec![f])
    }
}

/// `1` = legacy BIOS, `2` = UEFI, `0` = unknown.
fn firmware_type() -> u32 {
    reg::get_u32_opt(Root::Lm, CONTROL, "PEFirmwareType").unwrap_or(0)
}

fn secure_boot(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let fw = firmware_type();
    let enabled = reg::get_u32_opt(Root::Lm, SECURE_BOOT_STATE, "UEFISecureBootEnabled");
    match (fw, enabled) {
        (_, Some(1)) => Ok(vec![ctx.ok(t!("Secure Boot 已开启", "Secure Boot is on"))]),
        (2, Some(0)) | (0, Some(0)) => {
            let mut f = ctx.finding(
                Severity::Medium,
                t!("Secure Boot 未开启", "Secure Boot is off"),
            );
            f.detail = t!(
                "固件是 UEFI 模式，但 Secure Boot 处于关闭状态。开机时不会校验引导程序和驱动签名，引导链被篡改（如 rootkit、勒索软件的启动项）时无法拦截。",
                "The firmware is UEFI, but Secure Boot is off. Boot loaders and drivers are not signature-checked at start-up, so a tampered boot chain (rootkits, bootkits) is not blocked."
            );
            f.evidence = vec!["UEFISecureBootEnabled = 0".into()];
            f.manual = vec![t!("重启进入 UEFI 固件设置（通常开机按 Del / F2），在 Security 或 Boot 菜单中开启 Secure Boot。", "Reboot into the UEFI firmware setup (usually Del / F2 at power-on) and enable Secure Boot under Security / Boot.")];
            Ok(vec![f])
        }
        (1, _) => {
            let mut f = ctx.finding(
                Severity::Low,
                t!(
                    "系统以传统 BIOS 模式安装",
                    "Windows is installed in legacy BIOS mode"
                ),
            );
            f.detail = t!(
                "系统运行在传统 BIOS（CSM）模式，无法使用 Secure Boot，也不满足 Windows 11 的硬件要求。",
                "Windows runs in legacy BIOS (CSM) mode: Secure Boot is unavailable and the Windows 11 hardware requirements are not met."
            );
            f.evidence = vec!["PEFirmwareType = 1 (BIOS)".into()];
            f.manual = vec![t!("下次重装系统时把固件切换为 UEFI 模式（可先用 MBR2GPT.EXE 把磁盘转为 GPT）。", "When Windows is next reinstalled, switch the firmware to UEFI (the disk can be converted with MBR2GPT.EXE first).")];
            Ok(vec![f])
        }
        _ => Ok(ctx.skipped(t!(
            "无法读取 Secure Boot 状态（旧固件或系统信息不可用）。",
            "Secure Boot state cannot be read (old firmware or system information unavailable)."
        ))),
    }
}

fn bitlocker(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let w = match ctx.wmi_ns(wmi::BITLOCKER) {
        Ok(w) => w,
        Err(e) => {
            tracing::debug!("BitLocker namespace: {e:#}");
            return Ok(ctx.skipped(t!("BitLocker 管理接口不可用（系统版本不含该接口，或未启用 BitLocker 功能）。", "The BitLocker management interface is not available (not part of this Windows edition or BitLocker is not enabled).")));
        }
    };
    let rows = w.query_lossy("SELECT DriveLetter, ProtectionStatus, ConversionStatus, EncryptionMethod, DeviceID FROM Win32_EncryptableVolume");
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let sys_drive = sys_drive.trim_end_matches('\\').to_ascii_uppercase();
    let row: Option<&Row> = rows
        .iter()
        .find(|r| {
            r.s("DriveLetter").map(|d| d.trim().to_ascii_uppercase()) == Some(sys_drive.clone())
        })
        .or_else(|| rows.first());
    let Some(row) = row else {
        return Ok(ctx.skipped(t!(
            "没有找到系统卷的 BitLocker 信息。",
            "No BitLocker information for the system volume."
        )));
    };
    let prot = row.u("ProtectionStatus").unwrap_or(2);
    let conv = row.u("ConversionStatus").unwrap_or(0);
    let method = row.u("EncryptionMethod").unwrap_or(0);
    let method_name = match method {
        1 => "AES-128 (diffuser)",
        2 => "AES-256 (diffuser)",
        3 => "AES-128",
        4 => "AES-256",
        6 => "XTS-AES-128",
        7 => "XTS-AES-256",
        _ => "unknown / none",
    };
    let ev = vec![format!(
        "{}: ProtectionStatus={prot} (1=protected), ConversionStatus={conv} (0=decrypted 1=encrypted 2=in progress 4=paused), EncryptionMethod={method} ({method_name})",
        row.s("DriveLetter").unwrap_or_else(|| sys_drive.clone())
    )];
    if prot == 1 {
        let mut f = ctx.ok(tf!(
            "系统盘已受 BitLocker 加密保护（{}）",
            "The system drive is protected by BitLocker ({})",
            method_name
        ));
        f.evidence = ev;
        Ok(vec![f])
    } else if conv == 2 || conv == 4 {
        let mut f = ctx.finding(
            Severity::Low,
            t!(
                "BitLocker 加密进行中或已暂停",
                "BitLocker encryption is in progress or paused"
            ),
        );
        f.evidence = ev;
        f.manual = vec![t!(
            "打开 控制面板 → BitLocker 驱动器加密，选择“继续加密”。",
            "Open Control Panel -> BitLocker Drive Encryption and choose 'Resume protection'."
        )];
        Ok(vec![f])
    } else {
        let mut f = ctx.finding(
            Severity::Medium,
            t!(
                "系统盘未启用 BitLocker 加密",
                "The system drive is not encrypted with BitLocker"
            ),
        );
        f.detail = t!(
            "硬盘没有加密：电脑丢失或硬盘被拆走时，别人可以直接读取其中所有文件（包括浏览器保存的密码、文档、令牌）。BitLocker 使用 TPM 在启动时自动解锁，日常使用几乎无感。",
            "The disk is not encrypted: if the PC is lost or the drive is removed, anyone can read every file on it (saved browser passwords, documents, tokens). BitLocker unlocks automatically at boot via the TPM and is almost invisible in daily use."
        );
        f.evidence = ev;
        f.manual = vec![
            t!("先确认 Secure Boot 已开启、TPM 可用（见本域其他项）。", "First make sure Secure Boot is on and the TPM is available (see the other items in this domain)."),
            t!("设置 → 隐私和安全性 → 设备加密 打开；或 控制面板 → BitLocker 驱动器加密 → 启用 BitLocker（专业版）。", "Settings -> Privacy & security -> Device encryption; or Control Panel -> BitLocker Drive Encryption -> Turn on BitLocker (Pro editions)."),
            t!("务必保存恢复密钥（微软账户或打印/另存文件），否则主板/TPM 变动后无法解锁。", "Be sure to save the recovery key (Microsoft account or print/save to a file), otherwise the disk cannot be unlocked after a motherboard/TPM change."),
        ];
        Ok(vec![f])
    }
}

fn tpm(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let w = match ctx.wmi_ns(wmi::TPM) {
        Ok(w) => w,
        Err(_) => {
            let mut f = ctx.finding(
                Severity::Info,
                t!(
                    "未检测到 TPM（可能已在固件中禁用，或为虚拟机）",
                    "No TPM detected (disabled in firmware, or a virtual machine)"
                ),
            );
            f.detail = t!("BitLocker 自动解锁、Windows Hello 等功能依赖 TPM 2.0。台式机可在主板固件中启用（fTPM / PTT）。", "BitLocker auto-unlock, Windows Hello and more rely on TPM 2.0. On desktops it can be enabled in firmware (fTPM / PTT).");
            return Ok(vec![f]);
        }
    };
    let row = w.query_lossy("SELECT IsEnabled_InitialValue, IsActivated_InitialValue, SpecVersion, ManufacturerIdTxt, ManufacturerVersion FROM Win32_Tpm").into_iter().next();
    let Some(r) = row else {
        return Ok(vec![ctx.ok(t!(
            "TPM 信息不可读（通常表示没有 TPM 设备）",
            "TPM information is unavailable (usually means no TPM device)"
        ))]);
    };
    let enabled = r.b("IsEnabled_InitialValue").unwrap_or(false);
    let activated = r.b("IsActivated_InitialValue").unwrap_or(false);
    let spec = r.s("SpecVersion").unwrap_or_default();
    let vendor = r.s("ManufacturerIdTxt").unwrap_or_default();
    let fw = r.s("ManufacturerVersion").unwrap_or_default();
    let ev = vec![format!("SpecVersion={spec} | enabled={enabled} | activated={activated} | vendor={vendor} | firmware={fw}")];
    if enabled && activated {
        let mut f = ctx.ok(tf!(
            "TPM 已启用并激活（{}）",
            "TPM is enabled and activated ({})",
            if spec.is_empty() {
                "version unknown"
            } else {
                spec.as_str()
            }
        ));
        f.evidence = ev;
        Ok(vec![f])
    } else {
        let mut f = ctx.finding(
            Severity::Low,
            t!(
                "TPM 存在但未启用或未激活",
                "A TPM is present but not enabled or not activated"
            ),
        );
        f.detail = t!("TPM 未启用时 BitLocker 无法用硬件密钥自动解锁。", "Without an enabled TPM, BitLocker cannot use the hardware key to unlock automatically.");
        f.evidence = ev;
        f.manual = vec![t!("重启进入固件设置启用 TPM（fTPM / PTT / Security Device），进入系统后如未激活可用 tpm.msc 操作。", "Enable the TPM in firmware (fTPM / PTT / Security Device); if it stays unactivated, use tpm.msc.")];
        Ok(vec![f])
    }
}

fn has_service(row: &Row, n: u32) -> bool {
    row.arr_str("SecurityServicesRunning")
        .iter()
        .any(|x| x.trim() == n.to_string())
}

fn vbs_hvci(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    let (vbs_status, services_running) = match ctx.wmi_ns(wmi::DEVGUARD) {
        Ok(w) => match w.query_lossy("SELECT VirtualizationBasedSecurityStatus, SecurityServicesRunning, SecurityServicesConfigured FROM Win32_DeviceGuard").into_iter().next() {
            Some(r) => (r.u("VirtualizationBasedSecurityStatus").unwrap_or(0), r),
            None => (0, Row::new()),
        },
        Err(_) => (0, Row::new()),
    };
    let hvci_reg = reg::get_u32_opt(
        Root::Lm,
        &format!(r"{DEVGUARD}\Scenarios\HypervisorEnforcedCodeIntegrity"),
        "Enabled",
    );
    let lsa_ppl = reg::get_u32_opt(Root::Lm, LSA, "RunAsPPL");
    let cg_scen = reg::get_u32_opt(
        Root::Lm,
        &format!(r"{DEVGUARD}\Scenarios\CredentialGuard"),
        "Enabled",
    );
    let cg_lsa = reg::get_u32_opt(Root::Lm, &format!(r"{DEVGUARD}\LsaCfgFlags"), "LsaCfgFlags");
    let hvci_running = has_service(&services_running, 2);
    let cg_running = has_service(&services_running, 1);

    // Memory integrity (HVCI)
    if hvci_running {
        let mut f = ctx.ok(t!(
            "内存完整性 (HVCI) 已启用并运行",
            "Memory integrity (HVCI) is enabled and running"
        ));
        f.evidence = vec![format!(
            "SecurityServicesRunning = {:?} | registry Enabled = {hvci_reg:?}",
            services_running.arr_str("SecurityServicesRunning")
        )];
        out.push(f);
    } else if hvci_reg == Some(1) {
        let mut f = ctx.finding(
            Severity::Low,
            t!(
                "内存完整性已配置，将在重启后生效",
                "Memory integrity is configured and takes effect after a reboot"
            ),
        );
        f.detail = t!(
            "HVCI 已写入注册表但当前未运行：重启后生效。",
            "HVCI is written to the registry but not running yet: it starts after a reboot."
        );
        f.evidence = vec![
            "HypervisorEnforcedCodeIntegrity\\Enabled = 1, not in SecurityServicesRunning".into(),
        ];
        f.manual = vec![t!("重启电脑。", "Restart the PC.")];
        out.push(f);
    } else {
        let mut f = ctx.finding(
            Severity::Low,
            t!(
                "内存完整性 (HVCI) 未启用",
                "Memory integrity (HVCI) is not enabled"
            ),
        );
        f.detail = t!("内存完整性阻止内核态代码执行未签名的、可写可执行的驱动页面，能大幅提高内核漏洞利用的难度（例如 BYOVD 类攻击）。", "Memory integrity blocks unsigned, writable-and-executable kernel pages, greatly raising the bar for kernel exploitation (e.g. BYOVD attacks).");
        f.evidence = vec![format!("VBS status = {vbs_status} (0 off, 1 not running, 2 running) | HVCI registry = {hvci_reg:?} | running = {hvci_running}")];
        f.manual = vec![t!("Windows 安全中心 → 设备安全性 → 内核隔离 → 打开“内存完整性”，然后重启。（个别老旧驱动不兼容时会提示。）", "Windows Security -> Device security -> Core isolation -> turn on Memory integrity, then reboot. (Incompatible old drivers will be flagged.)")];
        f.fix = Some("hvci_on".into()); // 'confirm' group: registry + reboot
        out.push(f);
    }
    // LSA protection
    match lsa_ppl {
        Some(v) if v >= 1 => {
            let mut f = ctx.ok(tf!(
                "LSA 保护 (RunAsPPL = {v}) 已开启",
                "LSA protection (RunAsPPL = {v}) is on"
            ));
            f.evidence = vec![format!(
                "Lsa\\RunAsPPL = {v}{}",
                if v >= 2 { " (UEFI lock)" } else { "" }
            )];
            out.push(f);
        }
        _ => {
            let mut f = ctx.finding(
                Severity::Low,
                t!(
                    "LSA 未启用 PPL 保护（RunAsPPL）",
                    "LSA protection (RunAsPPL) is off"
                ),
            );
            f.detail = t!("LSA 保护让 lsass.exe 以受保护进程运行，阻止 Mimikatz 这类工具读取内存中的账户哈希和明文口令。", "LSA protection runs lsass.exe as a protected process, stopping tools like Mimikatz from reading password hashes and secrets from its memory.");
            f.evidence = vec![format!("Lsa\\RunAsPPL = {lsa_ppl:?}")];
            f.manual = vec![t!("在注册表 HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa 中把 RunAsPPL 设为 1（启用 UEFI 锁定时为 2，需要 Secure Boot），然后重启；也可直接执行本项修复。", "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RunAsPPL to 1 (2 for UEFI lock, needs Secure Boot) and reboot; or apply the available fix.")];
            f.fix = Some("lsa_ppl_on".into());
            out.push(f);
        }
    }
    // Credential Guard / VBS summary
    if cg_running {
        let mut f = ctx.ok(t!("Credential Guard 已运行", "Credential Guard is running"));
        f.evidence = vec![format!(
            "SecurityServicesRunning = {:?} | VBS = {vbs_status}",
            services_running.arr_str("SecurityServicesRunning")
        )];
        out.push(f);
    } else {
        let mut f = ctx.finding(
            Severity::Info,
            t!(
                "Credential Guard 未运行（个人电脑可选）",
                "Credential Guard is not running (optional on a personal PC)"
            ),
        );
        f.detail = t!("Credential Guard 用虚拟化隔离域凭据，主要对域/企业环境有意义。个人电脑上它需要 VBS 和 UEFI+TPM。", "Credential Guard isolates domain credentials with virtualisation and mainly matters in domain/enterprise setups. On a personal PC it needs VBS plus UEFI and TPM.");
        f.evidence = vec![format!("VBS status = {vbs_status} | SecurityServicesRunning = {:?} | CG scenario = {cg_scen:?}, LsaCfgFlags = {cg_lsa:?}", services_running.arr_str("SecurityServicesRunning"))];
        out.push(f);
    }
    // VBS as an evidence line on the first finding when not running
    if vbs_status != 2 {
        if let Some(first) = out.first_mut() {
            first
                .evidence
                .push(format!("VBS status = {vbs_status} (not running)"));
        }
    }
    Ok(out)
}

fn test_mode(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let opts = reg::get_string_opt(Root::Lm, START_OPTIONS, "")
        .or_else(|| reg::get_string_opt(Root::Lm, START_OPTIONS, "SystemStartOptions"))
        .unwrap_or_default();
    let _ = opts;
    // SystemStartOptions is the default (unnamed) value of the key
    let raw = reg::get_raw(Root::Lm, START_OPTIONS, "")
        .ok()
        .and_then(|v| reg::value_string(&v))
        .unwrap_or_default();
    let upper = raw.to_ascii_uppercase();
    let mut hits = Vec::new();
    if upper.contains("TESTSIGNING") {
        hits.push("TESTSIGNING".to_string());
    }
    if upper.contains("DEBUG") && !upper.contains("DEBUGGING") {
        // NODEBUG is the default; a bare DEBUG switch is unusual
    }
    if hits.is_empty() {
        let mut f = ctx.ok(t!(
            "未开启测试签名 / 调试启动选项",
            "Test signing / debug boot options are off"
        ));
        f.evidence = vec![format!("SystemStartOptions = {}", raw.trim())];
        Ok(vec![f])
    } else {
        let mut f = ctx.finding(
            Severity::High,
            t!(
                "系统以测试签名模式启动（TESTSIGNING）",
                "Windows boots with test signing enabled (TESTSIGNING)"
            ),
        );
        f.detail = t!("测试签名模式允许加载没有正规签名的内核驱动，驱动签名强制被关闭；常见于外挂/破解工具或驱动开发环境，会显著削弱内核级防护。", "Test signing lets unsigned kernel drivers load and turns off driver signature enforcement; typical of game cheats/cracks or driver development and weakens kernel protection markedly.");
        f.evidence = vec![
            format!("SystemStartOptions = {}", raw.trim()),
            format!("flags: {}", hits.join(", ")),
        ];
        f.manual = vec![t!("以管理员身份运行：bcdedit /set testsigning off，然后重启（如提示安全启动阻止，需先在固件中关闭 Secure Boot 或先处理该驱动）。", "As administrator run 'bcdedit /set testsigning off' and reboot (if Secure Boot blocks it, handle the driver first).")];
        Ok(vec![f])
    }
}

fn activation(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let w = ctx.wmi()?;
    let rows = match w.query("SELECT Name, Description, LicenseStatus, PartialProductKey FROM SoftwareLicensingProduct WHERE ApplicationId='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL") {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!("activation query: {e:#}");
            return Ok(vec![ctx.ok(t!("无法查询激活状态（WMI 查询失败）", "Activation status could not be queried (WMI query failed)"))]);
        }
    };
    let licensed = rows.iter().find(|r| r.u("LicenseStatus") == Some(1));
    if let Some(r) = licensed {
        let mut f = ctx.ok(tf!(
            "Windows 已激活：{}",
            "Windows is activated: {}",
            r.s("Name").unwrap_or_default()
        ));
        f.evidence = vec![format!(
            "LicenseStatus = 1 | {}",
            r.s("Description").unwrap_or_default()
        )];
        Ok(vec![f])
    } else if rows.is_empty() {
        Ok(vec![ctx.finding(
            Severity::Info,
            t!(
                "没有找到激活信息（可能是特殊的 OEM/LTSC 映像）",
                "No activation information found (possibly a special OEM/LTSC image)"
            ),
        )])
    } else {
        let r = &rows[0];
        let st = r.u("LicenseStatus").unwrap_or(0);
        let st_name = match st {
            0 => "Unlicensed",
            2 => "OOB grace",
            3 => "Out-of-tolerance grace",
            4 => "Non-genuine grace",
            5 => "Notification",
            6 => "Extended grace",
            _ => "unknown",
        };
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "Windows 未激活（LicenseStatus = {st} {st_name}）",
                "Windows is not activated (LicenseStatus = {st} {st_name})"
            ),
        );
        f.detail = t!("未激活的系统不能进行个性化设置并会周期性打扰，也可能影响部分更新的获取。", "An unactivated system cannot personalise settings, nags periodically and may affect some updates.");
        f.evidence = vec![format!(
            "{}: LicenseStatus = {st} ({st_name})",
            r.s("Name").unwrap_or_default()
        )];
        f.manual = vec![t!(
            "设置 → 系统 → 激活，使用正版密钥或数字许可证激活。",
            "Settings -> System -> Activation and activate with a genuine key or digital licence."
        )];
        Ok(vec![f])
    }
}

fn credential_caching(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    // HardeningKitty / Microsoft baseline: WDigest must not cache plain-text passwords.
    // Windows 10 2004+ and Windows 11 disable it by default (value absent); an explicit 1 re-enables
    // the legacy behaviour that allows tools like Mimikatz (sekurlsa) to read clear-text passwords.
    let v = reg::get_u32_opt(Root::Lm, WDIGEST, "UseLogonCredential");
    let enabled = matches!(v, Some(x) if x != 0);
    if !enabled {
        let mut f = ctx.ok(t!(
            "WDigest 未缓存明文凭据（UseLogonCredential 为 0 / 缺省）",
            "WDigest does not cache plain-text credentials (UseLogonCredential is 0 / absent)"
        ));
        f.evidence = vec![format!(
            "HKLM\\{WDIGEST}\\UseLogonCredential = {v:?} (absent/0 = disabled)"
        )];
        return Ok(vec![f]);
    }
    let mut f = ctx.finding(
        Severity::High,
        t!(
            "WDigest 允许在内存中缓存明文凭据（UseLogonCredential = 1）",
            "WDigest is configured to cache plain-text credentials in memory (UseLogonCredential = 1)"
        ),
    );
    f.detail = t!(
        "启用该值后，登录时 lsass.exe 内存中会保留明文口令，Mimikatz 等凭据窃取工具可以直接读出。Windows 10 2004 / Windows 11 默认已禁用，只有旧系统兼容或恶意脚本/工具才会把它设为 1。",
        "With this value enabled, lsass.exe keeps plain-text passwords in memory during logon and credential tools such as Mimikatz can read them directly. Windows 10 2004 / Windows 11 disable it by default; only legacy compatibility tweaks or malicious scripts/tools set it to 1."
    );
    f.evidence = vec![format!("HKLM\\{WDIGEST}\\UseLogonCredential = {v:?}")];
    f.fix = Some("wdigest_off".into());
    Ok(vec![f])
}

fn legacy_features(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    // PowerShell 2.0 engine
    let ps_rt = reg::get_string_opt(
        Root::Lm,
        r"SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine",
        "RuntimeVersion",
    )
    .unwrap_or_default();
    let ps_ver = reg::get_string_opt(
        Root::Lm,
        r"SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine",
        "PowerShellVersion",
    )
    .unwrap_or_default();
    let ps2 = ps_rt.to_ascii_lowercase().contains("v2.0") || ps_ver.trim() == "2.0";
    if ps2 {
        let mut f = ctx.finding(
            Severity::Medium,
            t!(
                "Windows PowerShell 2.0 引擎仍安装",
                "The Windows PowerShell 2.0 engine is still installed"
            ),
        );
        f.detail = t!("PowerShell 2.0 没有脚本块日志、没有 AMSI、无法被现代安全机制约束，攻击者常用“降级到 v2”来绕过检测（PowerShell downgrade attack）。", "PowerShell 2.0 has no script-block logging, no AMSI and ignores modern controls; attackers downgrade to v2 to bypass detection.");
        f.evidence = vec![format!(
            "PowerShellEngine: RuntimeVersion = {ps_rt:?}, PowerShellVersion = {ps_ver:?}"
        )];
        f.manual = vec![t!("设置 → 系统 → 可选功能 → 更多 Windows 功能（或 dism /online /disable-feature /featurename:MicrosoftWindowsPowerShellV2Root /norestart）中取消“Windows PowerShell 2.0 引擎”。", "Settings -> System -> Optional features -> More Windows features (or dism /online /disable-feature /featurename:MicrosoftWindowsPowerShellV2Root /norestart) and remove Windows PowerShell 2.0 Engine.")];
        out.push(f);
    }
    // Telnet client
    let telnet = format!(
        r"{}\System32\telnet.exe",
        crate::sys::sysinfo::windows_dir()
    );
    if std::path::Path::new(&telnet).is_file() {
        let mut f = ctx.finding(
            Severity::Low,
            t!("已安装 Telnet 客户端", "The Telnet client is installed"),
        );
        f.detail = t!("Telnet 是明文协议，客户端常被攻击者用来做横向探测。不必要时可在可选功能中卸载。", "Telnet is plain text and its client is used by attackers for probing. Remove it in Optional features when not needed.");
        f.evidence = vec![format!("{telnet} exists")];
        out.push(f);
    }
    if out.is_empty() {
        let mut f = ctx.ok(t!(
            "未发现启用的遗留组件（PowerShell 2.0 引擎、Telnet 客户端）",
            "No enabled legacy components (PowerShell 2.0 engine, Telnet client)"
        ));
        f.evidence = vec![format!(
            "PowerShellEngine RuntimeVersion = {ps_rt:?}, telnet.exe present = false"
        )];
        out.push(f);
    }
    Ok(out)
}

/// AppLocker rules live under `Policies\Microsoft\Windows\SrpV2\<collection>\<rule-guid>`.
fn applocker_rules() -> (usize, Vec<String>) {
    let mut total = 0usize;
    let mut detail = Vec::new();
    for col in ["Exe", "Msi", "Script", "Dll", "Appx"] {
        let p = format!(r"SOFTWARE\Policies\Microsoft\Windows\SrpV2\{col}");
        let n = reg::enum_keys(Root::Lm, &p).len();
        if n > 0 {
            detail.push(format!("AppLocker {col}: {n} rule(s)"));
            total += n;
        }
    }
    (total, detail)
}

/// Software Restriction Policies: rules under `Safer\CodeIdentifiers\{Paths,Extensions}\...`.
fn srp_rules() -> (usize, Vec<String>) {
    let p = r"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers";
    let mut total = 0usize;
    let mut detail = Vec::new();
    for sub in ["Paths", "Extensions"] {
        let sp = format!(r"{p}\{sub}");
        let mut n = 0usize;
        for k in reg::enum_keys(Root::Lm, &sp) {
            n += 1 + reg::enum_keys(Root::Lm, &format!(r"{sp}\{k}")).len();
        }
        if n > 0 {
            detail.push(format!("SRP {sub}: {n} rule(s)"));
            total += n;
        }
    }
    (total, detail)
}

fn wdac_cip_files() -> usize {
    let dir = format!(
        r"{}\System32\CodeIntegrity\CiPolicies\Active",
        crate::sys::sysinfo::windows_dir()
    );
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    e.path().is_file()
                        && e.path()
                            .extension()
                            .map(|x| x.eq_ignore_ascii_case("cip"))
                            .unwrap_or(false)
                })
                .count()
        })
        .unwrap_or(0)
}

/// Application control posture: reports configured AppLocker / SRP rules and the number of active
/// WDAC/CI policy files. Informational; allowlist policies are never written automatically.
fn app_control(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let (al, al_detail) = applocker_rules();
    let (srp, srp_detail) = srp_rules();
    let wdac = wdac_cip_files();
    let mut ev = al_detail;
    ev.extend(srp_detail);
    ev.push(format!("WDAC CiPolicies\\Active *.cip files: {wdac}"));
    if al > 0 || srp > 0 {
        let mut f = ctx.ok(tf!(
            "已配置应用控制策略（AppLocker {a} 条 / SRP {s} 条 / WDAC 策略文件 {w} 个）",
            "Application control policies are configured (AppLocker {a} rules / SRP {s} rules / WDAC policy files {w})",
            a = al,
            s = srp,
            w = wdac
        ));
        f.evidence = ev;
        return Ok(vec![f]);
    }
    let mut f = ctx.finding(
        Severity::Info,
        tf!(
            "未配置 AppLocker / SRP 应用白名单（WDAC/CI 策略文件 {w} 个）",
            "No AppLocker / SRP application allow rules are configured ({w} WDAC/CI policy file(s))",
            w = wdac
        ),
    );
    f.detail = t!(
        "应用控制（AppLocker / SRP / WDAC）只允许受信任的程序与脚本运行，可显著提高勒索软件与木马的执行门槛。个人电脑并非必须启用，配置不当会影响软件安装/更新；高价值设备（财务、开发、存放敏感资料）建议评估启用 AppLocker 或 WDAC，并先用审核模式验证。WDAC 活动策略文件数量包含 Windows 自带策略，仅供参考。",
        "Application control (AppLocker / SRP / WDAC) only lets trusted programs and scripts run, significantly raising the bar for ransomware and trojans. It is optional on a personal PC and misconfiguration affects installs/updates; high-value devices (finance, development, sensitive data) should evaluate AppLocker or WDAC in audit mode first. The WDAC file count includes Windows built-in policies and is informational."
    );
    f.evidence = ev;
    f.advice = t!(
        "参考 Microsoft AppLocker / WDAC 文档在测试机或审核模式下评估；NetSafe 不会自动写入应用白名单策略。",
        "Evaluate with Microsoft AppLocker / WDAC documentation on a test machine or in audit mode first; NetSafe never writes application allowlist policies."
    );
    Ok(vec![f])
}
