//! Domain "autostart & persistence": Run keys, startup folders, Winlogon, IFEO debuggers, services
//! (paths, signatures, risky ones), scheduled tasks, WMI subscriptions and other hijack locations.
use std::collections::{HashMap, HashSet};

use anyhow::Result;
use windows::core::{Interface, GUID, PCWSTR};
use windows::Win32::System::Com::{CoCreateInstance, IPersistFile, CLSCTX_INPROC_SERVER, STGM};
use windows::Win32::UI::Shell::IShellLinkW;

use crate::catalog::patterns::RISKY_SERVICES;
use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::cmdline::{expand_service_path, is_under_windows, is_user_area, split_command};
use crate::sys::reg::{self, Root};
use crate::sys::scm::{self, DISABLED};
use crate::sys::wmi::RowExt;
use crate::sys::{schtasks, security, wmi};
use crate::{t, tf};

const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const IFEO: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const NTDLL_WIN: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "run_keys",
        Domain::Persistence,
        2,
        false,
        || {
            t!(
                "注册表自启动项 (Run / RunOnce)",
                "Registry autostart entries (Run / RunOnce)"
            )
        },
        run_keys,
    );
    add(
        v,
        "startup_folders",
        Domain::Persistence,
        2,
        false,
        || t!("启动文件夹中的快捷方式", "Shortcuts in startup folders"),
        startup_folders,
    );
    add(
        v,
        "winlogon",
        Domain::Persistence,
        1,
        false,
        || {
            t!(
                "Winlogon 与登录外壳设置",
                "Winlogon and logon shell settings"
            )
        },
        winlogon,
    );
    add(
        v,
        "ifeo",
        Domain::Persistence,
        1,
        false,
        || t!("IFEO 调试器劫持", "IFEO debugger hijack"),
        ifeo,
    );
    add(
        v,
        "services",
        Domain::Persistence,
        4,
        false,
        || {
            t!(
                "系统服务：路径、签名与高风险服务",
                "Services: paths, signatures and risky services"
            )
        },
        services,
    );
    add(
        v,
        "scheduled_tasks",
        Domain::Persistence,
        4,
        false,
        || t!("计划任务中的可疑命令", "Suspicious scheduled task commands"),
        scheduled_tasks,
    );
    add(
        v,
        "wmi_subscription",
        Domain::Persistence,
        1,
        false,
        || t!("WMI 永久事件订阅", "WMI permanent event subscriptions"),
        wmi_subscription,
    );
    add(
        v,
        "hijack_misc",
        Domain::Persistence,
        2,
        false,
        || {
            t!(
                "其他常见劫持点（AppInit/LSP/端口转发等）",
                "Other hijack spots (AppInit, LSP, port proxy ...)"
            )
        },
        hijack_misc,
    );
}

fn is_admin_only_dir(acc: &security::Access) -> bool {
    acc.write.is_empty() && !acc.null_dacl
}

/// Evaluate whether a program path sits in a place that ordinary users can modify.
struct WriteChecker {
    admin_sids: Vec<String>,
    dir_cache: HashMap<String, bool>,
    acl_cache: HashMap<String, String>,
}

impl WriteChecker {
    fn new() -> WriteChecker {
        let admin_sids = crate::sys::netapi::local_group_members("Administrators")
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.sid)
            .collect();
        WriteChecker {
            admin_sids,
            dir_cache: HashMap::new(),
            acl_cache: HashMap::new(),
        }
    }

    /// True when the directory holding this program is writable by non-administrators.
    fn dir_writable(&mut self, program: &str) -> bool {
        let p = std::path::Path::new(program);
        let dir = match p.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_string_lossy().to_string(),
            _ => return false,
        };
        if let Some(v) = self.dir_cache.get(&dir) {
            return *v;
        }
        let mut v = false;
        if let Ok(dacl) = security::file_dacl(&dir) {
            let acc = security::evaluate(&dacl, &self.admin_sids, &mut self.acl_cache);
            v = !is_admin_only_dir(&acc);
        }
        self.dir_cache.insert(dir, v);
        v
    }
}

/// A single autostart-style item found somewhere.
struct AutoItem {
    location: String,
    name: String,
    command: String,
    program: String,
}

/// Classifies autostart items: returns risky findings and the signed/benign evidence lines.
fn assess_items(
    ctx: &Ctx,
    items: Vec<AutoItem>,
    wc: &mut WriteChecker,
) -> (Vec<Finding>, Vec<String>, usize) {
    let mut risky: Vec<Finding> = Vec::new();
    let mut benign: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for it in items {
        let key = format!(
            "{}|{}",
            it.location.to_ascii_lowercase(),
            it.command.to_ascii_lowercase()
        );
        if !seen.insert(key) {
            continue;
        }
        let cmd_disp = if it.command.chars().count() > 160 {
            format!("{}…", it.command.chars().take(160).collect::<String>())
        } else {
            it.command.clone()
        };
        let prog = expand_service_path(&it.program);
        if it.program.is_empty() {
            benign.push(format!("{} \\ {} = (empty)", it.location, it.name));
            continue;
        }
        // bare file name without a path: resolved from System32 by Windows
        let has_path = prog.contains('\\') || prog.contains('/') || prog.contains(':');
        if !has_path {
            benign.push(format!(
                "{} \\ {} = {} (system command)",
                it.location, it.name, cmd_disp
            ));
            continue;
        }
        if !std::path::Path::new(&prog).is_file() {
            let mut f = ctx.finding(
                Severity::Low,
                tf!(
                    "自启动项指向不存在的程序：{}",
                    "Autostart entry points to a missing program: {}",
                    it.name
                ),
            );
            f.evidence = vec![format!("{} \\ {} = {}", it.location, it.name, cmd_disp)];
            f.advice = t!(
                "多为已卸载软件残留的失效项：在任务管理器 → 启动应用 中禁用它，或删除对应的注册表 Run 值；若你不认识这个名称，先用 Defender 完整扫描确认没有恶意程序借用该名称。",
                "Usually a stale entry left by uninstalled software: disable it in Task Manager -> Startup apps or delete the Run value in the registry. If you do not recognise the name, run a Defender full scan first in case malware is reusing it."
            );
            risky.push(f);
            continue;
        }
        let sig = crate::sys::process::verify_cached(&prog, true);
        let user_area = is_user_area(&prog) || wc.dir_writable(&prog);
        if !sig.signed() {
            let mut f = ctx.review(
                Severity::High,
                tf!(
                    "无有效签名的自启动项：{}",
                    "Autostart entry without a valid signature: {}",
                    it.name
                ),
            );
            f.detail = t!("这个开机自启的目标没有可验证的数字签名（可能是脚本，或已被篡改的程序，或绿色软件）。请确认它是什么；来路不明的无签名自启动是恶意软件驻留的常见方式。", "This autostart target has no verifiable digital signature (a script, a tampered program or a portable app). Confirm what it is; unsigned autostarts of unknown origin are a common way malware persists.");
            f.evidence = vec![
                format!("{} \\ {} = {}", it.location, it.name, cmd_disp),
                format!(
                    "program: {prog} | signature: {:?} {} | signer: {}",
                    sig.sig,
                    if sig.company.is_empty() {
                        String::new()
                    } else {
                        format!("({})", sig.company)
                    },
                    if sig.signer.is_empty() {
                        "-"
                    } else {
                        sig.signer.as_str()
                    }
                ),
            ];
            f.advice = t!("在 任务管理器 → 启动应用 或对应注册表位置确认来源；不认识就禁用并删除。", "Check where it comes from (Task Manager -> Startup apps or the registry location); disable and delete if you do not recognise it.");
            risky.push(f);
        } else if user_area {
            let mut f = ctx.review(
                Severity::Low,
                tf!(
                    "自启动项位于用户可写目录：{}",
                    "Autostart entry in a user-writable directory: {}",
                    it.name
                ),
            );
            f.detail = t!("程序有有效签名，但放在普通用户可写的位置（AppData/Temp 或用户有写权限的目录）。任何以你身份运行的程序都能替换它，下次登录就会执行替换后的内容；常见于 Electron/浏览器类软件，请确认是你安装的。", "The program is validly signed but sits where ordinary users can write (AppData/Temp or a user-writable directory). Anything running as you can replace it and it runs at next logon; common for Electron/browser software, so confirm you installed it.");
            f.evidence = vec![
                format!("{} \\ {} = {}", it.location, it.name, cmd_disp),
                format!("program: {prog} | signer: {} ({})", sig.signer, sig.company),
            ];
            f.advice = t!(
                "确认该软件是你安装的且需要开机自启；不需要就在 任务管理器 → 启动应用 中禁用。若软件支持，将其更新/迁移到 Program Files 或关闭其自启动以减少被替换的风险。",
                "Confirm the software is yours and needs to autostart; if not, disable it in Task Manager -> Startup apps. Where the software supports it, update/move it under Program Files or turn off its autostart to reduce replacement risk."
            );
            risky.push(f);
        } else {
            benign.push(format!(
                "{} \\ {} = {} → {} ({}, {})",
                it.location,
                it.name,
                cmd_disp,
                prog,
                sig.signer,
                if sig.company.is_empty() {
                    "-"
                } else {
                    &sig.company
                }
            ));
        }
    }
    let n = benign.len();
    (risky, benign, n)
}

fn push_auto_items_from_hive(
    items: &mut Vec<AutoItem>,
    hive: Root,
    prefix: &str,
    label: &str,
    path: &str,
) {
    for (name, val) in reg::enum_values(hive, path) {
        if let Some(cmd) = reg::value_string(&val) {
            let cmd = cmd.trim().to_string();
            if cmd.is_empty() {
                continue;
            }
            let (program, _) = split_command(&cmd);
            items.push(AutoItem {
                location: format!("{label}{prefix}{path}"),
                name,
                command: cmd,
                program,
            });
        }
    }
}

fn run_keys(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut items = Vec::new();
    for (path, label) in [
        (RUN_KEY, "HKLM"),
        (RUN_ONCE, "HKLM"),
        (
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "HKLM(WOW64)",
        ),
        (
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKLM(WOW64)",
        ),
        (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            "HKLM(Policy)",
        ),
    ] {
        push_auto_items_from_hive(&mut items, Root::Lm, "", label, path);
    }
    let sids = reg::loaded_user_sids();
    if sids.is_empty() {
        for (path, label) in [
            (RUN_KEY, "HKCU"),
            (RUN_ONCE, "HKCU"),
            (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                "HKCU(Policy)",
            ),
        ] {
            push_auto_items_from_hive(&mut items, Root::Cu, "", label, path);
        }
    } else {
        for sid in sids {
            for (path, label) in [
                (RUN_KEY, format!("HKU\\{sid}")),
                (RUN_ONCE, format!("HKU\\{sid}")),
                (
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                    format!("HKU\\{sid}(Policy)"),
                ),
            ] {
                let p = format!("{sid}\\{path}");
                push_auto_items_from_hive(&mut items, Root::U, "", &label, &p);
            }
        }
    }
    let mut wc = WriteChecker::new();
    let (mut risky, benign, n) = assess_items(ctx, items, &mut wc);
    if risky.is_empty() {
        let mut f = ctx.ok(tf!(
            "{n} 个自启动项均为已签名的正常程序",
            "{n} autostart entries are signed, normal programs",
            n = n
        ));
        f.evidence = benign.into_iter().take(40).collect();
        Ok(vec![f])
    } else {
        let mut inv = ctx.finding(Severity::Info, t!("自启动项清单", "Autostart inventory"));
        inv.evidence = benign.into_iter().take(40).collect();
        risky.push(inv);
        Ok(risky)
    }
}

fn resolve_lnk(path: &str) -> Option<String> {
    const CLSID_SHELL_LINK: GUID = GUID::from_u128(0x00021401_0000_0000_C000_000000000046);
    unsafe {
        let link: IShellLinkW =
            CoCreateInstance(&CLSID_SHELL_LINK, None, CLSCTX_INPROC_SERVER).ok()?;
        let pf: IPersistFile = link.cast().ok()?;
        let w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        pf.Load(PCWSTR(w.as_ptr()), STGM(0)).ok()?;
        let mut buf = [0u16; 1024];
        link.GetPath(&mut buf, std::ptr::null_mut(), 0).ok()?;
        let len = buf.iter().position(|c| *c == 0).unwrap_or(0);
        if len == 0 {
            None
        } else {
            Some(String::from_utf16_lossy(&buf[..len]))
        }
    }
}

fn startup_folders(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut folders: Vec<(String, String)> = Vec::new();
    let common = reg::get_string_opt(
        Root::Lm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        "Common Startup",
    )
    .map(|s| crate::sys::sysinfo::expand_env(&s))
    .unwrap_or_else(|| r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp".to_string());
    folders.push(("all users".into(), common));
    for sid in reg::loaded_user_sids() {
        let prof = reg::get_string_opt(
            Root::Lm,
            &format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"),
            "ProfileImagePath",
        )
        .map(|s| crate::sys::sysinfo::expand_env(&s))
        .unwrap_or_default();
        if prof.is_empty() {
            continue;
        }
        folders.push((
            format!("user {sid}"),
            format!(r"{prof}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
        ));
    }
    let mut items = Vec::new();
    let mut wc = WriteChecker::new();
    for (who, folder) in &folders {
        let rd = match std::fs::read_dir(folder) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let p = e.path();
            let ps = p.to_string_lossy().to_string();
            let target = if ps.to_ascii_lowercase().ends_with(".lnk") {
                resolve_lnk(&ps).unwrap_or_default()
            } else {
                ps.clone()
            };
            if target.is_empty() {
                let mut f = ctx.finding(
                    Severity::Low,
                    tf!(
                        "启动文件夹中有无法解析的快捷方式：{}",
                        "Unresolvable shortcut in a startup folder: {}",
                        name
                    ),
                );
                f.evidence = vec![format!("{who}: {ps}")];
                f.advice = t!("用记事本或 strings 查看这个 .lnk 的目标，或直接删除它。", "Inspect the .lnk target with a hex/text viewer or delete it if you do not recognise it.");
                return Ok(vec![f]);
            }
            let (program, _) = split_command(&target);
            items.push(AutoItem {
                location: format!("Startup [{who}]"),
                name,
                command: target.clone(),
                program,
            });
        }
    }
    let (mut risky, benign, n) = assess_items(ctx, items, &mut wc);
    if risky.is_empty() {
        let mut f = ctx.ok(tf!(
            "启动文件夹中有 {n} 个快捷方式，均指向已签名的程序",
            "{n} shortcuts in startup folders, all pointing to signed programs",
            n = n
        ));
        f.evidence = benign.into_iter().take(30).collect();
        Ok(vec![f])
    } else {
        let mut inv = ctx.finding(
            Severity::Info,
            t!("启动文件夹清单", "Startup folder inventory"),
        );
        inv.evidence = benign.into_iter().take(30).collect();
        risky.push(inv);
        Ok(risky)
    }
}

fn winlogon(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let win = crate::sys::sysinfo::windows_dir();
    let expected_userinit = format!(r"{win}\system32\userinit.exe")
        .to_ascii_lowercase()
        .replace('/', "\\");
    let shell =
        reg::get_string_opt(Root::Lm, WINLOGON, "Shell").unwrap_or_else(|| "explorer.exe".into());
    let userinit = reg::get_string_opt(Root::Lm, WINLOGON, "Userinit").unwrap_or_default();
    let gina = reg::get_string_opt(Root::Lm, WINLOGON, "GinaDLL");
    let taskman = reg::get_string_opt(Root::Lm, WINLOGON, "Taskman");
    let ev = vec![
        format!("Shell = {:?} (default explorer.exe)", shell),
        format!("Userinit = {:?}", userinit),
    ];
    let mut out = Vec::new();
    let shell_ok = shell
        .trim()
        .trim_matches('"')
        .eq_ignore_ascii_case("explorer.exe")
        || shell
            .trim()
            .trim_matches('"')
            .to_ascii_lowercase()
            .ends_with(r"\explorer.exe");
    if !shell_ok {
        let mut f = ctx.finding(
            Severity::High,
            tf!(
                "Winlogon Shell 被修改为：{}",
                "Winlogon Shell was changed to: {}",
                shell
            ),
        );
        f.detail = t!("正常情况下登录后启动的是 explorer.exe。被改成其他程序时，那个程序会在每次登录时先于桌面运行——这是恶意软件和某些“美化/激活”工具常用的驻留方式。", "Normally explorer.exe starts after logon. When it is changed, that other program runs at every logon before the desktop, a common persistence spot for malware and some 'tweak/activation' tools.");
        f.evidence = ev.clone();
        f.advice = t!(
            "确认这是你特意设置的；否则把 Shell 改回 explorer.exe。",
            "Confirm you set this on purpose; otherwise set Shell back to explorer.exe."
        );
        out.push(f);
    }
    let ui_norm = userinit
        .trim()
        .trim_end_matches(',')
        .trim_matches('"')
        .to_ascii_lowercase()
        .replace('/', "\\");
    if !userinit.is_empty() && ui_norm != expected_userinit {
        let mut f = ctx.finding(
            Severity::High,
            tf!(
                "Winlogon Userinit 被修改为：{}",
                "Winlogon Userinit was changed to: {}",
                userinit
            ),
        );
        f.detail = t!("Userinit 正常只应是 system32\\userinit.exe。在其中追加或替换程序意味着每次登录都会自动运行它。", "Userinit should only be system32\\userinit.exe. Appending or replacing it means a program runs automatically at every logon.");
        f.evidence = ev.clone();
        f.advice = t!(
            "把 Userinit 改回 C:\\Windows\\system32\\userinit.exe,",
            "Set Userinit back to C:\\Windows\\system32\\userinit.exe,"
        );
        out.push(f);
    }
    if let Some(g) = &gina {
        let mut f = ctx.finding(
            Severity::High,
            tf!(
                "存在 GinaDLL 登录劫持：{}",
                "GinaDLL logon hijack present: {}",
                g
            ),
        );
        f.evidence = vec![format!("GinaDLL = {g}")];
        out.push(f);
    }
    if let Some(tm) = &taskman {
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "Winlogon Taskman 被设置：{}",
                "Winlogon Taskman is set: {}",
                tm
            ),
        );
        f.evidence = vec![format!("Taskman = {tm}")];
        out.push(f);
    }
    // per-user Winlogon overrides + legacy load/run values
    for sid in reg::loaded_user_sids() {
        let base = format!(r"{sid}\SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        for (val, label) in [("Shell", "Shell"), ("Userinit", "Userinit")] {
            if let Some(v) = reg::get_string_opt(Root::U, &format!(r"{base}\Winlogon"), val) {
                let ok = v
                    .trim()
                    .trim_matches('"')
                    .eq_ignore_ascii_case("explorer.exe")
                    || v.trim()
                        .trim_end_matches(',')
                        .trim_matches('"')
                        .to_ascii_lowercase()
                        .replace('/', "\\")
                        == expected_userinit;
                if !ok {
                    let mut f = ctx.finding(
                        Severity::High,
                        tf!(
                            "用户级 Winlogon {} 被修改：{}",
                            "Per-user Winlogon {} was changed: {}",
                            label,
                            v
                        ),
                    );
                    f.evidence = vec![format!("HKU\\{base}\\Winlogon\\{val} = {v}")];
                    out.push(f);
                }
            }
        }
        for val in ["load", "run"] {
            if let Some(v) = reg::get_string_opt(Root::U, &format!(r"{base}\Windows"), val) {
                if !v.trim().is_empty() {
                    let mut f = ctx.finding(
                        Severity::Medium,
                        tf!(
                            "存在旧式 Win16 自启动项 {} = {}",
                            "Legacy Win16 autostart present: {} = {}",
                            val,
                            v
                        ),
                    );
                    f.evidence = vec![format!("HKU\\{base}\\Windows\\{val} = {v}")];
                    out.push(f);
                }
            }
        }
    }
    if out.is_empty() {
        let mut f = ctx.ok(t!(
            "Winlogon 的 Shell / Userinit 为系统默认值",
            "Winlogon Shell / Userinit are at their defaults"
        ));
        f.evidence = ev;
        Ok(vec![f])
    } else {
        Ok(out)
    }
}

fn ifeo(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut entries: Vec<(String, String, String)> = Vec::new(); // (hive label, exe, debugger)
    for label in ["HKLM", "HKLM(WOW64)"] {
        let path = if label == "HKLM" {
            IFEO.to_string()
        } else {
            r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
                .to_string()
        };
        for exe in reg::enum_keys(Root::Lm, &path) {
            if let Some(d) = reg::get_string_opt(Root::Lm, &format!(r"{path}\{exe}"), "Debugger") {
                if !d.trim().is_empty() {
                    entries.push((label.to_string(), exe, d));
                }
            }
        }
        let silent = if label == "HKLM" {
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit".to_string()
        } else {
            r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
                .to_string()
        };
        for exe in reg::enum_keys(Root::Lm, &silent) {
            if let Some(m) =
                reg::get_string_opt(Root::Lm, &format!(r"{silent}\{exe}"), "MonitorProcess")
            {
                entries.push((label.to_string(), format!("SilentProcessExit\\{exe}"), m));
            }
        }
    }
    if entries.is_empty() {
        return Ok(vec![ctx.ok(t!(
            "未发现 IFEO / SilentProcessExit 调试器劫持",
            "No IFEO / SilentProcessExit debugger hijack found"
        ))]);
    }
    let mut out = Vec::new();
    let mut smartscreen = false;
    for (hive, exe, dbg) in entries {
        let is_ss = exe.eq_ignore_ascii_case("smartscreen.exe");
        smartscreen |= is_ss;
        let mut f = ctx.finding(
            Severity::High,
            tf!(
                "映像劫持 (IFEO)：{} → {}",
                "Image File Execution Options hijack: {} → {}",
                exe,
                dbg
            ),
        );
        f.detail = t!("IFEO 的 Debugger 值会让 Windows 在启动该程序时改为运行指定程序。恶意软件用它来“杀死”安全工具（如 smartscreen.exe）、劫持常用程序，或让程序以调试方式被替换运行。除开发调试外，这项值几乎总是异常。", "The IFEO Debugger value makes Windows run another program instead of the target. Malware uses it to kill security tools (e.g. smartscreen.exe), hijack common programs or wrap them. Outside development debugging this value is almost always abnormal.");
        f.evidence = vec![format!(
            "{hive}\\Image File Execution Options\\{exe}\\Debugger = {dbg}"
        )];
        if is_ss {
            f.fix = Some("smartscreen_restore".into());
        } else {
            f.advice = t!("确认你是否用调试器注册过这个程序；否则删除该 Debugger 值。", "Confirm whether you registered a debugger for this program; otherwise delete the Debugger value.");
        }
        out.push(f);
    }
    let _ = smartscreen;
    Ok(out)
}

fn services(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let all = scm::query_all()?;
    let mut wc = WriteChecker::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut third_party: Vec<String> = Vec::new();
    let mut checked = 0usize;
    // Remote Desktop services (TermService, SessionEnv, UmRdpService) exist on every Windows and
    // start manually by default; they are only worth flagging while RDP is enabled or running.
    let rdp_enabled = {
        let pol = reg::get_u32_opt(
            Root::Lm,
            r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
            "fDenyTSConnections",
        );
        let ts = reg::get_u32_opt(
            Root::Lm,
            r"SYSTEM\CurrentControlSet\Control\Terminal Server",
            "fDenyTSConnections",
        );
        matches!((pol, ts), (Some(0), _) | (None, Some(0)))
    };

    for s in &all {
        if s.start == u32::MAX || s.start == DISABLED || s.name.is_empty() {
            continue;
        }
        checked += 1;
        // ---- known risky services
        if let Some(r) = RISKY_SERVICES
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case(&s.name))
        {
            let sev = match r.sev {
                0 => Severity::High,
                1 => Severity::Medium,
                _ => Severity::Low,
            };
            let mut f = ctx.finding(
                sev,
                tf!(
                    "启用了高风险服务：{} ({})",
                    "Risky service is enabled: {} ({})",
                    s.name,
                    r.label
                ),
            );
            f.detail = format!("{} {}", r.zh, r.en);
            f.evidence = vec![format!(
                "{} ({}): start={}, state={}",
                s.name,
                s.display,
                scm::start_name(s.start),
                if s.running() { "running" } else { "stopped" }
            )];
            if r.fix {
                f.fix = Some("risky_services_off".into());
            } else {
                f.advice = t!("如无明确用途，可在“服务”管理单元中将其启动类型改为“禁用”。", "Unless you have a specific need, set its startup type to Disabled in the Services console.");
            }
            findings.push(f);
        }
        if crate::catalog::patterns::RDP_SERVICES
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&s.name))
            && (rdp_enabled || s.running())
        {
            let mut f = ctx.finding(
                Severity::Medium,
                tf!(
                    "远程桌面相关服务处于活动状态：{} ({})",
                    "A Remote Desktop related service is active: {} ({})",
                    s.name,
                    s.display
                ),
            );
            f.detail = t!("远程桌面处于启用或运行状态。如不使用远程桌面，请关闭它（本工具“修复”中的“关闭远程桌面”会把 fDenyTSConnections 设回 1 并停止相关服务）。", "Remote Desktop is enabled or running. If you do not use it, turn it off (the 'Disable Remote Desktop' fix sets fDenyTSConnections back to 1 and stops the related services).");
            f.evidence = vec![format!(
                "{} ({}): start={}, state={} | rdp fDenyTSConnections enabled={rdp_enabled}",
                s.name,
                s.display,
                scm::start_name(s.start),
                if s.running() { "running" } else { "stopped" }
            )];
            f.fix = Some("rdp_off".into());
            findings.push(f);
        }
        let raw_path = s.path.trim().to_string();
        if raw_path.is_empty() {
            continue;
        }
        // ---- unquoted path with spaces (classic privilege escalation)
        let starts_quoted = raw_path.starts_with('"');
        let expanded_raw = expand_service_path(&raw_path);
        if !starts_quoted {
            let before_exe = expanded_raw
                .to_ascii_lowercase()
                .find(".exe ")
                .map(|i| &expanded_raw[..i + 4])
                .map(|x| x.to_string());
            if let Some(real) = before_exe {
                if real.contains(' ') {
                    // there is a space before the ".exe " that ends the image name
                    let mut hijack = Vec::new();
                    let lower = expanded_raw.to_ascii_lowercase();
                    let mut idx = 0usize;
                    while let Some(pos) = lower[idx..].find(' ') {
                        let cut = idx + pos;
                        let prefix = &expanded_raw[..cut];
                        if std::path::Path::new(prefix).is_dir() {
                            let dacl = security::file_dacl(prefix).ok();
                            if let Some(d) = dacl {
                                let acc = security::evaluate(&d, &wc.admin_sids, &mut wc.acl_cache);
                                if !is_admin_only_dir(&acc) {
                                    hijack.push(format!("{prefix} (writable by: {:?})", acc.write));
                                }
                            }
                        }
                        idx = cut + 1;
                    }
                    if !hijack.is_empty() {
                        let sev = if s.is_system_account() {
                            Severity::Critical
                        } else {
                            Severity::High
                        };
                        let mut f = ctx.finding(sev, tf!("服务 {} 的路径未加引号且以特权账户运行（可被路径劫持）", "Service {} has an unquoted path running as a privileged account (path hijack)", s.name));
                        f.detail = t!("二进制路径含空格却没有加引号：Windows 会依次尝试 C:\\Program.exe、C:\\Program Files\\App.exe 等候选。普通用户能写入的目录若出现在真实路径之前，就能放置同名程序以服务权限执行。", "The binary path contains spaces without quotes: Windows tries C:\\Program.exe, C:\\Program Files\\App.exe and so on. If a directory ordinary users can write appears before the real path, a same-named program there runs with the service's rights.");
                        f.evidence = vec![format!("{} ({}): {}", s.name, s.display, raw_path)];
                        f.evidence.extend(hijack);
                        f.advice = t!("给服务路径加上引号，或把程序安装到不含空格的目录。", "Add quotes around the service path or install the program in a path without spaces.");
                        findings.push(f);
                    } else {
                        let mut f = ctx.finding(
                            Severity::Low,
                            tf!(
                                "服务 {} 的路径未加引号（含空格）",
                                "Service {} has an unquoted path containing spaces",
                                s.name
                            ),
                        );
                        f.detail = t!("目前真实路径之前的目录都不可被普通用户写入，暂时无法利用；仍建议给路径加引号。", "No directory before the real path is writable by ordinary users right now, so it is not exploitable at the moment; quoting the path is still recommended.");
                        f.evidence = vec![format!("{}: {}", s.name, raw_path)];
                        findings.push(f);
                    }
                }
            }
        }
        // ---- binary location / signature
        let (prog, _) = split_command(&expanded_raw);
        if prog.is_empty() || !std::path::Path::new(&prog).is_file() {
            continue;
        }
        if is_under_windows(&prog) {
            continue;
        }
        let user_area = is_user_area(&prog) || wc.dir_writable(&prog);
        if user_area {
            let sev = if s.is_system_account() {
                Severity::Critical
            } else {
                Severity::High
            };
            let mut f = ctx.finding(
                sev,
                tf!(
                    "服务 {} 的程序位于用户可写目录（运行账户：{}）",
                    "Service {} runs a program from a user-writable directory (account: {})",
                    s.name,
                    s.account
                ),
            );
            f.detail = t!("该服务以高权限运行，但它的可执行文件放在普通用户能改写的目录里。任何本地用户（或恶意软件）替换这个文件后，服务下次启动就会以同样的权限运行它。", "The service runs with high privileges but its executable sits where ordinary users can write. Anyone local (or malware) who replaces the file gets the service's rights at next start.");
            f.evidence = vec![format!(
                "{} ({}): {} | start={} | account={}",
                s.name,
                s.display,
                prog,
                scm::start_name(s.start),
                s.account
            )];
            findings.push(f);
            continue;
        }
        let sig = crate::sys::process::verify_cached(&prog, true);
        if !sig.signed() {
            let mut f = ctx.review(
                Severity::Medium,
                tf!(
                    "服务 {} 的程序没有有效签名：{}",
                    "Service {} runs an unsigned program: {}",
                    s.name,
                    prog
                ),
            );
            f.detail = t!("非 Windows 目录下的自动启动服务，其程序既没有有效签名也不在系统目录；请确认它属于你安装的软件。", "An auto-start service outside the Windows directory whose program has no valid signature; confirm it belongs to software you installed.");
            f.evidence = vec![format!(
                "{} ({}): {} | start={} | account={} | signature={:?}",
                s.name,
                s.display,
                prog,
                scm::start_name(s.start),
                s.account,
                sig.sig
            )];
            findings.push(f);
        } else {
            third_party.push(format!(
                "{} ({}) → {} [{}] start={}",
                s.name,
                s.display,
                prog,
                if sig.signer.is_empty() {
                    sig.company.as_str()
                } else {
                    sig.signer.as_str()
                },
                scm::start_name(s.start)
            ));
        }
    }
    if findings.is_empty() {
        let mut f = ctx.ok(tf!(
            "{n} 个已启用的服务未发现问题（路径/签名/高风险服务）",
            "{n} enabled services checked: no path, signature or risky-service problems",
            n = checked
        ));
        f.evidence = third_party.into_iter().take(40).collect();
        Ok(vec![f])
    } else {
        if !third_party.is_empty() {
            let mut inv = ctx.finding(
                Severity::Info,
                tf!(
                    "已签名的第三方服务：{n} 个",
                    "Signed third-party services: {n}",
                    n = third_party.len()
                ),
            );
            inv.evidence = third_party.into_iter().take(40).collect();
            findings.push(inv);
        }
        Ok(findings)
    }
}

fn task_action_text(a: &schtasks::TaskAction) -> String {
    if a.args.is_empty() {
        a.command.clone()
    } else {
        format!("{} {}", a.command, a.args)
    }
}

fn scheduled_tasks(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let (tasks, unreadable) = schtasks::all();
    let mut findings: Vec<Finding> = Vec::new();
    let mut inventory: Vec<String> = Vec::new();
    let mut wc = WriteChecker::new();
    let mut flagged_tasks: HashSet<String> = HashSet::new();
    let total = tasks.len();

    for task in &tasks {
        let ms_task = task.path.to_ascii_lowercase().starts_with(r"\microsoft\");
        let mut task_flagged = false;
        for act in &task.actions {
            let text = task_action_text(act);
            let lower = text.to_ascii_lowercase();
            let hits = crate::catalog::patterns::suspicious_hits(&lower);
            let strong: Vec<&'static str> =
                hits.iter().filter(|h| h.strong).map(|h| h.label).collect();
            let weak: Vec<&'static str> =
                hits.iter().filter(|h| !h.strong).map(|h| h.label).collect();
            let (prog, _) = split_command(&act.command);
            let prog_exp = expand_service_path(&prog);
            let user_area = !prog_exp.is_empty()
                && (is_user_area(&prog_exp)
                    || (std::path::Path::new(&prog_exp).is_file() && wc.dir_writable(&prog_exp)));
            let exists = prog_exp.is_empty()
                || !prog_exp.contains(':')
                || std::path::Path::new(&prog_exp).is_file();
            if !strong.is_empty() {
                let mut f = ctx.finding(
                    Severity::High,
                    tf!(
                        "可疑的计划任务：{}",
                        "Suspicious scheduled task: {}",
                        task.path
                    ),
                );
                f.detail = t!("任务的命令行包含脚本下载/编码执行/防御篡改类的特征。正常软件的计划任务只调用自身程序；请确认这个任务是谁创建的。", "The task's command line has the hallmarks of script downloading, encoded execution or defence tampering. Legitimate software calls its own program; confirm who created this task.");
                let mut ev = vec![format!(
                    "command: {}",
                    if text.chars().count() > 300 {
                        format!("{}…", text.chars().take(300).collect::<String>())
                    } else {
                        text.clone()
                    }
                )];
                ev.push(format!("matched: {}", strong.join("; ")));
                ev.push(format!(
                    "author: {} | user: {} | logon: {} | run level: {} | triggers: {}",
                    task.author,
                    task.user,
                    task.logon_type,
                    task.run_level,
                    task.triggers.join(",")
                ));
                f.evidence = ev;
                f.fix = None;
                f.advice = t!("在 taskschd.msc 中查看该任务的“操作/触发器/作者”；不认识就禁用并删除，随后排查其来源。", "Inspect the task's Actions/Triggers/Author in taskschd.msc; if you do not recognise it, disable and delete it, then find where it came from.");
                findings.push(f);
                task_flagged = true;
            } else if !weak.is_empty() && !ms_task {
                // hidden window / execution-policy bypass around a script host: common in legit
                // automation too, so Medium + Review (half weight) with the command line shown in full
                let mut f = ctx.review(Severity::Medium, tf!("计划任务用隐藏窗口/绕过执行策略的方式运行脚本：{}", "Scheduled task runs a script with a hidden window / execution-policy bypass: {}", task.path));
                f.detail = t!("命令行通过 -WindowStyle Hidden、ExecutionPolicy Bypass 等方式在不显示窗口的情况下运行脚本。很多正规软件和自建脚本也这么做；请确认脚本路径和内容是你认识的、且所在目录普通用户不可写。", "The command runs a script without a window using -WindowStyle Hidden or ExecutionPolicy Bypass. Legitimate software and self-made scripts do this too; confirm you know the script path and content and that ordinary users cannot modify its folder.");
                f.evidence = vec![
                    format!(
                        "command: {}",
                        if text.chars().count() > 300 {
                            format!("{}…", text.chars().take(300).collect::<String>())
                        } else {
                            text.clone()
                        }
                    ),
                    format!("matched: {}", weak.join("; ")),
                    format!(
                        "user: {} | run level: {} | triggers: {}",
                        task.user,
                        task.run_level,
                        task.triggers.join(",")
                    ),
                ];
                f.advice = t!("确认这个脚本是你的或来自可信软件；否则禁用并删除该任务。", "Confirm the script is yours or from trusted software; otherwise disable and delete the task.");
                findings.push(f);
                task_flagged = true;
            } else if user_area && !ms_task && prog_exp.contains(':') {
                let sig = if std::path::Path::new(&prog_exp).is_file() {
                    Some(crate::sys::process::verify_cached(&prog_exp, false))
                } else {
                    None
                };
                let signed = sig.as_ref().map(|s| s.signed()).unwrap_or(false);
                let sev = if signed {
                    Severity::Medium
                } else {
                    Severity::High
                };
                let title = if signed {
                    tf!(
                        "计划任务运行用户可写目录中的程序（已签名）：{}",
                        "Scheduled task runs a signed program from a user-writable directory: {}",
                        task.path
                    )
                } else {
                    tf!("计划任务运行用户可写目录中的未签名程序/脚本：{}", "Scheduled task runs an unsigned program/script from a user-writable directory: {}", task.path)
                };
                let mut f = ctx.review(sev, title);
                f.detail = if signed {
                    t!("任务的目标程序有有效签名，但放在普通用户可写的位置（AppData/Temp 或用户有写权限的目录）：任何以你身份运行的进程都能把它换掉，任务下次触发时就会执行替换后的内容。", "The task's target is validly signed but sits where ordinary users can write (AppData/Temp or a user-writable directory): anything running as you can replace it and it runs when the task fires next.")
                } else {
                    t!("任务的目标是位于普通用户可写目录的程序或脚本（bat/vbs/ps1 之类的脚本没有数字签名属正常）。任何以你身份运行的进程都能替换它，任务下次触发时就会以任务账户的权限执行替换后的内容。", "The task's target is a program or script in a user-writable directory (scripts such as bat/vbs/ps1 carry no signature by design). Anything running as you can replace it, and it runs with the task account's rights when the task fires next.")
                };
                f.evidence = vec![
                    format!("{} → {}", task.path, prog_exp),
                    format!(
                        "author: {} | user: {} | triggers: {}",
                        task.author,
                        task.user,
                        task.triggers.join(",")
                    ),
                ];
                f.advice = t!("确认它属于你安装的软件或你写的脚本；否则禁用并删除该任务。", "Confirm it belongs to software you installed or a script you wrote; otherwise disable and delete the task.");
                findings.push(f);
                task_flagged = true;
            } else if !exists
                && !ms_task
                && !prog_exp.to_ascii_lowercase().contains("powershell")
                && !prog_exp.to_ascii_lowercase().contains("cmd")
            {
                let mut f = ctx.finding(
                    Severity::Low,
                    tf!(
                        "计划任务指向不存在的程序：{}",
                        "Scheduled task points to a missing program: {}",
                        task.path
                    ),
                );
                f.evidence = vec![format!("{} → {}", task.path, prog_exp)];
                findings.push(f);
                task_flagged = true;
            }
        }
        if task_flagged {
            flagged_tasks.insert(task.path.clone());
            continue;
        }
        // hidden tasks outside the Microsoft folder, mostly informational
        if task.hidden && !ms_task {
            let mut f = ctx.finding(
                Severity::Low,
                tf!("隐藏的计划任务：{}", "Hidden scheduled task: {}", task.path),
            );
            f.detail = t!("任务被标记为“隐藏”，在任务计划程序的列表里默认不可见。第三方软件很少这样做。", "The task is marked Hidden so the Task Scheduler console hides it by default. Third-party software rarely does this.");
            f.evidence = vec![format!(
                "author: {} | user: {} | command: {}",
                task.author,
                task.user,
                task.actions
                    .iter()
                    .map(task_action_text)
                    .collect::<Vec<_>>()
                    .join(" ; ")
            )];
            f.advice = t!(
                "在“任务计划程序”中查看该任务的作者与操作：若确认是 Google 更新等可信软件的隐藏任务可保留；不认识或操作可疑时请禁用/删除该任务，并运行 Defender 完整/离线扫描。",
                "In Task Scheduler review the task's author and actions: keep it if it is a hidden task of trusted software such as Google Updater; if you do not recognise it or the action is suspicious, disable/delete it and run a Defender full/offline scan."
            );
            findings.push(f);
            flagged_tasks.insert(task.path.clone());
            continue;
        }
        if !ms_task && !task.actions.is_empty() {
            inventory.push(format!(
                "{} → {} [{}]",
                task.path,
                task.actions
                    .iter()
                    .map(task_action_text)
                    .collect::<Vec<_>>()
                    .join(" ; ")
                    .chars()
                    .take(140)
                    .collect::<String>(),
                task.user
            ));
        }
    }
    let summary = if findings.is_empty() {
        let mut f = ctx.ok(tf!(
            "{n} 个计划任务（{u} 个无法读取），未发现可疑命令",
            "{n} scheduled tasks ({u} unreadable), no suspicious commands",
            n = total,
            u = unreadable
        ));
        f.evidence = inventory.into_iter().take(50).collect();
        vec![f]
    } else {
        let mut inv = ctx.finding(
            Severity::Info,
            tf!(
                "非系统计划任务清单（{n} 项已单独标注）",
                "Non-system scheduled tasks ({n} flagged above)",
                n = flagged_tasks.len()
            ),
        );
        inv.evidence = inventory.into_iter().take(40).collect();
        findings.push(inv);
        findings
    };
    Ok(summary)
}

fn wmi_subscription(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    use crate::catalog::patterns::{BUILTIN_WMI_CONSUMERS, BUILTIN_WMI_FILTERS};
    let w = match ctx.wmi_ns(wmi::SUBSCRIPTION) {
        Ok(w) => w,
        Err(e) => return Ok(ctx.skipped(format!("WMI subscription namespace unavailable: {e:#}"))),
    };
    let filters_all = w.query_lossy("SELECT Name, Query FROM __EventFilter");
    let cmd_all = w.query_lossy("SELECT Name, CommandLineTemplate FROM CommandLineEventConsumer");
    let script_all = w.query_lossy("SELECT Name, ScriptText FROM ActiveScriptEventConsumer");
    let bindings_all = w.query_lossy("SELECT Consumer, Filter FROM __FilterToConsumerBinding");
    let any_before = !filters_all.is_empty()
        || !cmd_all.is_empty()
        || !script_all.is_empty()
        || !bindings_all.is_empty();
    let is_builtin_f = |n: &str| {
        let l = n.to_ascii_lowercase();
        BUILTIN_WMI_FILTERS.iter().any(|b| l.contains(b))
    };
    let is_builtin_c = |n: &str| {
        let l = n.to_ascii_lowercase();
        BUILTIN_WMI_CONSUMERS.iter().any(|b| l.contains(b))
    };
    let filters: Vec<wmi::Row> = filters_all
        .into_iter()
        .filter(|r| !is_builtin_f(&r.s("Name").unwrap_or_default()))
        .collect();
    let cmd_consumers: Vec<wmi::Row> = cmd_all
        .into_iter()
        .filter(|r| !is_builtin_c(&r.s("Name").unwrap_or_default()))
        .collect();
    let script_consumers: Vec<wmi::Row> = script_all
        .into_iter()
        .filter(|r| !is_builtin_c(&r.s("Name").unwrap_or_default()))
        .collect();
    let bindings: Vec<wmi::Row> = bindings_all
        .into_iter()
        .filter(|r| {
            !is_builtin_c(&r.s("Consumer").unwrap_or_default())
                && !is_builtin_f(&r.s("Filter").unwrap_or_default())
        })
        .collect();
    if filters.is_empty()
        && cmd_consumers.is_empty()
        && script_consumers.is_empty()
        && bindings.is_empty()
    {
        let mut f = ctx.ok(t!(
            "没有自建的 WMI 永久事件订阅",
            "No custom WMI permanent event subscriptions"
        ));
        if any_before {
            f.evidence =
                vec!["only the built-in 'SCM Event Log Filter' subscription is present".into()];
        }
        return Ok(vec![f]);
    }
    let mut f = ctx.finding(
        Severity::High,
        t!(
            "发现 WMI 永久事件订阅",
            "WMI permanent event subscription found"
        ),
    );
    f.detail = t!("WMI 订阅可以在特定事件（如开机 5 分钟后、插入 U 盘时）触发时悄悄执行命令或脚本。正常软件极少使用这种机制，它是恶意软件常用的“无文件”驻留方式。", "WMI subscriptions can silently run a command or script when an event fires (e.g. five minutes after boot or a USB device arriving). Legitimate software rarely uses this; it is a favourite file-less persistence trick of malware.");
    let mut ev = vec![];
    for r in &filters {
        ev.push(format!(
            "filter: {} — {}",
            r.s("Name").unwrap_or_default(),
            r.s("Query").unwrap_or_default()
        ));
    }
    for r in &cmd_consumers {
        ev.push(format!(
            "CommandLineEventConsumer: {} — {}",
            r.s("Name").unwrap_or_default(),
            r.s("CommandLineTemplate").unwrap_or_default()
        ));
    }
    for r in &script_consumers {
        let s = r.s("ScriptText").unwrap_or_default();
        ev.push(format!(
            "ActiveScriptEventConsumer: {} — {}",
            r.s("Name").unwrap_or_default(),
            s.chars().take(200).collect::<String>()
        ));
    }
    for r in &bindings {
        ev.push(format!(
            "binding: {} → {}",
            r.s("Filter").unwrap_or_default(),
            r.s("Consumer").unwrap_or_default()
        ));
    }
    f.evidence = ev;
    f.advice = t!("如确认不是自己或已知管理软件安装的，请导出后删除：Get-WmiObject -Namespace root\\subscription -Class __EventFilter | Remove-WmiObject 等（三个类都要清理）。", "If it is not yours or from known management software, export then delete the filters, consumers and bindings under root\\subscription.");
    Ok(vec![f])
}

fn wide_strings_from_bytes(bytes: &[u8]) -> Vec<String> {
    // UTF-16LE printable ASCII runs
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let u = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if (0x20..0x7F).contains(&u) {
            cur.push(u as u8);
            i += 2;
        } else {
            if cur.len() >= 6 {
                out.push(String::from_utf8_lossy(&cur).to_string());
            }
            cur.clear();
            i += 1;
        }
    }
    if cur.len() >= 6 {
        out.push(String::from_utf8_lossy(&cur).to_string());
    }
    out
}

fn lsp_dlls(catalog: &str) -> Vec<String> {
    let mut dlls = Vec::new();
    for entry in reg::enum_keys(Root::Lm, catalog) {
        for (name, val) in reg::enum_values(Root::Lm, &format!(r"{catalog}\{entry}")) {
            let _ = name;
            if reg::kind(&val) == reg::REG_BINARY {
                for s in wide_strings_from_bytes(&val.bytes) {
                    if s.to_ascii_lowercase().ends_with(".dll") {
                        dlls.push(s);
                    }
                }
            }
        }
    }
    dlls.sort();
    dlls.dedup();
    dlls
}

fn hijack_misc(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut risks: Vec<Finding> = Vec::new();
    let mut ok_ev: Vec<String> = Vec::new();

    // --- AppInit_DLLs
    for (path, label) in [
        (NTDLL_WIN, "HKLM"),
        (
            r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
            "HKLM(WOW64)",
        ),
    ] {
        let dlls = reg::get_string_opt(Root::Lm, path, "AppInit_DLLs").unwrap_or_default();
        let load = reg::get_u32_opt(Root::Lm, path, "LoadAppInit_DLLs");
        if !dlls.trim().is_empty() || load == Some(1) {
            let mut f = ctx.finding(
                Severity::High,
                tf!(
                    "AppInit_DLLs 注入已配置（{}）",
                    "AppInit_DLLs injection is configured ({})",
                    label
                ),
            );
            f.detail = t!("AppInit_DLLs 会让指定的 DLL 被加载进几乎所有用户态进程。它早已被弃用，除个别旧版输入法/安全插件外只有恶意软件会用它。", "AppInit_DLLs loads a DLL into nearly every user-mode process. It is long deprecated; apart from a few old input-method/security plug-ins only malware uses it.");
            f.evidence = vec![format!(
                "{label} AppInit_DLLs = {:?}, LoadAppInit_DLLs = {:?}",
                dlls, load
            )];
            risks.push(f);
        } else {
            ok_ev.push(format!("{label} AppInit_DLLs empty"));
        }
    }
    // --- AppCertDlls
    let appcert = r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls";
    let ac = reg::enum_values(Root::Lm, appcert);
    if !ac.is_empty() {
        let mut f = ctx.finding(
            Severity::High,
            t!(
                "AppCertDlls 注入已配置",
                "AppCertDlls injection is configured"
            ),
        );
        f.detail = t!("AppCertDlls 会让 DLL 被加载进所有调用 CreateProcess 的进程，是已知的恶意软件驻留点。", "AppCertDlls loads a DLL into every process that calls CreateProcess, a known malware persistence spot.");
        f.evidence = ac
            .iter()
            .map(|(n, v)| {
                format!(
                    "AppCertDlls\\{n} = {}",
                    reg::value_string(v).unwrap_or_default()
                )
            })
            .collect();
        risks.push(f);
    } else {
        ok_ev.push("AppCertDlls empty".into());
    }
    // --- BootExecute
    let boot = reg::get_multi_sz_opt(
        Root::Lm,
        r"SYSTEM\CurrentControlSet\Control\Session Manager",
        "BootExecute",
    )
    .unwrap_or_default();
    let extra: Vec<String> = boot
        .iter()
        .filter(|b| !b.trim().eq_ignore_ascii_case("autocheck autochk *"))
        .cloned()
        .collect();
    if !extra.is_empty() {
        let mut f = ctx.finding(
            Severity::High,
            t!(
                "BootExecute 含有非默认项",
                "BootExecute contains non-default entries"
            ),
        );
        f.detail = t!("BootExecute 在系统启动早期运行（会话管理器阶段）。默认只有 autocheck autochk *；其他项（除已知的磁盘工具/加密软件的合法项外）值得警惕。", "BootExecute runs very early at boot (session manager). By default it only contains autocheck autochk *; anything else (other than known disk tools / encryption software) deserves scrutiny.");
        f.evidence = extra.iter().map(|e| format!("BootExecute: {e}")).collect();
        risks.push(f);
    } else {
        ok_ev.push("BootExecute default".into());
    }
    // --- Winsock LSP
    let mut lsp_ok = true;
    for catalog in [
        r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries64",
        r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries",
        r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries64",
        r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries",
    ] {
        let dlls = lsp_dlls(catalog);
        let outside: Vec<String> = dlls
            .iter()
            .filter(|d| !is_under_windows(d))
            .cloned()
            .collect();
        if !outside.is_empty() {
            lsp_ok = false;
            let mut f = ctx.finding(
                Severity::Medium,
                t!(
                    "Winsock LSP 目录中引用了非系统目录的 DLL",
                    "A Winsock catalog references a DLL outside the Windows directory"
                ),
            );
            f.detail = t!("分层服务提供程序 (LSP) 会进入所有程序的网络调用链。正常系统条目都来自 system32；非系统目录的 LSP 可能劫持或监视全部网络流量（也可能是旧式防火墙/加速软件残留）。", "Layered service providers hook the network stack of every process. Legitimate entries come from system32; an LSP outside it can intercept or monitor all network traffic (or be a leftover of an old firewall/accelerator).");
            f.evidence = outside.iter().map(|d| format!("{catalog}: {d}")).collect();
            risks.push(f);
        }
    }
    if lsp_ok {
        ok_ev.push("Winsock catalogs reference system DLLs only".into());
    }
    // --- port proxy
    let mut proxies = Vec::new();
    for (sub, dir) in [
        ("v4tov4", "tcp"),
        ("v4tov6", "tcp"),
        ("v6tov4", "tcp"),
        ("v6tov6", "tcp"),
    ] {
        for (name, val) in reg::enum_values(
            Root::Lm,
            &format!(r"SYSTEM\CurrentControlSet\Services\PortProxy\{sub}"),
        ) {
            if dir == "tcp" {
                if let Some(t) = reg::value_string(&val) {
                    proxies.push(format!("{sub}: {name} → {t}"));
                }
            }
        }
    }
    if !proxies.is_empty() {
        let mut f = ctx.finding(
            Severity::Medium,
            t!(
                "存在端口转发 (netsh portproxy)",
                "Port forwarding (netsh portproxy) is configured"
            ),
        );
        f.detail = t!("PortProxy 把本机某端口转给另一个地址，既可能是你自己配的（WSL、远程访问），也可能被用来把内网服务暴露出去。", "PortProxy forwards a local port to another address. You may have configured it yourself (WSL, remote access), or something may be exposing an internal service.");
        f.evidence = proxies;
        f.advice = t!("用 netsh interface portproxy show all 查看，不需要的用 netsh interface portproxy delete v4tov4 listenport=<端口> 删除。", "Review with 'netsh interface portproxy show all' and delete unwanted entries with 'netsh interface portproxy delete v4tov4 listenport=<port>'.");
        risks.push(f);
    } else {
        ok_ev.push("no PortProxy entries".into());
    }
    // --- Netsh helper DLLs (bare names resolve to system32; only paths outside Windows matter)
    let helpers: Vec<(String, String)> = reg::enum_values(Root::Lm, r"SOFTWARE\Microsoft\Netsh")
        .into_iter()
        .filter_map(|(n, v)| reg::value_string(&v).map(|s| (n, s)))
        .collect();
    let sys32 = crate::sys::sysinfo::system32_dir();
    let mut third_helpers: Vec<String> = Vec::new();
    let mut bad_helpers: Vec<String> = Vec::new();
    for (n, p) in &helpers {
        let full = if p.contains(':') || p.contains('\\') {
            p.clone()
        } else {
            format!(r"{sys32}\{p}")
        };
        if !is_under_windows(&full) {
            if is_user_area(&full) {
                bad_helpers.push(format!("{n} = {p}"));
            } else {
                third_helpers.push(format!("{n} = {p}"));
            }
        }
    }
    if !bad_helpers.is_empty() {
        let mut f = ctx.finding(
            Severity::Medium,
            t!(
                "Netsh 助手 DLL 位于用户可写目录",
                "A Netsh helper DLL is in a user-writable directory"
            ),
        );
        f.detail = t!("Netsh 助手 DLL 会在运行 netsh 时被加载。位于普通用户可写位置的助手 DLL 可被替换后被高权限的 netsh 加载。", "Netsh helper DLLs are loaded whenever netsh runs. A helper in a user-writable location can be replaced and loaded by an elevated netsh.");
        f.evidence = bad_helpers;
        risks.push(f);
    } else {
        ok_ev.push(format!(
            "{} netsh helpers (system or Program Files); third-party: {:?}",
            helpers.len(),
            third_helpers
        ));
    }
    // --- Print monitors
    let mon_root = r"SYSTEM\CurrentControlSet\Control\Print\Monitors";
    let mut bad_mon = Vec::new();
    for m in reg::enum_keys(Root::Lm, mon_root) {
        if let Some(driver) = reg::get_string_opt(Root::Lm, &format!(r"{mon_root}\{m}"), "Driver") {
            let d = driver.to_ascii_lowercase();
            if d.is_empty() {
                continue;
            }
            // a bare DLL name is loaded from system32 by the spooler; anything with a path must be under Windows
            let full = if d.contains(':') || d.contains('\\') {
                driver.clone()
            } else {
                format!(r"{}\{}", crate::sys::sysinfo::system32_dir(), driver)
            };
            if !is_under_windows(&full) {
                bad_mon.push(format!("{m}: {driver}"));
            }
        }
    }
    if !bad_mon.is_empty() {
        let mut f = ctx.finding(
            Severity::Medium,
            t!(
                "打印监视器驱动位于非系统目录",
                "A print monitor driver is outside the Windows directory"
            ),
        );
        f.evidence = bad_mon;
        risks.push(f);
    } else {
        ok_ev.push("print monitors in system32".into());
    }
    // --- Active Setup with user-writable StubPath
    let mut bad_as = Vec::new();
    for comp in reg::enum_keys(
        Root::Lm,
        r"SOFTWARE\Microsoft\Active Setup\Installed Components",
    ) {
        if let Some(stub) = reg::get_string_opt(
            Root::Lm,
            &format!(r"SOFTWARE\Microsoft\Active Setup\Installed Components\{comp}"),
            "StubPath",
        ) {
            let (prog, _) = split_command(&stub);
            let p = expand_service_path(&prog);
            if p.contains(':')
                && (is_user_area(&p)
                    || std::path::Path::new(&p).is_file()
                        && !is_under_windows(&p)
                        && matches!(
                            crate::sys::process::verify_cached(&p, false).sig,
                            crate::sys::process::Sig::None | crate::sys::process::Sig::Invalid
                        ))
            {
                bad_as.push(format!("{comp}: StubPath = {stub}"));
            }
        }
    }
    if !bad_as.is_empty() {
        let mut f = ctx.finding(
            Severity::Medium,
            t!(
                "Active Setup 的 StubPath 位于用户可写目录或未签名",
                "An Active Setup StubPath is in a user-writable place or unsigned"
            ),
        );
        f.detail = t!("Active Setup 会在用户登录时按版本号运行 StubPath。放在用户可写目录里的 StubPath 会被普通用户替换。", "Active Setup runs StubPath at logon according to its version. A StubPath in a user-writable directory can be replaced by ordinary users.");
        f.evidence = bad_as;
        risks.push(f);
    } else {
        ok_ev.push("Active Setup StubPaths checked".into());
    }
    // --- Group Policy scripts
    let mut gp_scripts = Vec::new();
    for (path, label) in [
        (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Startup",
            "machine startup",
        ),
        (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Shutdown",
            "machine shutdown",
        ),
        (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Logon",
            "user logon",
        ),
        (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Logoff",
            "user logoff",
        ),
    ] {
        let p = if label.starts_with("user") {
            format!(
                r"SOFTWARE\Policies\Microsoft\Windows\System\Scripts\{}\{}",
                &label[5..],
                ""
            )
        } else {
            path.to_string()
        };
        // read both the live GP registry tree and per-user policy scripts
        let _ = p;
        for g in reg::enum_keys(Root::Lm, path) {
            for n in reg::enum_keys(Root::Lm, &format!(r"{path}\{g}")) {
                let base = format!(r"{path}\{g}\{n}");
                if let Some(script) = reg::get_string_opt(Root::Lm, &base, "Script") {
                    if !script.trim().is_empty() {
                        gp_scripts.push(format!(
                            "{label}: {script} {}",
                            reg::get_string_opt(Root::Lm, &base, "Parameters").unwrap_or_default()
                        ));
                    }
                }
            }
        }
    }
    for sid in reg::loaded_user_sids() {
        for (sub, label) in [("Logon", "user logon"), ("Logoff", "user logoff")] {
            let path = format!(
                r"{sid}\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\{sub}"
            );
            for g in reg::enum_keys(Root::U, &path) {
                for n in reg::enum_keys(Root::U, &format!(r"{path}\{g}")) {
                    let base = format!(r"{path}\{g}\{n}");
                    if let Some(script) = reg::get_string_opt(Root::U, &base, "Script") {
                        if !script.trim().is_empty() {
                            gp_scripts.push(format!(
                                "{label}: {script} {}",
                                reg::get_string_opt(Root::U, &base, "Parameters")
                                    .unwrap_or_default()
                            ));
                        }
                    }
                }
            }
        }
    }
    if !gp_scripts.is_empty() {
        let mut f = ctx.finding(
            Severity::Low,
            t!(
                "存在组策略启动/登录脚本",
                "Group Policy startup/logon scripts are configured"
            ),
        );
        f.detail = t!("组策略脚本会在开机或登录时运行；个人电脑默认没有，请确认是你自己添加的。", "Group Policy scripts run at boot or logon; a personal PC has none by default, so confirm you added them.");
        f.evidence = gp_scripts;
        risks.push(f);
    } else {
        ok_ev.push("no Group Policy scripts".into());
    }

    if risks.is_empty() {
        let mut f = ctx.ok(t!(
            "未发现 AppInit / AppCert / BootExecute / LSP / 端口转发 等劫持项",
            "No AppInit, AppCert, BootExecute, LSP or port-proxy hijack found"
        ));
        f.evidence = ok_ev;
        Ok(vec![f])
    } else {
        Ok(risks)
    }
}
