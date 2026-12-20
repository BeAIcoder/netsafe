//! Domain "SMB & LAN shares": SMBv1, signing, guest/anonymous access, NTLM settings and the
//! shares themselves (share permissions, NTFS ACLs, sensitive files inside them).
use std::collections::HashMap;
use std::path::Path;

use anyhow::Result;

use crate::catalog::sensitive::{is_secret_dir, is_sensitive_file, skip_dir};
use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::netapi;
use crate::sys::reg::{self, Root};
use crate::sys::security;
use crate::sys::wmi::RowExt;
use crate::{t, tf};

const LANMAN_SERVER: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
const LANMAN_WORKSTATION: &str = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters";
const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";
const SMB_NS: &str = "ROOT\\Microsoft\\Windows\\SMB";

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "smb1",
        Domain::Smb,
        2,
        false,
        || t!("SMBv1 协议", "SMBv1 protocol"),
        smb1,
    );
    add(
        v,
        "smb_signing",
        Domain::Smb,
        1,
        false,
        || t!("SMB 签名与来宾登录", "SMB signing and guest logons"),
        smb_signing,
    );
    add(
        v,
        "smb_server_params",
        Domain::Smb,
        1,
        false,
        || {
            t!(
                "SMB 空会话与协议参数",
                "SMB null sessions and protocol settings"
            )
        },
        smb_server_params,
    );
    add(
        v,
        "smb_lsa_ntlm",
        Domain::Smb,
        1,
        false,
        || {
            t!(
                "匿名访问限制与 NTLM 安全设置",
                "Anonymous access limits and NTLM settings"
            )
        },
        smb_lsa_ntlm,
    );
    add(
        v,
        "shares",
        Domain::Smb,
        4,
        true,
        || {
            t!(
                "共享文件夹权限与其中的敏感文件",
                "Share permissions and sensitive files in shares"
            )
        },
        shares,
    );
}

fn smb_wmi(ctx: &Ctx, query: &str) -> Option<crate::sys::wmi::Row> {
    match ctx.wmi_ns(SMB_NS) {
        Ok(w) => w.query_lossy(query).into_iter().next(),
        Err(_) => None,
    }
}

fn smb1(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut ev = Vec::new();
    let reg_smb1 = reg::get_u32_opt(Root::Lm, LANMAN_SERVER, "SMB1");
    let client_start = crate::sys::scm::query("mrxsmb10").ok().map(|s| s.start);
    let mut enabled = false;
    let mut removed = false;
    match reg_smb1 {
        Some(1) => {
            enabled = true;
            ev.push("LanmanServer\\Parameters\\SMB1 = 1".into());
        }
        Some(0) => ev.push("LanmanServer\\Parameters\\SMB1 = 0 (server side off)".into()),
        _ => {}
    }
    // Feature state tells whether the binaries are still there.
    let dism = crate::sys::cmds::run_timeout(
        crate::sys::cmds::Tool::Dism,
        &[
            "/online",
            "/get-featureinfo",
            "/featurename:SMB1Protocol",
            "/English",
        ],
        std::time::Duration::from_secs(120),
    );
    if let Ok(o) = dism {
        let state = o
            .out
            .lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("State")
                    .map(|r| r.trim_start_matches([' ', ':']).trim().to_string())
            })
            .unwrap_or_default();
        if !state.is_empty() {
            ev.push(format!("DISM SMB1Protocol: {state}"));
            match state.as_str() {
                "Enabled" | "EnablePending" => {
                    enabled = true;
                    removed = false;
                }
                "DisabledWithPayloadRemoved" => removed = true,
                _ => {}
            }
        }
    }
    if let Some(st) = client_start {
        ev.push(format!(
            "mrxsmb10 service start: {}",
            crate::sys::scm::start_name(st)
        ));
        if st == crate::sys::scm::DISABLED {
            removed = true;
        }
    }
    if enabled {
        let mut f = ctx.finding(
            Severity::High,
            t!("SMBv1 协议已启用", "The SMBv1 protocol is enabled"),
        );
        f.detail = t!("SMBv1 是 1990 年代的文件共享协议，存在 EternalBlue（MS17-010）、WannaCry 等蠕虫级漏洞，微软已停止修复其中的新问题，只应作为最后手段在旧设备上临时启用。", "SMBv1 is a 1990s file-sharing protocol with wormable flaws such as EternalBlue (MS17-010) and WannaCry. Microsoft no longer fixes new issues in it; it should only be enabled temporarily for legacy devices as a last resort.");
        f.evidence = ev;
        f.fix = Some("smb1_remove".into());
        Ok(vec![f])
    } else {
        let mut f = ctx.ok(t!(
            "SMBv1 已禁用，客户端组件已移除",
            "SMBv1 is disabled and the client component is removed"
        ));
        if !removed {
            f.title = t!("SMBv1 已禁用", "SMBv1 is disabled");
        }
        f.evidence = ev;
        Ok(vec![f])
    }
}

fn smb_signing(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let srv = smb_wmi(ctx, "SELECT RequireSecuritySignature, EnableSecuritySignature, EnableSMB1Protocol FROM MSFT_SmbServerConfiguration");
    let cli = smb_wmi(ctx, "SELECT RequireSecuritySignature, EnableSecuritySignature, EnableInsecureGuestLogons FROM MSFT_SmbClientConfiguration");
    let mut ev = Vec::new();
    let mut risks: Vec<(Severity, String)> = Vec::new();

    let (srv_req, srv_en, srv_src) = match &srv {
        Some(r) => (
            r.b("RequireSecuritySignature"),
            r.b("EnableSecuritySignature"),
            "WMI",
        ),
        None => (
            reg::get_u32_opt(Root::Lm, LANMAN_SERVER, "RequireSecuritySignature").map(|v| v != 0),
            reg::get_u32_opt(Root::Lm, LANMAN_SERVER, "EnableSecuritySignature").map(|v| v != 0),
            "registry",
        ),
    };
    let (cli_req, guest, cli_src) = match &cli {
        Some(r) => (
            r.b("RequireSecuritySignature"),
            r.b("EnableInsecureGuestLogons"),
            "WMI",
        ),
        None => (
            reg::get_u32_opt(Root::Lm, LANMAN_WORKSTATION, "RequireSecuritySignature")
                .map(|v| v != 0),
            reg::get_u32_opt(Root::Lm, LANMAN_WORKSTATION, "AllowInsecureGuestAuth")
                .map(|v| v != 0),
            "registry",
        ),
    };
    ev.push(format!("server({srv_src}): RequireSecuritySignature={srv_req:?} EnableSecuritySignature={srv_en:?}"));
    ev.push(format!("client({cli_src}): RequireSecuritySignature={cli_req:?} EnableInsecureGuestLogons={guest:?}"));

    if srv_req != Some(true) {
        risks.push((
            Severity::Medium,
            t!(
                "SMB 服务器未强制要求签名（RequireSecuritySignature）",
                "SMB server does not require signing (RequireSecuritySignature)"
            ),
        ));
    }
    if cli_req != Some(true) {
        risks.push((
            Severity::Low,
            t!(
                "SMB 客户端未强制要求签名",
                "SMB client does not require signing"
            ),
        ));
    }
    if guest == Some(true) {
        risks.push((
            Severity::Medium,
            t!(
                "SMB 客户端允许不安全的来宾登录（AllowInsecureGuestAuth = 1）",
                "SMB client allows insecure guest logons (AllowInsecureGuestAuth = 1)"
            ),
        ));
    }
    if risks.is_empty() {
        let mut f = ctx.ok(t!(
            "SMB 签名已强制，拒绝不安全的来宾登录",
            "SMB signing is required and insecure guest logons are off"
        ));
        f.evidence = ev;
        Ok(vec![f])
    } else {
        let worst = risks
            .iter()
            .map(|(s, _)| *s)
            .min()
            .unwrap_or(Severity::Medium);
        let mut f = ctx.finding(
            worst,
            t!(
                "SMB 签名/来宾登录设置不够严格",
                "SMB signing and guest logon settings are not strict enough"
            ),
        );
        f.detail = t!("不强制签名时，同一局域网中能截获流量的人可以篡改 SMB 文件传输（中间人攻击）；允许来宾登录会被动连上陌生共享。", "Without required signing, someone on the same LAN who can capture traffic can tamper with SMB transfers (man-in-the-middle); guest logons let the PC connect to unknown shares.");
        f.evidence = ev;
        f.evidence.extend(risks.iter().map(|(_, s)| s.clone()));
        f.fix = Some("smb_signing".into());
        Ok(vec![f])
    }
}

fn smb_server_params(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut ev = Vec::new();
    let mut out = Vec::new();
    let restrict_null = reg::get_u32_opt(Root::Lm, LANMAN_SERVER, "RestrictNullSessAccess");
    let pipes =
        reg::get_multi_sz_opt(Root::Lm, LANMAN_SERVER, "NullSessionPipes").unwrap_or_default();
    let shares_null =
        reg::get_multi_sz_opt(Root::Lm, LANMAN_SERVER, "NullSessionShares").unwrap_or_default();
    let smb2 = reg::get_u32_opt(Root::Lm, LANMAN_SERVER, "SMB2");
    let autoshare = reg::get_u32_opt(Root::Lm, LANMAN_SERVER, "AutoShareWks");
    ev.push(format!(
        "RestrictNullSessAccess = {restrict_null:?} (default 1)"
    ));
    ev.push(format!("NullSessionPipes = {:?}", pipes));
    ev.push(format!("NullSessionShares = {:?}", shares_null));
    ev.push(format!("SMB2 = {smb2:?} (absent = enabled)"));
    ev.push(format!(
        "AutoShareWks = {autoshare:?} (absent = admin shares on)"
    ));

    if restrict_null == Some(0) {
        let mut f = ctx.finding(
            Severity::Medium,
            t!(
                "允许空会话访问共享（RestrictNullSessAccess = 0）",
                "Null-session access to shares is allowed (RestrictNullSessAccess = 0)"
            ),
        );
        f.detail = t!(
            "匿名用户可以枚举共享和管道，是局域网信息收集的第一步。",
            "Anonymous users can enumerate shares and pipes, the first step of LAN reconnaissance."
        );
        f.evidence = ev.clone();
        f.fix = Some("smb_no_guest".into());
        out.push(f);
    }
    if !shares_null.is_empty() {
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "有 {n} 个共享允许空会话访问",
                "{n} shares allow null-session access",
                n = shares_null.len()
            ),
        );
        f.evidence = vec![format!("NullSessionShares = {}", shares_null.join(", "))];
        out.push(f);
    }
    if !pipes.is_empty() {
        let mut f = ctx.finding(
            Severity::Info,
            tf!(
                "允许匿名访问的命名管道：{}",
                "Named pipes reachable anonymously: {}",
                pipes.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
            ),
        );
        f.evidence = vec![format!("NullSessionPipes = {}", pipes.join(", "))];
        out.push(f);
    }
    if smb2 == Some(0) {
        let mut f = ctx.finding(
            Severity::High,
            t!(
                "SMB2/SMB3 被禁用（SMB2 = 0）",
                "SMB2/SMB3 is disabled (SMB2 = 0)"
            ),
        );
        f.detail = t!("禁用 SMB2 后系统只能退回 SMBv1 做文件共享，性能和安全性都会大幅倒退。", "With SMB2 disabled the system can only fall back to SMBv1 for file sharing, a big step backwards in speed and security.");
        f.evidence = ev.clone();
        out.push(f);
    }
    if out.is_empty() {
        let mut f = ctx.ok(t!(
            "SMB 空会话限制正常，SMB2/3 可用",
            "Null-session access is restricted and SMB2/3 is available"
        ));
        f.evidence = ev;
        out.push(f);
    }
    Ok(out)
}

fn smb_lsa_ntlm(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut ev = Vec::new();
    let mut out = Vec::new();
    let nolmhash = reg::get_u32_opt(Root::Lm, LSA, "NoLMHash");
    let lmcompat = reg::get_u32_opt(Root::Lm, LSA, "LmCompatibilityLevel");
    let min_cli = reg::get_u32_opt(Root::Lm, &format!(r"{LSA}\MSV1_0"), "NtlmMinClientSec");
    let min_srv = reg::get_u32_opt(Root::Lm, &format!(r"{LSA}\MSV1_0"), "NtlmMinServerSec");
    let restrict_anon = reg::get_u32_opt(Root::Lm, LSA, "RestrictAnonymous");
    let restrict_sam = reg::get_u32_opt(Root::Lm, LSA, "RestrictAnonymousSAM");
    let everyone_anon = reg::get_u32_opt(Root::Lm, LSA, "EveryoneIncludesAnonymous");
    let limit_blank = reg::get_u32_opt(Root::Lm, LSA, "LimitBlankPasswordUse");
    let ntlm_min_req: u32 = 0x2000_0000; // NTLMv2 session security required

    ev.push(format!("NoLMHash = {nolmhash:?} | LmCompatibilityLevel = {lmcompat:?} | NtlmMinClientSec = {min_cli:?} | NtlmMinServerSec = {min_srv:?}"));
    ev.push(format!(
        "RestrictAnonymous = {restrict_anon:?} | RestrictAnonymousSAM = {restrict_sam:?} | EveryoneIncludesAnonymous = {everyone_anon:?} | LimitBlankPasswordUse = {limit_blank:?}"
    ));

    if nolmhash == Some(0) {
        out.push((
            Severity::Low,
            t!(
                "未禁止存储 LM 哈希（NoLMHash = 0）",
                "Storing LM hashes is not disabled (NoLMHash = 0)"
            ),
        ));
    }
    if let Some(v) = lmcompat {
        if v < 3 {
            out.push((Severity::Medium, tf!("NTLM 兼容级别过低（LmCompatibilityLevel = {v}，应 ≥ 3 仅发送 NTLMv2）", "NTLM compatibility level too low (LmCompatibilityLevel = {v}, should be >= 3, NTLMv2 only)")));
        }
    }
    if min_cli.map(|v| v & ntlm_min_req == 0).unwrap_or(true)
        || min_srv.map(|v| v & ntlm_min_req == 0).unwrap_or(true)
    {
        out.push((
            Severity::Low,
            t!(
                "未要求 NTLMv2 会话安全（NtlmMinClientSec / NtlmMinServerSec）",
                "NTLMv2 session security is not required (NtlmMinClientSec / NtlmMinServerSec)"
            ),
        ));
    }
    if restrict_anon == Some(0) {
        out.push((
            Severity::Low,
            t!(
                "允许匿名枚举共享（RestrictAnonymous = 0）",
                "Anonymous share enumeration is allowed (RestrictAnonymous = 0)"
            ),
        ));
    }
    if restrict_sam == Some(0) {
        out.push((
            Severity::Medium,
            t!(
                "允许匿名枚举账户（RestrictAnonymousSAM = 0）",
                "Anonymous account enumeration is allowed (RestrictAnonymousSAM = 0)"
            ),
        ));
    }
    if everyone_anon == Some(1) {
        out.push((
            Severity::High,
            t!(
                "Everyone 包含匿名用户（EveryoneIncludesAnonymous = 1）",
                "Everyone includes anonymous users (EveryoneIncludesAnonymous = 1)"
            ),
        ));
    }
    if limit_blank == Some(0) {
        out.push((
            Severity::Medium,
            t!(
                "空密码账户可被远程登录（LimitBlankPasswordUse = 0）",
                "Blank-password accounts can log on remotely (LimitBlankPasswordUse = 0)"
            ),
        ));
    }
    if out.is_empty() {
        let mut f = ctx.ok(t!(
            "匿名访问限制与 NTLM 安全设置符合推荐值",
            "Anonymous access limits and NTLM settings match the recommendation"
        ));
        f.evidence = ev;
        Ok(vec![f])
    } else {
        let worst = out.iter().map(|(s, _)| *s).min().unwrap_or(Severity::Low);
        let mut f = ctx.finding(
            worst,
            t!(
                "局域网访问与 NTLM 设置存在薄弱项",
                "LAN access and NTLM settings have weak spots"
            ),
        );
        f.detail = t!("这些注册表值控制匿名枚举、来宾访问和 NTLM 协商级别，是局域网横向移动（pass-the-hash、中继）的常见入口。", "These registry values govern anonymous enumeration, guest access and NTLM negotiation; they are common entry points for lateral movement on a LAN (pass-the-hash, relaying).");
        f.evidence = ev;
        f.evidence.extend(out.iter().map(|(_, s)| s.clone()));
        f.fix = Some("smb_no_guest".into());
        Ok(vec![f])
    }
}

/// Result of walking a shared folder for sensitive files.
struct WalkResult {
    files: Vec<String>,
    secret_dirs: Vec<String>,
    scanned: usize,
    truncated: bool,
}

fn walk_sensitive(root: &Path, deep: bool) -> WalkResult {
    let max_depth = if deep { 8 } else { 4 };
    let max_entries = if deep { 40_000 } else { 5000 };
    let mut res = WalkResult {
        files: vec![],
        secret_dirs: vec![],
        scanned: 0,
        truncated: false,
    };
    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for e in rd.flatten() {
            res.scanned += 1;
            if res.scanned > max_entries {
                res.truncated = true;
                return res;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let ft = match e.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            if ft.is_dir() {
                if is_secret_dir(&name) {
                    res.secret_dirs.push(e.path().to_string_lossy().to_string());
                } else if !skip_dir(&name) && depth < max_depth {
                    // do not follow reparse points
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::MetadataExt;
                        if e.metadata()
                            .map(|m| m.file_attributes() & 0x400 != 0)
                            .unwrap_or(false)
                        {
                            continue;
                        }
                    }
                    stack.push((e.path(), depth + 1));
                }
            } else if ft.is_file() && is_sensitive_file(&name) {
                res.files.push(e.path().to_string_lossy().to_string());
            }
        }
    }
    res
}

fn shares(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let all = netapi::shares()?;
    let admin_sids: Vec<String> = netapi::local_group_members("Administrators")
        .unwrap_or_default()
        .into_iter()
        .map(|m| m.sid)
        .collect();
    let mut cache: HashMap<String, String> = HashMap::new();
    let mut out: Vec<Finding> = Vec::new();
    let mut ok_ev: Vec<String> = Vec::new();

    for sh in &all {
        if sh.kind == "ipc" || sh.kind == "printer" || sh.kind == "device" {
            ok_ev.push(format!("{}: {} share (not a file share)", sh.name, sh.kind));
            continue;
        }
        // share-level permissions from the security descriptor
        let share_acc = sh
            .sddl
            .as_deref()
            .map(security::parse)
            .map(|d| security::evaluate(&d, &admin_sids, &mut cache));
        let share_write = share_acc
            .as_ref()
            .map(|a| !a.write.is_empty())
            .unwrap_or(false);
        let share_read = share_acc
            .as_ref()
            .map(|a| !a.read.is_empty())
            .unwrap_or(false);
        let share_desc = match &share_acc {
            Some(a) => format!(
                "share perms: read={:?} write={:?}{}",
                a.read,
                a.write,
                if a.null_dacl {
                    " (NULL DACL: everyone full control)"
                } else {
                    ""
                }
            ),
            None => "share perms: unknown".to_string(),
        };
        let path = sh.path.trim_end_matches(['\\', '/']).to_string();
        let mut dir_write: Vec<String> = Vec::new();
        let mut dir_read: Vec<String> = Vec::new();
        let mut dir_missing = false;
        if !path.is_empty() {
            match security::file_dacl(&path) {
                Ok(d) => {
                    let a = security::evaluate(&d, &admin_sids, &mut cache);
                    dir_write = a.write.clone();
                    dir_read = a.read.clone();
                    if a.null_dacl {
                        dir_write.push("Everyone (NULL DACL)".into());
                    }
                }
                Err(_) => dir_missing = true,
            }
        }
        let label = format!(
            "{} → {}",
            sh.name,
            if sh.path.is_empty() {
                "(no path)".into()
            } else {
                sh.path.clone()
            }
        );
        ok_ev.push(format!(
            "{label} [{}{}] {share_desc} | dir write={:?} read={:?}",
            sh.kind,
            if sh.special { ", special" } else { "" },
            dir_write,
            dir_read
        ));

        if share_write {
            let mut f = ctx.finding(
                Severity::High,
                tf!(
                    "共享 {} 的共享权限允许普通用户写入",
                    "The share permissions of {} let ordinary users write",
                    sh.name
                ),
            );
            f.detail = t!("共享权限本身允许 Everyone/Users 写入：同一局域网里任何能访问这个共享的人都可以写入或替换其中的文件。", "The share permissions themselves allow Everyone/Users to write: anyone on the LAN who can reach the share can add or replace files in it.");
            f.evidence = vec![
                label.clone(),
                share_desc.clone(),
                format!(
                    "share-level write by: {:?}",
                    share_acc.as_ref().map(|a| &a.write)
                ),
            ];
            f.advice = t!("在 fsmgmt.msc → 共享 → 属性 → 共享权限中移除 Everyone/Users 的“更改”权限。", "In fsmgmt.msc -> Shares -> Properties -> Share permissions remove Change for Everyone/Users.");
            out.push(f);
        } else if !dir_write.is_empty() && !sh.special {
            let mut f = ctx.finding(
                Severity::Medium,
                tf!(
                    "共享 {} 的目录对普通用户可写（NTFS）",
                    "The folder behind share {} is writable by ordinary users (NTFS)",
                    sh.name
                ),
            );
            f.detail = t!("共享权限本身是只读的，但目录的 NTFS 权限允许普通用户修改：任何已登录的本机用户（或以其身份运行的程序）都能改动共享对外提供的文件。建议把目录写权限收紧为管理员或服务账户。", "The share permissions are read-only, but the folder's NTFS permissions let ordinary users modify it: any logged-on local user (or a program running as one) can alter the files the share offers. Restrict write access on the folder to administrators or the service account.");
            f.evidence = vec![
                label.clone(),
                share_desc.clone(),
                format!("NTFS dir write by: {dir_write:?}"),
            ];
            f.advice = t!("目录属性 → 安全 → 编辑：移除 Users/Authenticated Users 的写入权限（例如 icacls \"<目录>\" /inheritance:r /grant:r Administrators:(OI)(CI)F SYSTEM:(OI)(CI)F）。", "Folder Properties -> Security -> Edit: remove write access for Users/Authenticated Users (e.g. icacls \"<dir>\" /inheritance:r /grant:r Administrators:(OI)(CI)F SYSTEM:(OI)(CI)F).");
            out.push(f);
        } else if share_read {
            ok_ev.push(format!(
                "{label}: readable by broad principals ({:?})",
                share_acc.as_ref().map(|a| &a.read)
            ));
        }
        if share_acc.as_ref().map(|a| a.null_dacl).unwrap_or(false) {
            let mut f = ctx.finding(
                Severity::High,
                tf!(
                    "共享 {} 的权限描述符为空 DACL（所有人完全控制）",
                    "Share {} has a NULL DACL (everyone has full control)",
                    sh.name
                ),
            );
            f.evidence = vec![label.clone(), share_desc.clone()];
            out.push(f);
        }
        if !sh.special && !path.is_empty() && !dir_missing {
            // look for secrets inside
            let wr = walk_sensitive(Path::new(&path), ctx.deep);
            let mut hits: Vec<(String, String)> = Vec::new();
            for fpath in &wr.files {
                let readers = security::file_dacl(fpath)
                    .map(|d| security::evaluate(&d, &admin_sids, &mut cache).read)
                    .unwrap_or_default();
                let rdesc = if readers.is_empty() {
                    "(only administrators/SYSTEM)".to_string()
                } else {
                    format!("readable by {readers:?}")
                };
                hits.push((fpath.clone(), rdesc));
            }
            for d in &wr.secret_dirs {
                hits.push((d.clone(), "(credential directory)".to_string()));
            }
            if !hits.is_empty() {
                let exposed = share_read && hits.iter().any(|(_, r)| r.contains("readable by"));
                let sev = if exposed {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let mut f = ctx.finding(
                    sev,
                    tf!(
                        "共享 {} 内有 {} 个敏感文件/目录",
                        "Share {} contains {} sensitive files or directories",
                        sh.name,
                        hits.len()
                    ),
                );
                f.detail = if exposed {
                    t!("共享权限允许普通用户读取，而这些文件（私钥、凭据、.env 等）本身也对普通用户可读：同一局域网的人可以直接取走它们。", "The share allows ordinary users to read, and these files (private keys, credentials, .env ...) are readable by ordinary users too: anyone on the LAN can take them.")
                } else {
                    t!("共享里放着敏感文件。虽然当前 NTFS 权限没有对普通用户开放，但放在共享目录中容易在调整权限时意外泄露，建议移到共享之外。", "The share holds sensitive files. Even though the NTFS permissions do not open them to ordinary users right now, secrets in a shared folder leak easily when permissions change; move them out of the share.")
                };
                for (p, r) in hits.iter().take(15) {
                    f.evidence.push(format!("{p} — {r}"));
                }
                if hits.len() > 15 {
                    f.evidence.push(format!("... (+{} more)", hits.len() - 15));
                }
                if wr.truncated {
                    f.evidence.push(format!(
                        "(folder walk stopped after {} entries; use --deep for a full walk)",
                        wr.scanned
                    ));
                }
                f.evidence.push(format!(
                    "walked {} entries, {} sensitive name(s)",
                    wr.scanned,
                    wr.files.len()
                ));
                f.fix = Some("share_protect_files".into()); // 'confirm' group: replace DACL with SYSTEM + Administrators only
                f.advice = t!("把私钥、.env、凭据文件移出任何共享目录；如必须保留，可一键把它们的权限收紧为仅 SYSTEM 与管理员可读。", "Move private keys, .env and credential files out of shared folders; if they must stay, you can restrict them to SYSTEM and Administrators only.");
                out.push(f);
            } else if wr.truncated {
                ok_ev.push(format!(
                    "{label}: sensitive-file walk stopped after {} entries (use --deep)",
                    wr.scanned
                ));
            }
        }
    }

    if out.is_empty() {
        let mut f = ctx.ok(tf!(
            "{n} 个共享文件夹，权限与内容未发现问题",
            "{n} shared folders, no permission or content problems found",
            n = all.len()
        ));
        f.evidence = ok_ev;
        out.push(f);
    } else {
        // still show the inventory as a low-severity note so the user sees every share
        let mut f = ctx.finding(Severity::Info, t!("共享文件夹清单", "Share inventory"));
        f.evidence = ok_ev;
        out.push(f);
    }
    Ok(out)
}
