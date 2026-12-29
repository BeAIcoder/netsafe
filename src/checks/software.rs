//! Domain "software & browsers": installed programs against the outdated / end-of-life catalog,
//! browser versions, browser extensions with excessive permissions, writable directories on the
//! system PATH, .NET Framework version.
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde_json::Value;

use crate::catalog::software::{self, RISKY};
use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::reg::{self, Root};
use crate::sys::{process, security, sysinfo};
use crate::{t, tf};

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "installed_software",
        Domain::Software,
        3,
        false,
        || {
            t!(
                "已安装软件与老旧/停服版本",
                "Installed software and outdated / end-of-life versions"
            )
        },
        installed_software,
    );
    add(
        v,
        "browsers",
        Domain::Software,
        2,
        false,
        || t!("浏览器版本", "Browser versions"),
        browsers,
    );
    add(
        v,
        "browser_extensions",
        Domain::Software,
        5,
        true,
        || t!("浏览器扩展权限", "Browser extension permissions"),
        browser_extensions,
    );
    add(
        v,
        "path_writable",
        Domain::Software,
        2,
        false,
        || {
            t!(
                "系统 PATH 中的可写目录",
                "Writable directories on the system PATH"
            )
        },
        path_writable,
    );
    add(
        v,
        "dotnet_framework",
        Domain::Software,
        1,
        false,
        || t!(".NET Framework 版本", ".NET Framework version"),
        dotnet_framework,
    );
    add(
        v,
        "license_compliance",
        Domain::Software,
        2,
        false,
        || {
            t!(
                "软件许可合规（Office / Adobe / Autodesk）",
                "Software license compliance (Office / Adobe / Autodesk)"
            )
        },
        license_compliance,
    );
}

#[derive(Clone, Debug)]
pub(crate) struct App {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) publisher: String,
    pub(crate) location: String,
}

pub(crate) fn installed_apps() -> Vec<App> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut roots: Vec<(Root, String)> = vec![
        (
            Root::Lm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall".into(),
        ),
        (
            Root::Lm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall".into(),
        ),
    ];
    for sid in reg::loaded_user_sids() {
        roots.push((
            Root::U,
            format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        ));
    }
    for (root, base) in roots {
        for key in reg::enum_keys(root, &base) {
            let p = format!(r"{base}\{key}");
            if reg::get_u32_opt(root, &p, "SystemComponent") == Some(1) {
                continue;
            }
            if reg::get_string_opt(root, &p, "ParentKeyName")
                .map(|s| !s.is_empty())
                .unwrap_or(false)
            {
                continue;
            }
            if let Some(rt) = reg::get_string_opt(root, &p, "ReleaseType") {
                let rt = rt.to_ascii_lowercase();
                if rt.contains("update") || rt.contains("hotfix") {
                    continue;
                }
            }
            let name = reg::get_string_opt(root, &p, "DisplayName").unwrap_or_default();
            if name.trim().is_empty() {
                continue;
            }
            let version = reg::get_string_opt(root, &p, "DisplayVersion").unwrap_or_default();
            let k = format!("{}\u{1}{}", name.to_ascii_lowercase(), version);
            if !seen.insert(k) {
                continue;
            }
            out.push(App {
                name: name.trim().to_string(),
                version: version.trim().to_string(),
                publisher: reg::get_string_opt(root, &p, "Publisher")
                    .unwrap_or_default()
                    .trim()
                    .to_string(),
                location: reg::get_string_opt(root, &p, "InstallLocation")
                    .unwrap_or_default()
                    .trim()
                    .to_string(),
            });
        }
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

fn installed_software(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let apps = installed_apps();
    let ms = |a: &App| -> bool {
        let p = a.publisher.to_ascii_lowercase();
        let n = a.name.to_ascii_lowercase();
        p.starts_with("microsoft corporation")
            || n.starts_with("microsoft")
            || n.starts_with("windows ")
            || p.starts_with("microsoft")
    };
    let mut out = Vec::new();
    for a in &apps {
        let nl = a.name.to_ascii_lowercase();
        for r in RISKY {
            if !nl.contains(r.name) {
                continue;
            }
            let too_old = if a.version.is_empty() {
                true
            } else {
                software::cmp_versions(&a.version, r.min_safe) == std::cmp::Ordering::Less
            };
            if !too_old {
                continue;
            }
            let sev = if r.sev <= 1 {
                Severity::Medium
            } else {
                Severity::Low
            };
            let title = if r.min_safe == "99.0" {
                tf!(
                    "已停服 / 应替换的软件：{} {}",
                    "End-of-life or superseded software: {} {}",
                    a.name,
                    a.version
                )
            } else {
                tf!(
                    "软件版本过旧：{} {}（建议 ≥ {}）",
                    "Outdated software: {} {} (recommend >= {})",
                    a.name,
                    a.version,
                    r.min_safe
                )
            };
            let mut f = ctx.finding(sev, title);
            f.detail = t!(r.zh, r.en);
            f.evidence = vec![format!(
                "{} {} | publisher: {} | location: {}",
                a.name,
                if a.version.is_empty() {
                    "(version unknown)"
                } else {
                    &a.version
                },
                if a.publisher.is_empty() {
                    "-"
                } else {
                    &a.publisher
                },
                if a.location.is_empty() {
                    "-"
                } else {
                    &a.location
                }
            )];
            f.advice = if r.min_safe == "99.0" {
                t!("如不再需要请卸载；仍要使用请改用受支持的替代品或厂商当前版本。", "Uninstall if no longer needed; otherwise switch to a supported replacement or the vendor's current version.")
            } else {
                t!("从厂商官网或软件内更新到建议版本以上。", "Update to the recommended version or later from the vendor's site or the in-app updater.")
            };
            out.push(f);
        }
    }
    let third_party: Vec<String> = apps
        .iter()
        .filter(|a| !ms(a))
        .map(|a| {
            format!(
                "{} {} ({})",
                a.name,
                if a.version.is_empty() {
                    "-"
                } else {
                    &a.version
                },
                if a.publisher.is_empty() {
                    "-"
                } else {
                    &a.publisher
                }
            )
        })
        .collect();
    if out.is_empty() {
        let mut f = ctx.ok(tf!("已安装的 {n} 个程序中未发现老旧 / 停服版本（{k} 个非 Microsoft 程序）", "{n} installed programs checked: no outdated or end-of-life versions ({k} non-Microsoft programs)", n = apps.len(), k = third_party.len()));
        f.evidence = third_party.iter().take(60).cloned().collect();
        out.push(f);
    } else {
        let mut inv = ctx.finding(
            Severity::Info,
            tf!(
                "已安装软件清单（非 Microsoft，{n} 个）",
                "Installed software inventory (non-Microsoft, {n})",
                n = third_party.len()
            ),
        );
        inv.evidence = third_party.iter().take(50).cloned().collect();
        if third_party.len() > 50 {
            inv.evidence
                .push(format!("... (+{} more)", third_party.len() - 50));
        }
        out.push(inv);
    }
    Ok(out)
}

fn exe_version(path: &str) -> Option<String> {
    let (_, v) = process::version_info(path);
    let first = v.split_whitespace().next().unwrap_or("").to_string();
    if first.is_empty() {
        None
    } else {
        Some(first)
    }
}

fn browsers(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut found: Vec<(String, String, String, u64)> = Vec::new(); // (name, version, path, min_major)
    let mut seen: HashSet<String> = HashSet::new();
    for b in software::CHROMIUM {
        for exe in b.exes {
            let p = sysinfo::expand_env(exe);
            if Path::new(&p).is_file() && seen.insert(p.to_ascii_lowercase()) {
                let v = exe_version(&p).unwrap_or_default();
                found.push((b.name.to_string(), v, p, b.min_major));
            }
        }
    }
    for b in software::GECKO {
        for exe in b.exes {
            let p = sysinfo::expand_env(exe);
            if Path::new(&p).is_file() && seen.insert(p.to_ascii_lowercase()) {
                let v = exe_version(&p).unwrap_or_default();
                found.push((b.name.to_string(), v, p, b.min_major));
            }
        }
    }
    // de-dup by browser name (keep the first existing exe)
    let mut by_name: Vec<(String, String, String, u64)> = Vec::new();
    for f in found {
        if !by_name.iter().any(|x| x.0 == f.0) {
            by_name.push(f);
        }
    }
    let mut out = Vec::new();
    if by_name.is_empty() {
        out.push(ctx.ok(t!(
            "未检测到常见的 Chromium / Firefox 系浏览器",
            "No common Chromium / Firefox based browser was found"
        )));
        return Ok(out);
    }
    let mut ev = Vec::new();
    let mut stale = Vec::new();
    for (name, ver, path, min_major) in &by_name {
        let major = software::parse_version(ver).first().copied().unwrap_or(0);
        ev.push(format!("{name} {ver} → {path}"));
        if major > 0 && major < *min_major {
            stale.push(format!("{name} {ver}"));
        }
    }
    let mut ok = ctx.finding(Severity::Info, t!("已安装的浏览器", "Installed browsers"));
    ok.evidence = ev;
    out.push(ok);
    if !stale.is_empty() {
        let mut f = ctx.finding(
            Severity::Low,
            tf!(
                "浏览器版本较旧：{}",
                "Outdated browser version: {}",
                stale.join(", ")
            ),
        );
        f.detail = t!("浏览器是访问互联网时攻击面最大的程序；旧版本缺少后续的安全修复。请让浏览器自动更新，或到官网下载最新版。", "The browser is the largest attack surface when browsing; old versions lack later security fixes. Let it auto-update or download the current version.");
        f.advice = t!(
            "Chrome/Edge：设置 → 关于浏览器 会立即检查更新；Firefox：帮助 → 关于 Firefox。",
            "Chrome/Edge: Settings -> About checks for updates; Firefox: Help -> About Firefox."
        );
        out.push(f);
    }
    Ok(out)
}

struct ExtInfo {
    browser: &'static str,
    profile: String,
    id: String,
    name: String,
    version: String,
    perms: Vec<String>,
    hosts: Vec<String>,
    update_url: String,
    /// 0 normal, 1 all-sites only, 2 medium, 3 high
    level: u8,
    reasons: Vec<String>,
}

fn json_str(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

fn json_str_list(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn resolve_msg_name(profile_dir: &Path, manifest: &Value, raw: &str) -> String {
    if let Some(rest) = raw
        .strip_prefix("__MSG_")
        .and_then(|s| s.strip_suffix("__"))
    {
        let default_locale = json_str(manifest, "default_locale");
        let mut candidates: Vec<String> = Vec::new();
        if !default_locale.is_empty() {
            candidates.push(default_locale);
        }
        candidates.extend(["zh_CN", "en", "en_US", "zh"].iter().map(|s| s.to_string()));
        for loc in candidates {
            let p = profile_dir
                .join("_locales")
                .join(&loc)
                .join("messages.json");
            if let Ok(text) = std::fs::read_to_string(&p) {
                if let Ok(v) = serde_json::from_str::<Value>(&text) {
                    // message keys are case-insensitive
                    if let Some(obj) = v.as_object() {
                        for (k, val) in obj {
                            if k.eq_ignore_ascii_case(rest) {
                                if let Some(m) = val.get("message").and_then(|x| x.as_str()) {
                                    return m.to_string();
                                }
                            }
                        }
                    }
                }
            }
        }
        return raw.to_string();
    }
    raw.to_string()
}

fn newest_version_dir(ext_dir: &Path) -> Option<PathBuf> {
    let mut best: Option<(String, PathBuf)> = None;
    for e in std::fs::read_dir(ext_dir).ok()?.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('_') || !e.path().is_dir() {
            continue;
        }
        let better = match &best {
            Some((cur, _)) => software::cmp_versions(&name, cur) == std::cmp::Ordering::Greater,
            None => true,
        };
        if better {
            best = Some((name, e.path()));
        }
    }
    best.map(|(_, p)| p)
}

fn scan_extensions(user_data: &str, browser: &'static str) -> Vec<ExtInfo> {
    let mut out = Vec::new();
    let root = Path::new(user_data);
    let rd = match std::fs::read_dir(root) {
        Ok(r) => r,
        Err(_) => return out,
    };
    for prof in rd.flatten() {
        let prof_dir = prof.path();
        let ext_root = prof_dir.join("Extensions");
        if !ext_root.is_dir() {
            continue;
        }
        let prof_name = prof.file_name().to_string_lossy().to_string();
        let exts = match std::fs::read_dir(&ext_root) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for ext in exts.flatten() {
            let ext_dir = ext.path();
            if !ext_dir.is_dir() {
                continue;
            }
            let id = ext.file_name().to_string_lossy().to_string();
            let Some(ver_dir) = newest_version_dir(&ext_dir) else {
                continue;
            };
            let manifest_path = ver_dir.join("manifest.json");
            let text = match std::fs::read_to_string(&manifest_path) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let Ok(m) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            // _locales lives inside the extension's version directory
            let name = resolve_msg_name(&ver_dir, &m, &json_str(&m, "name"));
            let version = json_str(&m, "version");
            let mut perms = json_str_list(&m, "permissions");
            let hosts = json_str_list(&m, "host_permissions");
            // MV2 sometimes lists host patterns inside permissions
            let mut clean_perms = Vec::new();
            for p in perms.drain(..) {
                if p.contains("://") || p == "<all_urls>" {
                    // host pattern in permissions (MV2)
                    continue;
                }
                clean_perms.push(p);
            }
            let pl: Vec<String> = clean_perms.iter().map(|s| s.to_ascii_lowercase()).collect();
            let has = |k: &str| pl.iter().any(|p| p == k);
            let all_urls = hosts.iter().chain(perms.iter()).any(|h| {
                let h = h.to_ascii_lowercase();
                h.contains("<all_urls>")
                    || h.contains("*://*/*")
                    || h.starts_with("*://")
                    || h == "http://*/*"
                    || h == "https://*/*"
                    || h == "http://*"
                    || h == "https://*"
            });
            let mut reasons: Vec<String> = Vec::new();
            let mut level = 0u8;
            if has("debugger") {
                level = 3;
                reasons.push("debugger".into());
            }
            if has("nativemessaging") {
                level = 3;
                reasons.push("nativeMessaging".into());
            }
            let sensitive = [
                "cookies",
                "webrequest",
                "webrequestblocking",
                "history",
                "clipboardread",
                "management",
                "proxy",
                "tabcapture",
                "downloads",
            ];
            let hit: Vec<&str> = sensitive.iter().filter(|k| has(k)).copied().collect();
            if has("webrequestblocking") && level < 2 {
                level = 2;
                reasons.push("webRequestBlocking".into());
            }
            if has("proxy") || has("management") {
                if level < 2 {
                    level = 2;
                }
                reasons.push(if has("proxy") {
                    "proxy".into()
                } else {
                    "management".into()
                });
            }
            if all_urls && !hit.is_empty() {
                if level < 2 {
                    level = 2;
                }
                reasons.push(format!("all sites + {}", hit.join("/")));
            } else if all_urls {
                if level == 0 {
                    level = 1;
                }
                reasons.push("all sites".into());
            }
            // bank / USB-key helpers: nativeMessaging to the local key middleware is normal
            let is_bank = software::is_bank_extension(&name) || software::is_bank_extension(&id);
            if is_bank && !has("debugger") && level >= 2 {
                level = 1;
                reasons.push("bank / USB-key helper".into());
            }
            out.push(ExtInfo {
                browser,
                profile: prof_name.clone(),
                id,
                name,
                version,
                perms: clean_perms,
                hosts,
                update_url: json_str(&m, "update_url"),
                level,
                reasons,
            });
        }
    }
    out
}

fn user_data_roots(rel: &str) -> Vec<(String, String)> {
    // (label, expanded path) for the current user and every profile in ProfileList
    let mut roots: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let cur = sysinfo::expand_env(rel);
    if Path::new(&cur).is_dir() && seen.insert(cur.to_ascii_lowercase()) {
        roots.push(("current user".into(), cur));
    }
    for sid in reg::loaded_user_sids() {
        let prof = reg::get_string_opt(
            Root::Lm,
            &format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"),
            "ProfileImagePath",
        )
        .map(|s| sysinfo::expand_env(&s))
        .unwrap_or_default();
        if prof.is_empty() {
            continue;
        }
        let low = rel.to_ascii_lowercase();
        let sub = if let Some(pos) = low.find("%localappdata%") {
            format!(
                r"{prof}\AppData\Local{}",
                &rel[pos + "%localappdata%".len()..]
            )
        } else if let Some(pos) = low.find("%appdata%") {
            format!(r"{prof}\AppData\Roaming{}", &rel[pos + "%appdata%".len()..])
        } else {
            continue;
        };
        if Path::new(&sub).is_dir() && seen.insert(sub.to_ascii_lowercase()) {
            roots.push((format!("profile {sid}"), sub));
        }
    }
    roots
}

fn firefox_addons() -> Vec<String> {
    let mut lines = Vec::new();
    for base in [
        r"%APPDATA%\Mozilla\Firefox\Profiles",
        r"%APPDATA%\Mozilla\Thunderbird\Profiles",
    ] {
        let dir = sysinfo::expand_env(base);
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for prof in rd.flatten() {
            let p = prof.path().join("extensions.json");
            let text = match std::fs::read_to_string(&p) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let Ok(v) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            if let Some(addons) = v.get("addons").and_then(|a| a.as_array()) {
                for a in addons {
                    let loc = json_str(a, "location");
                    if loc != "app-profile" {
                        continue;
                    }
                    let active = a.get("active").and_then(|x| x.as_bool()).unwrap_or(false);
                    let disabled = a
                        .get("userDisabled")
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false);
                    let name = a
                        .get("defaultLocale")
                        .map(|l| json_str(l, "name"))
                        .unwrap_or_default();
                    let version = json_str(a, "version");
                    let id = json_str(a, "id");
                    lines.push(format!(
                        "[Firefox] {name} {version} ({id}) — {}{}",
                        if active && !disabled {
                            "enabled"
                        } else {
                            "disabled"
                        },
                        if loc == "app-profile" {
                            ""
                        } else {
                            " [builtin]"
                        }
                    ));
                }
            }
        }
    }
    lines
}

fn browser_extensions(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let mut all: Vec<ExtInfo> = Vec::new();
    let mut chrome_roots_found = 0usize;
    for b in software::CHROMIUM {
        for rel in b.user_data {
            for (_, root) in user_data_roots(rel) {
                chrome_roots_found += 1;
                all.extend(scan_extensions(&root, b.name));
            }
        }
    }
    let ff = firefox_addons();
    let mut out = Vec::new();
    // Aggregated findings: many extensions share the same risk pattern (AI assistants, PDF tools,
    // connector extensions). One finding per class keeps the report readable and stops a stack of
    // extension alerts from drowning out confirmed exposures such as an open public SMB port.
    let high: Vec<&ExtInfo> = all.iter().filter(|e| e.level >= 3).collect();
    let broad: Vec<&ExtInfo> = all.iter().filter(|e| e.level == 2).collect();
    let compact = |e: &ExtInfo| {
        let hosts = if e.hosts.is_empty() {
            String::new()
        } else {
            format!(" | hosts: {}", e.hosts.join(", "))
        };
        let update = if e.update_url.is_empty() {
            " | update_url: none".to_string()
        } else {
            format!(" | update_url: {}", e.update_url)
        };
        format!(
            "[{}] {} {} ({}) — {}{}{}",
            e.browser,
            e.name,
            e.version,
            e.id,
            if e.reasons.is_empty() {
                "(no signals)".to_string()
            } else {
                e.reasons.join("; ")
            },
            hosts,
            update
        )
    };
    if !high.is_empty() {
        let mut f = ctx.review(
            Severity::High,
            tf!("{n} 个浏览器扩展申请了高权限，需人工确认（debugger / nativeMessaging 等）", "{n} browser extensions request high-risk permissions; needs review (debugger / nativeMessaging etc.)", n = high.len()),
        );
        f.detail = t!(
            "这些扩展申请了 debugger（可附加任意页面、读取或修改所有内容）或 nativeMessaging（可调用本机程序）之类的高权限。常见 AI 助手、开发工具、PDF 工具会申请这类权限；只有在完全信任该扩展及其作者且确实需要时才应保留。",
            "These extensions request high-risk permissions such as debugger (attach to any page, read or modify everything) or nativeMessaging (call local programs). AI assistants, developer tools and PDF tools commonly ask for them; keep one only if you fully trust it and actually need it."
        );
        f.evidence = high.iter().take(40).map(|e| compact(e)).collect();
        if high.len() > 40 {
            f.evidence.push(format!(
                "... and {} more (see the browser extension inventory)",
                high.len() - 40
            ));
        }
        f.advice = t!(
            "在浏览器扩展管理页（chrome://extensions 或 edge://extensions）逐个确认来源与用途；不需要的移除，需要的保留，涉及网银/UKey 的浏览器配置尽量只装必要扩展。",
            "In the browser's extensions page (chrome://extensions or edge://extensions) confirm each extension's origin and purpose; remove what you do not need, keep what you do, and keep banking/USB-key profiles to a minimal set of extensions."
        );
        out.push(f);
    }
    if !broad.is_empty() {
        let mut f = ctx.review(
            Severity::Medium,
            tf!("{n} 个浏览器扩展权限较大，需人工确认（全站访问 + 敏感权限）", "{n} browser extensions have broad permissions; needs review (all-site access + sensitive permissions)", n = broad.len()),
        );
        f.detail = t!(
            "这些扩展能读取所有网站的页面数据，又申请了 cookies / webRequest / 历史 / 剪贴板 / 代理 / 扩展管理 等敏感权限之一：理论上可以看到并修改你在所有网站上的登录态和请求（包括网银、邮箱）。请确认确实信任它们。",
            "These extensions can read data on every site and also request sensitive permissions such as cookies, webRequest, history, clipboard, proxy or extension management: in theory they can see and modify your sessions and requests everywhere (banking, mail). Confirm you trust them."
        );
        f.evidence = broad.iter().take(30).map(|e| compact(e)).collect();
        if broad.len() > 30 {
            f.evidence.push(format!(
                "... and {} more (see the browser extension inventory)",
                broad.len() - 30
            ));
        }
        f.advice = t!(
            "确认扩展的发布者和用途；不再使用的扩展直接移除。",
            "Confirm the publisher and purpose; remove extensions you no longer use."
        );
        out.push(f);
    }
    if out.is_empty() {
        let f = ctx.ok(tf!(
            "{n} 个浏览器扩展，未发现高权限组合（{ff} 个 Firefox 附加组件）",
            "{n} browser extensions: no high-risk permission combinations ({ff} Firefox add-ons)",
            n = all.len(),
            ff = ff.len()
        ));
        out.push(f);
    }
    if !all.is_empty() || !ff.is_empty() {
        let mut inv = ctx.finding(
            Severity::Info,
            tf!(
                "浏览器扩展清单（{n} 个）",
                "Browser extension inventory ({n})",
                n = all.len() + ff.len()
            ),
        );
        let mut lines: Vec<String> = Vec::new();
        for e in all.iter().take(60) {
            lines.push(format!(
                "[{} / {}] {} {} ({}) — {}{}",
                e.browser,
                e.profile,
                e.name,
                e.version,
                e.id,
                if e.perms.is_empty() {
                    "(no permissions)".to_string()
                } else {
                    e.perms.join(", ")
                },
                if e.reasons.is_empty() {
                    String::new()
                } else {
                    format!(" | {}", e.reasons.join("; "))
                }
            ));
        }
        lines.extend(ff.iter().take(20).cloned());
        inv.evidence = lines;
        out.push(inv);
    }
    if chrome_roots_found == 0 && ff.is_empty() && out.iter().all(|f| f.severity == Severity::Ok) {
        out.clear();
        out.push(ctx.ok(t!(
            "没有发现浏览器扩展目录（Chrome / Edge / Firefox 等未安装或未使用）",
            "No browser extension folders found (Chrome / Edge / Firefox not installed or unused)"
        )));
    }
    Ok(out)
}

fn path_writable(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let sys_path = reg::get_string_opt(
        Root::Lm,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        "Path",
    )
    .unwrap_or_default();
    let admin_sids: Vec<String> = crate::sys::netapi::local_group_members("Administrators")
        .unwrap_or_default()
        .into_iter()
        .map(|m| m.sid)
        .collect();
    let mut cache: HashMap<String, String> = HashMap::new();
    let win = sysinfo::windows_dir().to_ascii_lowercase();
    let mut weak: Vec<String> = Vec::new();
    let mut ev: Vec<String> = Vec::new();
    let mut count = 0usize;
    for raw in sys_path.split(';') {
        let e = raw.trim().trim_matches('"');
        count += 1;
        if e.is_empty() {
            weak.push("(empty entry — resolves to the current directory)".into());
            continue;
        }
        let p = sysinfo::expand_env(e);
        let pl = p.to_ascii_lowercase().replace('/', "\\");
        if !(pl.contains(':') || pl.starts_with('\\')) {
            weak.push(format!("relative PATH entry: {p}"));
            continue;
        }
        let path = Path::new(&p);
        if !path.exists() {
            ev.push(format!("{p} (does not exist)"));
            continue;
        }
        if pl.starts_with(&win)
            || pl.contains(r"\program files\")
            || pl.contains(r"\program files (x86)\")
        {
            ev.push(format!("{p} (system location)"));
            continue;
        }
        match security::file_dacl(&p) {
            Ok(d) => {
                let acc = security::evaluate(&d, &admin_sids, &mut cache);
                if !acc.write.is_empty() || acc.null_dacl {
                    weak.push(format!(
                        "{p} — writable by {:?}",
                        if acc.null_dacl {
                            vec!["Everyone (NULL DACL)".to_string()]
                        } else {
                            acc.write.clone()
                        }
                    ));
                }
                ev.push(format!("{p} — write by: {:?}", acc.write));
            }
            Err(err) => ev.push(format!("{p} (ACL unreadable: {err})")),
        }
    }
    if weak.is_empty() {
        let mut f = ctx.ok(tf!(
            "系统 PATH 的 {n} 个目录均存在且普通用户不可写",
            "All {n} system PATH directories exist and cannot be written by ordinary users",
            n = count
        ));
        f.evidence = ev;
        Ok(vec![f])
    } else {
        let mut f = ctx.finding(
            Severity::Medium,
            tf!(
                "系统 PATH 含普通用户可写或相对路径的目录（{n} 处）",
                "The system PATH contains user-writable or relative directories ({n})",
                n = weak.len()
            ),
        );
        f.detail = t!("Windows 按 PATH 顺序查找程序/DLL。若某个目录普通用户能写，放进去的同名程序会在系统调用该名字时被执行（劫持）。相对路径或空条目还会让“当前目录”里的文件被优先加载。", "Windows finds programs and DLLs along the PATH. If a directory is writable by ordinary users, a same-named file planted there runs when the name is invoked (hijacking). Relative or empty entries make files in the current directory load first.");
        f.evidence = ev;
        f.evidence.extend(weak.iter().map(|w| format!("RISK: {w}")));
        f.advice = t!("从系统环境变量 Path 中删掉这些目录，或把目录的写权限收紧为仅 Administrators/SYSTEM。", "Remove these directories from the system Path variable, or restrict their write permissions to Administrators/SYSTEM.");
        Ok(vec![f])
    }
}

fn dotnet_framework(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let rel = reg::get_u32_opt(
        Root::Lm,
        r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full",
        "Release",
    );
    let f = match rel {
        Some(r) if r >= 533320 => {
            let mut f = ctx.ok(tf!(
                ".NET Framework 4.8.1 已安装（Release {r}）",
                ".NET Framework 4.8.1 is installed (Release {r})",
                r = r
            ));
            f.evidence = vec![format!("NDP\\v4\\Full\\Release = {r}")];
            f
        }
        Some(r) if r >= 528040 => {
            let mut f = ctx.ok(tf!(
                ".NET Framework 4.8 已安装（Release {r}）",
                ".NET Framework 4.8 is installed (Release {r})",
                r = r
            ));
            f.evidence = vec![format!("NDP\\v4\\Full\\Release = {r}")];
            f
        }
        Some(r) => {
            let mut f = ctx.finding(
                Severity::Low,
                tf!(
                    ".NET Framework 4.x 版本较旧（Release {r}）",
                    ".NET Framework 4.x is outdated (Release {r})",
                    r = r
                ),
            );
            f.detail = t!("4.7.2 及更早的 .NET Framework 4.x 已停止安全更新。安装 4.8.1 会替代旧版本并保持兼容。", ".NET Framework 4.x up to 4.7.2 no longer receive security fixes. Installing 4.8.1 replaces the old version and stays compatible.");
            f.advice = t!(
                "从 Microsoft 官网下载 .NET Framework 4.8.1 离线安装包安装。",
                "Install the .NET Framework 4.8.1 offline installer from Microsoft's site."
            );
            f
        }
        None => {
            let mut f = ctx.finding(
                Severity::Info,
                t!(
                    "未检测到 .NET Framework 4.x",
                    ".NET Framework 4.x was not detected"
                ),
            );
            f.evidence = vec![
                "HKLM\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full\\Release missing"
                    .into(),
            ];
            f
        }
    };
    Ok(vec![f])
}

// ---------------------------------------------------------------------------------------------
// Software license compliance (Office / Adobe / Autodesk)
// ---------------------------------------------------------------------------------------------

/// ApplicationId of Microsoft Office products in `SoftwareLicensingProduct`.
const OFFICE_APP_ID: &str = "0ff1ce15-a989-479d-af46-f275c6370663";

/// `SoftwareLicensingProduct.LicenseStatus` (SLS) -> readable label.
pub fn license_status_name(status: u32) -> String {
    match status {
        0 => t!("未许可 (Unlicensed)", "Unlicensed"),
        1 => t!("已许可 / 已激活 (Licensed)", "Licensed"),
        2 => t!("开箱宽限期 (OOB Grace)", "OOB Grace"),
        3 => t!("宽限期已过 (OOT Grace)", "OOT Grace"),
        4 => t!("非正版宽限期 (Non-Genuine Grace)", "Non-Genuine Grace"),
        5 => t!("通知模式 / 未通过验证 (Notification)", "Notification"),
        6 => t!("扩展宽限期 (Extended Grace)", "Extended Grace"),
        other => tf!("未知状态 ({s})", "Unknown status ({s})", s = other),
    }
}

fn dash(s: &str) -> &str {
    if s.trim().is_empty() {
        "-"
    } else {
        s
    }
}

fn fmt_app(a: &App) -> String {
    format!("{} {} ({})", a.name, dash(&a.version), dash(&a.publisher))
}

fn is_office_app(a: &App) -> bool {
    let n = a.name.to_ascii_lowercase();
    let p = a.publisher.to_ascii_lowercase();
    n.contains("microsoft office")
        || n.contains("microsoft 365")
        || n.starts_with("office ")
        || (p.starts_with("microsoft") && n.contains("office"))
}

fn is_adobe_app(a: &App) -> bool {
    let n = a.name.to_ascii_lowercase();
    let p = a.publisher.to_ascii_lowercase();
    p.starts_with("adobe") || n.starts_with("adobe ")
}

fn is_autodesk_app(a: &App) -> bool {
    let n = a.name.to_ascii_lowercase();
    let p = a.publisher.to_ascii_lowercase();
    p.starts_with("autodesk") || n.starts_with("autodesk ")
}

/// License compliance audit: lists installed Microsoft Office / Adobe / Autodesk products, reads
/// whatever activation state Windows exposes (SPP WMI for Office) and advises how to verify or
/// activate a genuine license. It never blocks or bypasses license verification.
fn license_compliance(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let apps = installed_apps();
    let mut out: Vec<Finding> = Vec::new();
    let mut any = false;

    // ---------------------------------------------------------------- Microsoft Office
    let office_products: Vec<String> = apps
        .iter()
        .filter(|a| is_office_app(a))
        .map(fmt_app)
        .collect();
    let mut c2r: Vec<String> = Vec::new();
    let mut office_installed = !office_products.is_empty();
    for base in [
        r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration",
        r"SOFTWARE\WOW6432Node\Microsoft\Office\ClickToRun\Configuration",
    ] {
        let ids = reg::get_string_opt(Root::Lm, base, "ProductReleaseIds").unwrap_or_default();
        let ver = reg::get_string_opt(Root::Lm, base, "VersionToReport").unwrap_or_default();
        let platform = reg::get_string_opt(Root::Lm, base, "Platform").unwrap_or_default();
        if !ids.trim().is_empty() || !ver.trim().is_empty() {
            office_installed = true;
            c2r.push(format!(
                "ClickToRun: ProductReleaseIds={ids} | VersionToReport={ver} | Platform={platform}"
            ));
        }
    }
    if office_installed {
        any = true;
        let q = format!(
            "SELECT Name, Description, LicenseStatus, GracePeriodRemaining, PartialProductKey FROM SoftwareLicensingProduct WHERE ApplicationId='{OFFICE_APP_ID}' AND PartialProductKey IS NOT NULL"
        );
        let spp = ctx.wmi()?.query_lossy(&q);
        let mut ev: Vec<String> = Vec::new();
        ev.extend(c2r.iter().cloned());
        ev.extend(office_products.iter().map(|s| format!("installed: {s}")));
        let mut licensed = 0usize;
        let mut bad: Vec<String> = Vec::new();
        for r in &spp {
            use crate::sys::wmi::RowExt;
            let name = r.s("Name").unwrap_or_default();
            let desc = r.s("Description").unwrap_or_default();
            let st = r.u("LicenseStatus").unwrap_or(999) as u32;
            let grace = r.u("GracePeriodRemaining").unwrap_or(0);
            let line = format!(
                "{name} | {desc} | LicenseStatus={st} ({}) | GracePeriodRemaining={grace} min",
                license_status_name(st)
            );
            if st == 1 {
                licensed += 1;
            } else {
                bad.push(line.clone());
            }
            ev.push(line);
        }
        if !spp.is_empty() && bad.is_empty() {
            let mut f = ctx.finding(
                Severity::Info,
                tf!(
                    "Microsoft Office 许可状态正常（{n} 个已激活许可）",
                    "Microsoft Office licensing is OK ({n} licensed record(s))",
                    n = licensed
                ),
            );
            f.detail = t!(
                "本机检测到的 Office 许可记录均为“已许可 / 已激活”。请继续通过微软官方渠道获取更新与续订，并保留正版验证组件。",
                "Every Office license record found locally is Licensed/activated. Keep updates and renewals through Microsoft's official channels and keep genuine-validation components enabled."
            );
            f.evidence = ev;
            out.push(f);
        } else if !spp.is_empty() {
            let mut f = ctx.finding(
                Severity::Medium,
                tf!(
                    "Microsoft Office 许可未激活或未通过验证（{n} 条异常）",
                    "Microsoft Office is not activated or failed license validation ({n} abnormal)",
                    n = bad.len()
                ),
            );
            f.detail = t!(
                "本机找到的 Office 许可处于未许可、宽限期或通知状态。未激活/未授权的 Office 可能缺少安全更新，且不受支持。",
                "The Office license records on this PC are unlicensed, in a grace period or in notification state. Unactivated or unauthorised Office may miss security fixes and is unsupported."
            );
            f.evidence = ev;
            f.advice = t!(
                "打开任意 Office 应用 → 文件 → 账户 → 激活产品，使用已授权的微软账户登录或输入正版产品密钥；单位电脑请联系管理员。NetSafe 不提供绕过或屏蔽正版验证的功能。",
                "Open any Office app → File → Account → Activate Product and sign in with a licensed Microsoft account or enter a genuine product key; on a work PC contact your administrator. NetSafe does not bypass or block license validation."
            );
            out.push(f);
        } else {
            let mut f = ctx.finding(
                Severity::Info,
                t!(
                    "已安装 Microsoft Office，但未读取到本地许可记录",
                    "Microsoft Office is installed but no local license record was found"
                ),
            );
            f.detail = t!(
                "Office 可能通过 Microsoft 365 订阅账户登录激活（这类许可不会出现在本地 SPP 记录里），也可能尚未激活。",
                "Office may be activated through a Microsoft 365 subscription sign-in (such licenses do not appear in local SPP records), or it may not be activated yet."
            );
            f.evidence = ev;
            f.advice = t!(
                "打开 Office → 文件 → 账户，查看“产品已激活”或订阅状态；未激活请使用正版授权激活。",
                "Open Office → File → Account and check the activation/subscription status; activate with a genuine license if it is not activated."
            );
            out.push(f);
        }
    }

    // ---------------------------------------------------------------- Adobe
    let adobe: Vec<String> = apps
        .iter()
        .filter(|a| is_adobe_app(a))
        .map(fmt_app)
        .collect();
    if !adobe.is_empty() {
        any = true;
        let services: Vec<String> = crate::sys::scm::query_all()
            .unwrap_or_default()
            .into_iter()
            .filter(|s| {
                let hay = format!("{} {}", s.name, s.display).to_ascii_lowercase();
                hay.contains("adobe") && (hay.contains("genuine") || hay.contains("licens"))
            })
            .map(|s| {
                format!(
                    "service {} ({}): start={} running={}",
                    s.name,
                    s.display,
                    crate::sys::scm::start_name(s.start),
                    s.running()
                )
            })
            .collect();
        let mut f = ctx.finding(
            Severity::Info,
            tf!(
                "检测到 Adobe 产品 {n} 个：请核对订阅/授权状态",
                "{n} Adobe product(s) detected: verify subscription/licensing",
                n = adobe.len()
            ),
        );
        f.detail = t!(
            "本机安装了 Adobe 产品。Adobe 的授权状态由桌面应用与账户管理，NetSafe 只列出安装项与正版验证组件，不读取你的账户信息。请通过 Adobe Creative Cloud 或管理员确认授权有效；破解版常携带木马且无法获得安全更新。",
            "Adobe products are installed. Licensing is managed by Adobe's apps and your account; NetSafe only lists installed items and genuine-validation components and does not read your account. Confirm the license via Adobe Creative Cloud or your administrator; cracked copies often carry malware and get no security updates."
        );
        let mut ev = adobe;
        if services.is_empty() {
            ev.push("no Adobe genuine/licensing service found".into());
        } else {
            ev.extend(services);
        }
        f.evidence = ev;
        f.advice = t!(
            "打开 Creative Cloud 桌面应用 → 账户/计划 查看订阅状态；如未订阅请购买正版或改用免费替代品。建议保留 Adobe Genuine Service，不要用 hosts 或防火墙规则屏蔽正版检测。",
            "Open the Creative Cloud desktop app → Account/Plan to check the subscription; subscribe or use a free alternative if unlicensed. Keep Adobe Genuine Service enabled rather than blocking license checks with hosts or firewall rules."
        );
        out.push(f);
    }

    // ---------------------------------------------------------------- Autodesk
    let autodesk: Vec<String> = apps
        .iter()
        .filter(|a| is_autodesk_app(a))
        .map(fmt_app)
        .collect();
    if !autodesk.is_empty() {
        any = true;
        let services: Vec<String> = crate::sys::scm::query_all()
            .unwrap_or_default()
            .into_iter()
            .filter(|s| {
                let hay = format!("{} {}", s.name, s.display).to_ascii_lowercase();
                hay.contains("autodesk") && hay.contains("licens")
            })
            .map(|s| {
                format!(
                    "service {} ({}): start={} running={}",
                    s.name,
                    s.display,
                    crate::sys::scm::start_name(s.start),
                    s.running()
                )
            })
            .collect();
        let mut f = ctx.finding(
            Severity::Info,
            tf!(
                "检测到 Autodesk 产品 {n} 个：请核对授权状态",
                "{n} Autodesk product(s) detected: verify licensing",
                n = autodesk.len()
            ),
        );
        f.detail = t!(
            "本机安装了 Autodesk 产品，其许可由 Autodesk Desktop Licensing Service 与 Autodesk Account 管理。NetSafe 只列出安装项与许可服务状态；请确认订阅/维护计划有效，以持续获得安全更新。",
            "Autodesk products are installed; licensing is managed by the Autodesk Desktop Licensing Service and your Autodesk Account. NetSafe only lists installed items and licensing service state; confirm the subscription/maintenance plan for security updates."
        );
        let mut ev = autodesk;
        if services.is_empty() {
            ev.push("no Autodesk licensing service found".into());
        } else {
            ev.extend(services);
        }
        f.evidence = ev;
        f.advice = t!(
            "在产品“帮助 → 关于/管理许可”或 Autodesk Account 中核对授权；如未授权请购买正版或改用免费替代品，并保持 Autodesk Desktop Licensing Service 正常运行（不要屏蔽许可验证）。",
            "Check licensing under Help → About / Manage License or in your Autodesk Account; subscribe or use a free alternative if unlicensed, and keep the Autodesk Desktop Licensing Service running (do not block license validation)."
        );
        out.push(f);
    }

    if !any {
        return Ok(vec![ctx.ok(t!(
            "未检测到 Microsoft Office / Adobe / Autodesk 产品",
            "No Microsoft Office / Adobe / Autodesk product was detected"
        ))]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn license_status_labels() {
        let zh = crate::i18n::zh();
        assert!(license_status_name(1).contains(if zh { "已许可" } else { "Licensed" }));
        assert!(license_status_name(5).contains(if zh { "通知" } else { "Notification" }));
        assert!(license_status_name(99).contains("99"));
        assert!(license_status_name(0).contains(if zh { "未许可" } else { "Unlicensed" }));
    }

    #[test]
    fn vendor_matching() {
        let mk = |name: &str, publisher: &str| App {
            name: name.into(),
            version: "1".into(),
            publisher: publisher.into(),
            location: String::new(),
        };
        assert!(is_office_app(&mk(
            "Microsoft Office Professional Plus 2021",
            "Microsoft Corporation"
        )));
        assert!(is_office_app(&mk(
            "Microsoft 365 Apps for enterprise - en-us",
            "Microsoft Corporation"
        )));
        assert!(!is_office_app(&mk("WPS Office", "Kingsoft")));
        assert!(is_adobe_app(&mk("Adobe Acrobat DC", "Adobe Inc.")));
        assert!(!is_adobe_app(&mk("Reader", "Somebody")));
        assert!(is_autodesk_app(&mk("AutoCAD 2024 - English", "Autodesk")));
        assert!(is_autodesk_app(&mk(
            "Autodesk 3ds Max 2024",
            "Autodesk, Inc."
        )));
        assert!(!is_autodesk_app(&mk("Blender", "Blender Foundation")));
    }
}
