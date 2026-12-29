//! Domain "business apps (Yonyou / Kingdee)" — v0.7.0.
//!
//! Six read-only checks that inventory ERP deployments on this Windows host and look for
//! observable exposure: public firewall allow rules for ERP web ports, LocalSystem services,
//! leftover BeanShell / high-risk servlets, plaintext secrets in config files, and long-stale
//! install directories. NetSafe never sends HTTP probes and never modifies the ERP itself.
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::Result;

use crate::catalog::erp::{self, ErpProduct, SNAPSHOT_DATE};
use crate::engine::{add, CheckDef, Ctx};
use crate::model::{Domain, Finding, Severity};
use crate::sys::fw::{Fw, FwRule, PROFILE_PUBLIC};
use crate::sys::iis::{self, IisSite};
use crate::sys::ports as netports;
use crate::sys::process::{self, Proc};
use crate::sys::scm::{self, ServiceInfo};
use crate::sys::sysinfo;
use crate::{t, tf};

const MAX_WALK_DEPTH: usize = 4;
const MAX_WALK_FILES: usize = 2000;
const MAX_SECRET_FILES: usize = 200;
const MAX_SECRET_BYTES: u64 = 2 * 1024 * 1024;
const STALE_DAYS: u64 = 180;

/// Servlet / interface names that are frequently targeted by published vulnerabilities. Their
/// presence in `web.xml` is listed as inventory evidence only, not as a vulnerability.
const RISKY_SERVLETS: &[&str] = &[
    "ServiceDispatcherServlet",
    "NCCloudGatewayServlet",
    "ActionInvokeService",
    "InvokerServlet",
    "FileManageServlet",
];

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "erp_inventory",
        Domain::Erp,
        2,
        false,
        || {
            t!(
                "业务系统清点（用友 / 金蝶）",
                "Business system inventory (Yonyou / Kingdee)"
            )
        },
        inventory,
    );
    add(
        v,
        "erp_public_exposure",
        Domain::Erp,
        3,
        false,
        || {
            t!(
                "业务系统 Web 端口的公用网络暴露",
                "Business-system web exposure on public networks"
            )
        },
        public_exposure,
    );
    add(
        v,
        "erp_service_account",
        Domain::Erp,
        2,
        false,
        || t!("业务系统服务运行账户", "Business-system service accounts"),
        service_account,
    );
    add(
        v,
        "erp_web_component",
        Domain::Erp,
        2,
        false,
        || {
            t!(
                "业务系统 Web 高危组件（BshServlet 等）",
                "Business-system web components (BshServlet etc.)"
            )
        },
        web_component,
    );
    add(
        v,
        "erp_plaintext_secret",
        Domain::Erp,
        2,
        false,
        || {
            t!(
                "业务系统配置文件明文口令",
                "Plaintext secrets in business-system config files"
            )
        },
        plaintext_secret,
    );
    add(
        v,
        "erp_patch_staleness",
        Domain::Erp,
        2,
        false,
        || {
            t!(
                "业务系统补丁 / 文件更新时间（启发式）",
                "Business-system patch / file age (heuristic)"
            )
        },
        patch_staleness,
    );
}

fn snapshot_line() -> String {
    tf!("情报快照 {d}", "Intel snapshot {d}", d = SNAPSHOT_DATE)
}

fn product_name(p: &ErpProduct) -> &'static str {
    if crate::i18n::zh() {
        p.zh_name
    } else {
        p.en_name
    }
}

// ---------------------------------------------------------------------------------------------
// Filesystem / path helpers
// ---------------------------------------------------------------------------------------------

fn drive_root_of(path: &str) -> Option<PathBuf> {
    let b = path.trim().as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let letter = (b[0] as char).to_ascii_uppercase();
        return Some(PathBuf::from(format!("{letter}:\\")));
    }
    None
}

/// Common install roots (`ProgramFiles`, `ProgramFiles(x86)`, `C:\`) plus the drive roots of
/// any extra paths (IIS physical paths). Deduplicated case-insensitively.
fn common_roots(extra_paths: &[String]) -> Vec<PathBuf> {
    let mut wants: Vec<String> = vec![
        std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()),
        std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into()),
        r"C:\".to_string(),
    ];
    for p in extra_paths {
        if let Some(d) = drive_root_of(p) {
            wants.push(d.to_string_lossy().to_string());
        }
    }
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for w in wants {
        let key = w.replace('/', "\\").to_ascii_lowercase();
        if seen.insert(key) {
            out.push(PathBuf::from(w));
        }
    }
    out
}

/// Existing directories under the common roots matching a product `dir_hints` entry.
fn detected_dirs(extra_paths: &[String]) -> Vec<(PathBuf, &'static ErpProduct)> {
    let roots = common_roots(extra_paths);
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for root in &roots {
        for prod in erp::PRODUCTS {
            for hint in prod.dir_hints {
                let cand = root.join(hint);
                let key = cand
                    .to_string_lossy()
                    .replace('/', "\\")
                    .to_ascii_lowercase();
                if seen.contains(&key) {
                    continue;
                }
                if cand.is_dir() {
                    seen.insert(key);
                    out.push((cand, prod));
                }
            }
        }
    }
    out
}

/// ERP web roots: IIS physical paths that look like an ERP product, plus existing product
/// directories under the common roots.
fn erp_scan_roots(sites: &[IisSite]) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let extra: Vec<String> = sites.iter().map(|s| s.physical_path.clone()).collect();
    for s in sites {
        if s.physical_path.trim().is_empty() {
            continue;
        }
        let expanded = sysinfo::expand_env(&s.physical_path);
        if erp::match_path(&s.physical_path).is_none() && erp::match_path(&expanded).is_none() {
            continue;
        }
        let pb = PathBuf::from(&expanded);
        let key = expanded.replace('/', "\\").to_ascii_lowercase();
        if pb.is_dir() && seen.insert(key) {
            roots.push(pb);
        }
    }
    for (dir, _) in detected_dirs(&extra) {
        let key = dir
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        if seen.insert(key) {
            roots.push(dir);
        }
    }
    roots
}

struct WalkResult {
    files: Vec<PathBuf>,
    truncated: bool,
}

/// Bounded breadth-first walk: at most `max_depth` directory levels below the roots, at most
/// `max_files` files collected. Never follows symlinks (`file_type` on the entry).
fn walk_bounded(roots: &[PathBuf], max_depth: usize, max_files: usize) -> WalkResult {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut truncated = false;
    let mut seen_dirs: HashSet<String> = HashSet::new();
    let mut stack: Vec<(PathBuf, usize)> = roots.iter().rev().map(|r| (r.clone(), 0)).collect();
    'outer: while let Some((dir, depth)) = stack.pop() {
        let key = dir
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        if !seen_dirs.insert(key) {
            continue;
        }
        if seen_dirs.len() > max_files.saturating_mul(2) {
            truncated = true;
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            if files.len() >= max_files {
                truncated = true;
                break 'outer;
            }
            let Ok(ft) = e.file_type() else {
                continue;
            };
            let path = e.path();
            if ft.is_dir() {
                if depth < max_depth {
                    stack.push((path, depth + 1));
                }
            } else if ft.is_file() {
                files.push(path);
            }
        }
    }
    WalkResult { files, truncated }
}

// ---------------------------------------------------------------------------------------------
// erp_inventory
// ---------------------------------------------------------------------------------------------

struct InventoryEntry {
    product: &'static ErpProduct,
    versions: Vec<String>,
    evidence: Vec<String>,
}

fn push_inventory_hit(
    entries: &mut Vec<InventoryEntry>,
    prod: &'static ErpProduct,
    version: Option<&str>,
    line: String,
) {
    let idx = match entries.iter().position(|e| e.product.key == prod.key) {
        Some(i) => i,
        None => {
            entries.push(InventoryEntry {
                product: prod,
                versions: Vec::new(),
                evidence: Vec::new(),
            });
            entries.len() - 1
        }
    };
    let e = &mut entries[idx];
    if let Some(v) = version.map(str::trim).filter(|v| !v.is_empty()) {
        if !e.versions.iter().any(|x| x == v) {
            e.versions.push(v.to_string());
        }
    }
    if !e.evidence.contains(&line) {
        e.evidence.push(line);
    }
}

fn inventory(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let apps = crate::checks::software::installed_apps();
    let services = scm::query_all().unwrap_or_default();
    let sites = iis::sites();
    let extra: Vec<String> = sites.iter().map(|s| s.physical_path.clone()).collect();
    let dirs = detected_dirs(&extra);

    let mut entries: Vec<InventoryEntry> = Vec::new();
    for a in &apps {
        if let Some(prod) = erp::match_app(&a.name, &a.publisher) {
            let ver = if a.version.trim().is_empty() {
                None
            } else {
                Some(a.version.as_str())
            };
            let line = format!(
                "app: {} {} | publisher: {} | location: {}",
                a.name,
                if a.version.trim().is_empty() {
                    "-"
                } else {
                    a.version.as_str()
                },
                if a.publisher.trim().is_empty() {
                    "-"
                } else {
                    a.publisher.as_str()
                },
                if a.location.trim().is_empty() {
                    "-"
                } else {
                    a.location.as_str()
                },
            );
            push_inventory_hit(&mut entries, prod, ver, line);
        }
    }
    for s in &services {
        if let Some(prod) = erp::match_service(&s.name, &s.path) {
            let line = format!(
                "service: {} ({}) | state={} start={} account={} | path={}",
                s.name,
                s.display,
                if s.running() { "running" } else { "stopped" },
                scm::start_name(s.start),
                if s.account.trim().is_empty() {
                    "-"
                } else {
                    s.account.as_str()
                },
                if s.path.trim().is_empty() {
                    "-"
                } else {
                    s.path.as_str()
                },
            );
            push_inventory_hit(&mut entries, prod, None, line);
        }
    }
    for site in &sites {
        if let Some(prod) = erp::match_path(&site.physical_path) {
            let binds: Vec<String> = site
                .bindings
                .iter()
                .map(|b| {
                    format!(
                        "{}://{}:{}",
                        if b.protocol.is_empty() {
                            "http"
                        } else {
                            &b.protocol
                        },
                        if b.ip.is_empty() { "*" } else { &b.ip },
                        b.port
                    )
                })
                .collect();
            let line = format!(
                "iis: site {:?} → {} | bindings: {}",
                site.name,
                site.physical_path,
                if binds.is_empty() {
                    "-".to_string()
                } else {
                    binds.join(", ")
                }
            );
            push_inventory_hit(&mut entries, prod, None, line);
        }
    }
    for (dir, prod) in &dirs {
        push_inventory_hit(&mut entries, prod, None, format!("dir: {}", dir.display()));
    }
    entries.sort_by_key(|e| e.product.key);

    if entries.is_empty() {
        let mut f = ctx.ok(t!(
            "未检测到用友 / 金蝶业务系统",
            "No Yonyou / Kingdee ERP deployment was detected"
        ));
        f.detail = t!(
            "本机未发现用友/金蝶产品的卸载项、服务、IIS 物理路径或已知安装目录。无业务系统的机器不会因本域扣分。",
            "No Yonyou/Kingdee uninstall entry, service, IIS physical path or known install directory was found on this PC. Machines without ERP systems are not penalised by this domain."
        );
        f.evidence = vec![format!(
            "{} | checked installed apps ({}), services ({}), IIS sites ({}), known dir hints",
            snapshot_line(),
            apps.len(),
            services.len(),
            sites.len()
        )];
        f.advice = t!(
            "如果本机确实部署了用友/金蝶业务系统但未被识别，可检查卸载项名称、服务路径或 IIS 物理路径是否使用了非标准目录名。",
            "If an ERP system is deployed here but was not recognised, check whether its uninstall name, service path or IIS physical path uses a non-standard directory name."
        );
        return Ok(vec![f]);
    }

    let mut out = Vec::new();
    for e in &entries {
        let p = e.product;
        let name = product_name(p);
        let vendor = erp::vendor_label(p.vendor);
        let mut f = ctx.finding(
            Severity::Info,
            tf!(
                "检测到业务系统：{n}（{v}）",
                "Business system detected: {n} ({v})",
                n = name,
                v = vendor
            ),
        );
        f.detail = t!(
            "本机检测到用友/金蝶业务系统。该类系统的 Web 接口近年被厂商披露大量未授权访问、反序列化、文件上传与 SQL 注入类漏洞；NetSafe 不发起任何 HTTP 探测，只列出本机可观测的安装证据，请结合本域其他检查评估暴露面、服务权限、遗留组件、明文口令与补丁新旧。",
            "A Yonyou/Kingdee business system is installed on this PC. Their web interfaces have had many disclosed unauthorised-access, deserialisation, file-upload and SQL-injection issues in recent years; NetSafe sends no HTTP probes and only lists locally observable evidence. Review the other checks in this domain for exposure, service privileges, leftover components, plaintext secrets and patch age."
        );
        let mut ev = vec![format!(
            "{} | vendor: {} | product line: {}",
            snapshot_line(),
            vendor,
            p.product_line
        )];
        if !e.versions.is_empty() {
            ev.push(format!("version: {}", e.versions.join(", ")));
        }
        ev.extend(e.evidence.iter().take(20).cloned());
        if e.evidence.len() > 20 {
            ev.push(format!("... (+{} more)", e.evidence.len() - 20));
        }
        f.evidence = ev;
        f.advice = t!(
            "核对该产品的版本与厂商安全公告/补丁记录（用友安全中心 security.yonyou.com、金蝶信任中心 trust.kingdee.com），及时安装官方补丁；不要把业务系统 Web 端口暴露到公用网络。",
            "Check the version against vendor security advisories and patch records (Yonyou Security Center security.yonyou.com, Kingdee Trust Center trust.kingdee.com) and apply official patches; do not expose ERP web ports to public networks."
        );
        out.push(f);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// erp_public_exposure
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ErpEndpoint {
    pub port: u16,
    pub ip: String,
    pub proto: String,
    pub source: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct FwState {
    pub public_enabled: bool,
    pub default_blocked: bool,
    pub rules: Vec<FwRule>,
}

#[derive(Clone, Debug)]
pub(crate) struct ExposureHit {
    pub endpoint: ErpEndpoint,
    pub rule: Option<String>,
    pub via_default_allow: bool,
}

/// Is an IP value from an IIS binding / listening socket reachable from the network?
/// `*`, `0.0.0.0`, `::`, empty and specific addresses are reachable; loopback is not.
pub(crate) fn ip_is_reachable(ip: &str) -> bool {
    let s = ip.trim().trim_start_matches('[').trim_end_matches(']');
    if s.is_empty() || s == "*" || s == "0.0.0.0" || s == "::" {
        return true;
    }
    if s.eq_ignore_ascii_case("localhost") || s == "::1" || s.starts_with("127.") {
        return false;
    }
    true
}

fn is_any_scope(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t == "*" || t.eq_ignore_ascii_case("Any")
}

/// A global inbound allow rule that opens `port` on the Public profile for every program:
/// enabled, allow, inbound, applies to Public, concrete TCP/UDP protocol, port matches and no
/// program / service filter. Program- or service-scoped rules and packaged-app (UWP) Any/Any
/// rules do not count (same semantics as `checks::ports` / `checks::firewall`).
pub(crate) fn global_allow_exposes(r: &FwRule, proto: &str, port: u16) -> bool {
    if !(r.enabled && r.allow && r.inbound && r.applies_to(PROFILE_PUBLIC)) {
        return false;
    }
    let proto_ok = match r.protocol {
        6 => proto.eq_ignore_ascii_case("TCP"),
        17 => proto.eq_ignore_ascii_case("UDP"),
        _ => false,
    };
    if !proto_ok {
        return false;
    }
    if !crate::checks::ports::rule_covers(r, proto, port) {
        return false;
    }
    is_any_scope(&r.app) && is_any_scope(&r.service)
}

/// Pure exposure evaluation: returns endpoints that are reachable through the Public profile
/// either because inbound is allowed by default or because a global allow rule opens the port.
/// An explicit global block rule (e.g. created by `erp_block_public_web`) suppresses the hit.
pub(crate) fn exposure_hits(endpoints: &[ErpEndpoint], fw: &FwState) -> Vec<ExposureHit> {
    if !fw.public_enabled {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for ep in endpoints {
        if !ip_is_reachable(&ep.ip) {
            continue;
        }
        if !fw.default_blocked {
            hits.push(ExposureHit {
                endpoint: ep.clone(),
                rule: None,
                via_default_allow: true,
            });
            continue;
        }
        let blocked = fw
            .rules
            .iter()
            .any(|r| crate::checks::ports::block_rule_protects(r, &ep.proto, ep.port));
        if blocked {
            continue;
        }
        if let Some(rule) = fw
            .rules
            .iter()
            .find(|r| global_allow_exposes(r, &ep.proto, ep.port))
        {
            hits.push(ExposureHit {
                endpoint: ep.clone(),
                rule: Some(rule.name.clone()),
                via_default_allow: false,
            });
        }
    }
    hits
}

fn proc_is_erp(p: &Proc) -> bool {
    erp::match_service(&p.name, &p.path).is_some()
        || erp::match_path(&p.path).is_some()
        || erp::match_service(&p.name, &p.cmdline).is_some()
        || erp::match_path(&p.cmdline).is_some()
}

fn listener_procs() -> Vec<Proc> {
    crate::sys::com::init_thread();
    match crate::sys::wmi::Wmi::cimv2() {
        Ok(w) => process::list(&w).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// ERP web endpoints observed on this host: IIS bindings of sites whose physical path matches an
/// ERP product, plus TCP listeners on those site ports or owned by an ERP-matching process.
pub(crate) fn erp_endpoints() -> Vec<ErpEndpoint> {
    let sites = iis::sites();
    let mut out: Vec<ErpEndpoint> = Vec::new();
    let mut seen: HashSet<(u16, String)> = HashSet::new();
    let mut site_ports: HashSet<u16> = HashSet::new();
    for site in &sites {
        if erp::match_path(&site.physical_path).is_none() {
            continue;
        }
        for b in &site.bindings {
            if b.port == 0 {
                continue;
            }
            site_ports.insert(b.port);
            if !ip_is_reachable(&b.ip) {
                continue;
            }
            let key = (b.port, b.ip.to_ascii_lowercase());
            if !seen.insert(key) {
                continue;
            }
            out.push(ErpEndpoint {
                port: b.port,
                ip: b.ip.clone(),
                proto: "TCP".into(),
                source: format!(
                    "IIS site {:?} binding {}://{}:{} ({}) → {}",
                    site.name,
                    if b.protocol.is_empty() {
                        "http"
                    } else {
                        &b.protocol
                    },
                    if b.ip.is_empty() { "*" } else { &b.ip },
                    b.port,
                    b.binding_information,
                    site.physical_path
                ),
            });
        }
    }
    // Listening endpoints. w3wp.exe lives in System32 and cannot be attributed to an ERP from
    // its path, so listeners on an ERP IIS site's port count as well; other processes must match
    // an ERP product by name / path / command line.
    let rows = netports::endpoints(true).unwrap_or_default();
    let procs = listener_procs();
    let by_pid: HashMap<u32, &Proc> = procs.iter().map(|p| (p.pid, p)).collect();
    for r in &rows {
        if r.proto != "TCP" || r.loopback_only() || r.local_port == 0 {
            continue;
        }
        if out.iter().any(|e| e.port == r.local_port) {
            continue;
        }
        let proc = by_pid.get(&r.pid).copied();
        let is_site_port = site_ports.contains(&r.local_port);
        let is_erp_proc = proc.map(proc_is_erp).unwrap_or(false);
        if !is_site_port && !is_erp_proc {
            continue;
        }
        let ip = r.local_addr.clone();
        if !ip_is_reachable(&ip) {
            continue;
        }
        if !seen.insert((r.local_port, ip.to_ascii_lowercase())) {
            continue;
        }
        let pdesc = match proc {
            Some(p) => format!(
                "{} (pid {}){}",
                if p.name.is_empty() { "?" } else { &p.name },
                r.pid,
                if p.path.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", p.path)
                }
            ),
            None => format!("pid {}", r.pid),
        };
        out.push(ErpEndpoint {
            port: r.local_port,
            ip,
            proto: "TCP".into(),
            source: format!(
                "listener {} {}:{} → {}",
                r.proto, r.local_addr, r.local_port, pdesc
            ),
        });
    }
    out.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.ip.cmp(&b.ip)));
    out
}

pub(crate) fn read_fw_state() -> Result<FwState> {
    let fw = Fw::open()?;
    Ok(FwState {
        public_enabled: fw.firewall_enabled(PROFILE_PUBLIC).unwrap_or(false),
        default_blocked: fw.default_inbound_blocked(PROFILE_PUBLIC).unwrap_or(true),
        rules: fw.rules().unwrap_or_default(),
    })
}

/// Ports of ERP web endpoints that are exposed on the Public firewall profile. Reuses the check
/// logic and works standalone (also used by `fix::erp_steps::erp_block_public_web`).
pub(crate) fn exposed_erp_ports() -> Result<Vec<u16>> {
    let endpoints = erp_endpoints();
    if endpoints.is_empty() {
        return Ok(Vec::new());
    }
    let fw = read_fw_state()?;
    let mut ports: Vec<u16> = exposure_hits(&endpoints, &fw)
        .into_iter()
        .map(|h| h.endpoint.port)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

fn public_exposure(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let endpoints = erp_endpoints();
    if endpoints.is_empty() {
        let mut f = ctx.ok(t!(
            "未发现用友 / 金蝶业务系统 Web 入口（IIS 站点或 ERP 监听进程）",
            "No Yonyou / Kingdee ERP web endpoint was found (IIS site or ERP listener process)"
        ));
        f.detail = t!(
            "未检测到物理路径属于用友/金蝶产品的 IIS 站点，也没有监听端口属于 ERP 进程，因此没有可评估的公用网络暴露面。",
            "No IIS site with an ERP physical path and no ERP listener process was found, so there is no public-network exposure to assess."
        );
        f.advice = t!(
            "如本机确实部署了业务系统，请确认 IIS 站点物理路径包含产品目录名，或服务/进程路径命中产品特征。",
            "If an ERP system is deployed here, check that the IIS physical path contains the product directory name or that service/process paths match the product fingerprints."
        );
        f.evidence = vec![snapshot_line()];
        return Ok(vec![f]);
    }
    let fw = Fw::open()?;
    let active = fw.current_profiles().unwrap_or(0);
    let state = FwState {
        public_enabled: fw.firewall_enabled(PROFILE_PUBLIC).unwrap_or(false),
        default_blocked: fw.default_inbound_blocked(PROFILE_PUBLIC).unwrap_or(true),
        rules: fw.rules()?,
    };
    let hits = exposure_hits(&endpoints, &state);
    let profile_line = format!(
        "Public profile: firewall {} | default inbound {} | current profiles mask {}",
        if state.public_enabled {
            "enabled"
        } else {
            "DISABLED"
        },
        if state.default_blocked {
            "block"
        } else {
            "ALLOW"
        },
        active
    );
    if hits.is_empty() {
        let mut f = ctx.ok(tf!(
            "发现 {n} 个业务系统 Web 入口，但未在公用网络配置文件中被放行",
            "{n} business-system web endpoint(s) found, none is allowed on the Public firewall profile",
            n = endpoints.len()
        ));
        f.detail = t!(
            "业务系统 Web 端口存在本机监听，但公用网络配置文件中没有全局入站放行规则（或已有显式阻止规则）。专用/域网络中的局域网访问不受影响。",
            "Business-system web endpoints are listening locally, but the Public profile has no global inbound allow rule for them (or an explicit block rule covers them). Private/Domain LAN access is unaffected."
        );
        f.advice = t!(
            "保持公用网络配置文件开启并默认阻止入站；如需从局域网访问业务系统，请把该网络设为“专用”并限制来源地址。",
            "Keep the Public profile enabled with default inbound block; if LAN access is needed, set the network to Private and restrict source addresses."
        );
        let mut ev = vec![snapshot_line(), profile_line];
        ev.extend(
            endpoints
                .iter()
                .take(12)
                .map(|e| format!("{} {}:{} — {}", e.proto, e.ip, e.port, e.source)),
        );
        f.evidence = ev;
        return Ok(vec![f]);
    }

    let mut f = ctx.finding(
        Severity::High,
        tf!(
            "业务系统 Web 端口在“公用”网络被防火墙放行（{n} 个端点）",
            "Business-system web port(s) allowed inbound on public networks ({n} endpoint(s))",
            n = hits.len()
        ),
    );
    f.detail = t!(
        "用友/金蝶业务系统的 Web 接口近年存在大量未授权访问、反序列化、文件上传与 SQL 注入类漏洞，绝大多数只需未认证 HTTP 请求即可触发。当前公用网络配置文件允许这些端口入站（默认放行或存在全局放行规则），连接到咖啡店/酒店等不可信网络时可能被直接访问。修复会创建仅针对 Public 配置文件的入站阻止规则，不影响专用/域网络的局域网访问。",
        "Yonyou/Kingdee web interfaces have had many unauthorised-access, deserialisation, file-upload and SQL-injection issues that are reachable with unauthenticated HTTP requests. The Public profile currently allows inbound traffic to these ports (default allow or a global allow rule), so they may be reached directly on untrusted networks such as cafes or hotels. The fix adds an inbound block rule for the Public profile only; Private/Domain LAN access is unaffected."
    );
    let mut ev = vec![snapshot_line(), profile_line];
    for h in hits.iter().take(20) {
        if h.via_default_allow {
            ev.push(format!(
                "{} {}:{} — {} | public profile default inbound action is ALLOW",
                h.endpoint.proto, h.endpoint.ip, h.endpoint.port, h.endpoint.source
            ));
        } else if let Some(rule) = &h.rule {
            ev.push(format!(
                "{} {}:{} — {} | allowed by global inbound allow rule {:?} [Public]",
                h.endpoint.proto, h.endpoint.ip, h.endpoint.port, h.endpoint.source, rule
            ));
        } else {
            ev.push(format!(
                "{} {}:{} — {} | allowed on Public",
                h.endpoint.proto, h.endpoint.ip, h.endpoint.port, h.endpoint.source
            ));
        }
    }
    if hits.len() > 20 {
        ev.push(format!("... (+{} more)", hits.len() - 20));
    }
    f.evidence = ev;
    f.advice = t!(
        "执行修复“在公用网络配置文件中阻止业务系统 Web 端口入站”（可回滚，仅影响公用网络），或手动在防火墙中把相关端口的放行规则限制为专用/域网络；同时尽快安装厂商安全补丁。",
        "Run the fix \"Block inbound ERP web ports on the Public firewall profile\" (reversible, Public profile only), or manually restrict the allow rules to Private/Domain networks; apply vendor patches promptly."
    );
    f.fix = Some("erp_block_public_web".into());
    Ok(vec![f])
}

// ---------------------------------------------------------------------------------------------
// erp_service_account
// ---------------------------------------------------------------------------------------------

fn service_line(p: &ErpProduct, s: &ServiceInfo) -> String {
    format!(
        "{} ({}) — service {} ({}) | account: {} | state: {} | path: {}",
        product_name(p),
        p.key,
        s.name,
        if s.display.trim().is_empty() {
            "-"
        } else {
            s.display.trim()
        },
        if s.account.trim().is_empty() {
            "-"
        } else {
            s.account.trim()
        },
        if s.running() { "running" } else { "stopped" },
        if s.path.trim().is_empty() {
            "-"
        } else {
            s.path.trim()
        }
    )
}

fn service_account(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let services = scm::query_all().unwrap_or_default();
    let mut matched: Vec<(&'static ErpProduct, ServiceInfo)> = Vec::new();
    for s in services {
        if let Some(p) = erp::match_service(&s.name, &s.path) {
            matched.push((p, s));
        }
    }
    if matched.is_empty() {
        let mut f = ctx.ok(t!(
            "未发现用友 / 金蝶业务系统服务",
            "No Yonyou / Kingdee ERP service was found"
        ));
        f.detail = t!(
            "服务列表中没有任何名称或二进制路径命中用友/金蝶产品特征的服务，无法评估服务运行账户。",
            "No service name or binary path matched a Yonyou/Kingdee product fingerprint, so service accounts cannot be assessed."
        );
        f.advice = t!(
            "如果本机以服务方式运行 ERP，请确认服务名或路径包含产品目录名以便识别。",
            "If an ERP runs as a service here, make sure the service name or path contains the product directory name so it can be identified."
        );
        f.evidence = vec![snapshot_line()];
        return Ok(vec![f]);
    }
    let system: Vec<&(&'static ErpProduct, ServiceInfo)> = matched
        .iter()
        .filter(|(_, s)| s.is_system_account())
        .collect();
    if system.is_empty() {
        let mut f = ctx.ok(tf!(
            "检测到 {n} 个业务系统服务，均未以 LocalSystem 运行",
            "{n} business-system service(s) detected; none runs as LocalSystem",
            n = matched.len()
        ));
        f.detail = t!(
            "命中的 ERP 服务使用非 LocalSystem 账户运行，权限相对受限。请继续确认该账户是否属于 Administrators 组。",
            "The matching ERP services run under non-LocalSystem accounts, which is less privileged. Still confirm the accounts are not members of Administrators."
        );
        f.advice = t!(
            "定期复核服务账户权限，仅授予业务目录与数据库所需的最小权限。",
            "Periodically review service account rights and keep only the minimum needed for business directories and databases."
        );
        let mut ev = vec![snapshot_line()];
        ev.extend(matched.iter().take(20).map(|(p, s)| service_line(p, s)));
        f.evidence = ev;
        return Ok(vec![f]);
    }
    let mut f = ctx.review(
        Severity::Medium,
        tf!(
            "{n} 个业务系统服务以 LocalSystem 运行（权限过高，需确认）",
            "{n} business-system service(s) run as LocalSystem (over-privileged, needs review)",
            n = system.len()
        ),
    );
    f.detail = t!(
        "LocalSystem 服务在系统上拥有最高权限；业务系统服务一旦被 Web 漏洞攻破，攻击者可直接获得系统级权限。这是基于服务配置的观测结果，是否需要修改请结合厂商部署要求确认。",
        "A LocalSystem service has the highest privilege on the system; if a web vulnerability compromises the ERP service, the attacker gains SYSTEM-level access. This is an observation of service configuration; confirm against vendor deployment guidance whether it should be changed."
    );
    let mut ev = vec![snapshot_line()];
    ev.extend(system.iter().take(20).map(|(p, s)| service_line(p, s)));
    f.evidence = ev;
    f.advice = t!(
        "参考厂商部署文档，为业务系统服务改用专用低权限账户（并授予必要的目录/数据库权限），修改后重新测试业务功能；不要在未确认兼容性前直接改动生产服务账户。",
        "Following the vendor deployment guide, move the ERP service to a dedicated low-privilege account with only the required directory/database rights, then retest; do not change production service accounts without confirming compatibility."
    );
    Ok(vec![f])
}

// ---------------------------------------------------------------------------------------------
// erp_web_component
// ---------------------------------------------------------------------------------------------

struct WebComponentScan {
    bsh_hits: Vec<String>,
    risky_servlets: Vec<String>,
    files_scanned: usize,
    truncated: bool,
}

fn scan_web_components(roots: &[PathBuf]) -> WebComponentScan {
    let walk = walk_bounded(roots, MAX_WALK_DEPTH, MAX_WALK_FILES);
    let mut bsh_hits: Vec<String> = Vec::new();
    let mut risky_servlets: Vec<String> = Vec::new();
    let mut seen_servlets: HashSet<String> = HashSet::new();
    for f in &walk.files {
        let name = f
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let low = name.to_ascii_lowercase();
        if low.starts_with("bsh-") && low.ends_with(".jar") {
            let hit = format!("BeanShell jar: {}", f.display());
            if !bsh_hits.contains(&hit) {
                bsh_hits.push(hit);
            }
            continue;
        }
        if low == "bshservlet.class" {
            let hit = format!("BeanShell class: {}", f.display());
            if !bsh_hits.contains(&hit) {
                bsh_hits.push(hit);
            }
            continue;
        }
        if low != "web.xml" {
            continue;
        }
        if let Ok(meta) = std::fs::metadata(f) {
            if meta.len() > 1024 * 1024 {
                continue;
            }
        }
        let Ok(bytes) = std::fs::read(f) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        for (i, line) in text.lines().enumerate() {
            let ll = line.to_ascii_lowercase();
            if ll.contains("bsh.servlet.bshservlet") {
                let hit = format!(
                    "web.xml:{}: {} contains bsh.servlet.BshServlet",
                    i + 1,
                    f.display()
                );
                if !bsh_hits.contains(&hit) {
                    bsh_hits.push(hit);
                }
            }
            for s in RISKY_SERVLETS {
                if ll.contains(&s.to_ascii_lowercase()) {
                    let key = format!("{}|{}", f.display(), s);
                    if seen_servlets.insert(key) {
                        risky_servlets.push(format!("{}:{}: servlet {}", f.display(), i + 1, s));
                    }
                }
            }
        }
    }
    WebComponentScan {
        bsh_hits,
        risky_servlets,
        files_scanned: walk.files.len(),
        truncated: walk.truncated,
    }
}

fn web_component(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let sites = iis::sites();
    let roots = erp_scan_roots(&sites);
    if roots.is_empty() {
        let mut f = ctx.ok(t!(
            "未发现业务系统 Web 目录，跳过组件检查",
            "No business-system web root found; component check skipped"
        ));
        f.detail = t!(
            "没有匹配用友/金蝶目录特征的 Web 根目录，无法检查 BshServlet 等遗留组件。",
            "No web root matching a Yonyou/Kingdee directory fingerprint was found, so leftover components such as BshServlet could not be checked."
        );
        f.advice = t!(
            "如果本机部署了 ERP 但未被识别，可确认 IIS 站点物理路径是否位于产品目录下。",
            "If an ERP is deployed here but was not recognised, check whether the IIS physical path is inside the product directory."
        );
        f.evidence = vec![snapshot_line()];
        return Ok(vec![f]);
    }
    let scan = scan_web_components(&roots);
    let mut out: Vec<Finding> = Vec::new();
    if !scan.bsh_hits.is_empty() {
        let mut f = ctx.review(
            Severity::High,
            tf!(
                "业务系统 Web 目录中发现 BeanShell BshServlet 组件（{n} 处）",
                "BeanShell BshServlet component found under business-system web root(s) ({n})",
                n = scan.bsh_hits.len()
            ),
        );
        f.detail = t!(
            "BeanShell 的 bsh.servlet.BshServlet 是能执行 Java 代码的测试 Servlet；用友 NC 等产品的历史暴露案例（CVE-2025-34039）显示，未授权访问该 Servlet 可直接执行任意命令。发现该组件不代表一定存在漏洞，但需立即确认其是否可被未认证访问并对照厂商公告修复。",
            "BeanShell's bsh.servlet.BshServlet is a test servlet that can execute Java code; public exposure cases for Yonyou NC and related products (CVE-2025-34039) showed unauthenticated access can execute arbitrary commands. Its presence is not proof of a vulnerability, but check whether it is reachable without authentication and apply the vendor advisory."
        );
        let mut ev = vec![snapshot_line()];
        ev.extend(scan.bsh_hits.iter().take(20).cloned());
        if scan.truncated {
            ev.push("scan truncated (bounded walk: depth 4 / 2000 files)".into());
        }
        f.evidence = ev;
        f.advice = t!(
            "对照厂商安全公告更新补丁或移除 bsh Servlet 配置；立即限制这些 Web 端口对公网/不可信网络的访问，并在修复前检查访问日志。",
            "Apply the vendor security patch or remove the bsh servlet configuration; restrict these web ports from public/untrusted networks now and review access logs before patching."
        );
        out.push(f);
    }
    if !scan.risky_servlets.is_empty() {
        let mut f = ctx.finding(
            Severity::Info,
            tf!(
                "Web 配置中出现已知高危接口的 Servlet 名称（{n} 个，仅作清单）",
                "Known high-risk servlet names found in web configuration ({n}, inventory only)",
                n = scan.risky_servlets.len()
            ),
        );
        f.detail = t!(
            "这些 Servlet 名称出现在 web.xml 中，代表产品使用了历史上被披露过漏洞的接口（ServiceDispatcherServlet、NCCloudGatewayServlet 等）。它们本身不等于存在漏洞，仅作为升级/补丁核对线索。",
            "These servlet names appear in web.xml and indicate the product uses interfaces that have had published vulnerabilities (ServiceDispatcherServlet, NCCloudGatewayServlet, etc.). Their presence is not a vulnerability by itself; treat it as a lead for patch verification."
        );
        let mut ev = vec![snapshot_line()];
        ev.extend(scan.risky_servlets.iter().take(30).cloned());
        if scan.truncated {
            ev.push("scan truncated (bounded walk: depth 4 / 2000 files)".into());
        }
        f.evidence = ev;
        f.advice = t!(
            "对照官方公告核对这些接口对应的补丁是否已安装；不要仅凭名称判定漏洞，NetSafe 不发送 HTTP 探测。",
            "Check against official advisories whether patches covering these interfaces are installed; do not judge a vulnerability from names alone, and NetSafe sends no HTTP probes."
        );
        out.push(f);
    }
    if out.is_empty() {
        let mut f = ctx.ok(tf!(
            "在 {n} 个业务系统 Web 根目录（{m} 个文件）未发现 BshServlet 或已知高危 Servlet 名称",
            "No BshServlet or known high-risk servlet names found under {n} business-system web root(s) ({m} files)",
            n = roots.len(),
            m = scan.files_scanned
        ));
        f.detail = t!(
            "已按有界深度（≤4 层、≤2000 个文件）检查 web.xml、bsh-*.jar 与 BshServlet.class，未发现相关组件或接口名称。",
            "Checked web.xml, bsh-*.jar and BshServlet.class with a bounded walk (depth ≤ 4, ≤ 2000 files); no related component or interface names were found."
        );
        f.advice = t!(
            "保持补丁更新，并定期复查业务系统 Web 目录。",
            "Keep patches current and re-check the ERP web directory periodically."
        );
        let mut ev = vec![
            snapshot_line(),
            format!(
                "scanned {} root(s), {} file(s){}",
                roots.len(),
                scan.files_scanned,
                if scan.truncated { " (truncated)" } else { "" }
            ),
        ];
        ev.extend(
            roots
                .iter()
                .take(8)
                .map(|r| format!("root: {}", r.display())),
        );
        f.evidence = ev;
        out.push(f);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// erp_plaintext_secret
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct SecretHit {
    key: &'static str,
    masked: String,
}

/// Mask a secret value for evidence output: keep at most the first 2 characters, then `***`.
/// The raw value must never be stored in evidence.
fn mask_secret(value: &str) -> String {
    let keep: String = value.chars().take(2).collect();
    format!("{keep}***")
}

fn is_placeholder(value: &str) -> bool {
    let v = value.trim().trim_matches([';', ',']);
    if v.is_empty() {
        return true;
    }
    let vl = v.to_ascii_lowercase();
    if vl.starts_with('%') && vl.ends_with('%') && vl.len() >= 2 {
        return true;
    }
    if vl.starts_with("$(") && vl.ends_with(')') {
        return true;
    }
    if vl.contains("encrypted") || vl.contains("protected") || vl.contains("dataprotection") {
        return true;
    }
    if v.chars().all(|c| c == '*') {
        return true;
    }
    false
}

fn clean_secret_value(raw: &str) -> &str {
    let s = raw.trim();
    for q in ['"', '\''] {
        if let Some(rest) = s.strip_prefix(q) {
            if let Some(end) = rest.find(q) {
                return rest[..end].trim();
            }
            return rest.trim();
        }
    }
    s.trim_end_matches(['>', '/']).trim()
}

/// Find the first non-placeholder `password=` / `pwd=` / `connectionString=` assignment in a line.
/// Returns the canonical key and the masked value only.
fn secret_hit_line(line: &str) -> Option<SecretHit> {
    let lower = line.to_ascii_lowercase();
    let lb = lower.as_bytes();
    let keys: [(&str, &'static str); 3] = [
        ("password", "password"),
        ("pwd", "pwd"),
        ("connectionstring", "connectionString"),
    ];
    let mut from = 0usize;
    while from < lower.len() {
        let mut best: Option<(usize, usize, &'static str)> = None; // (idx, needle len, canonical)
        for (needle, canonical) in keys {
            if let Some(rel) = lower[from..].find(needle) {
                let idx = from + rel;
                let before_ok =
                    idx == 0 || !(lb[idx - 1].is_ascii_alphanumeric() || lb[idx - 1] == b'_');
                if !before_ok {
                    continue;
                }
                let mut j = idx + needle.len();
                while j < lb.len() && (lb[j] == b' ' || lb[j] == b'\t') {
                    j += 1;
                }
                if j < lb.len() && lb[j] == b'=' && best.map(|(bi, _, _)| idx < bi).unwrap_or(true)
                {
                    best = Some((idx, needle.len(), canonical));
                }
            }
        }
        let (idx, klen, canonical) = best?;
        let mut j = idx + klen;
        while j < lb.len() && (lb[j] == b' ' || lb[j] == b'\t') {
            j += 1;
        }
        // j points at '=' (checked above)
        if j >= lb.len() {
            return None;
        }
        let raw = &line[j + 1..];
        let val = clean_secret_value(raw);
        if !is_placeholder(val) {
            return Some(SecretHit {
                key: canonical,
                masked: mask_secret(val),
            });
        }
        from = idx + klen;
    }
    None
}

struct SecretScanResult {
    evidence: Vec<String>,
    hits: usize,
    files_examined: usize,
    truncated: bool,
}

fn scan_plaintext_secrets(roots: &[PathBuf]) -> SecretScanResult {
    let walk = walk_bounded(roots, MAX_WALK_DEPTH, 4000);
    let mut evidence: Vec<String> = Vec::new();
    let mut hits = 0usize;
    let mut examined = 0usize;
    let mut truncated = walk.truncated;
    for f in &walk.files {
        if examined >= MAX_SECRET_FILES {
            truncated = true;
            break;
        }
        let ext = f
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(ext.as_str(), "config" | "xml" | "properties" | "ini") {
            continue;
        }
        let Ok(meta) = std::fs::metadata(f) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_SECRET_BYTES {
            continue;
        }
        examined += 1;
        let Ok(bytes) = std::fs::read(f) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        for (i, line) in text.lines().enumerate() {
            if let Some(h) = secret_hit_line(line) {
                hits += 1;
                if evidence.len() < 40 {
                    evidence.push(format!("{}:{}: {}={}", f.display(), i + 1, h.key, h.masked));
                }
            }
        }
    }
    SecretScanResult {
        evidence,
        hits,
        files_examined: examined,
        truncated,
    }
}

fn plaintext_secret(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let sites = iis::sites();
    let roots = erp_scan_roots(&sites);
    if roots.is_empty() {
        let mut f = ctx.ok(t!(
            "未发现业务系统目录，跳过配置文件明文口令检查",
            "No business-system directory found; plaintext secret check skipped"
        ));
        f.detail = t!(
            "没有匹配用友/金蝶目录特征的目录，无法检查配置文件中的口令字段。",
            "No directory matching a Yonyou/Kingdee directory fingerprint was found, so config password fields could not be checked."
        );
        f.advice = t!(
            "如果本机部署了 ERP，请确认 IIS 站点物理路径或安装目录名位于产品目录下。",
            "If an ERP is deployed here, check that its IIS physical path or install directory is inside the product directory."
        );
        f.evidence = vec![snapshot_line()];
        return Ok(vec![f]);
    }
    let res = scan_plaintext_secrets(&roots);
    if res.hits == 0 {
        let mut f = ctx.ok(tf!(
            "已检查 {m} 个业务系统配置文件，未发现未加密的明文口令字段",
            "Checked {m} business-system config file(s): no plaintext password field found",
            m = res.files_examined
        ));
        f.detail = t!(
            "在 *.config / *.xml / *.properties / *.ini 中没有找到非占位符的 password= / pwd= / connectionString= 值（占位符与加密标记会跳过）。",
            "No non-placeholder password= / pwd= / connectionString= value was found in *.config / *.xml / *.properties / *.ini (placeholders and encryption markers are skipped)."
        );
        f.advice = t!(
            "继续保持口令加密存储，并限制配置文件的读取权限。",
            "Keep secrets encrypted at rest and restrict read access to configuration files."
        );
        let mut ev = vec![
            snapshot_line(),
            format!(
                "files examined: {} | roots: {}{}",
                res.files_examined,
                roots.len(),
                if res.truncated { " | truncated" } else { "" }
            ),
        ];
        ev.extend(
            roots
                .iter()
                .take(8)
                .map(|r| format!("root: {}", r.display())),
        );
        f.evidence = ev;
        return Ok(vec![f]);
    }
    let mut f = ctx.review(
        Severity::Medium,
        tf!(
            "业务系统配置文件中发现 {n} 处疑似明文口令（证据已脱敏）",
            "{n} possible plaintext secret(s) found in business-system config files (values masked)",
            n = res.hits
        ),
    );
    f.detail = t!(
        "配置文件包含 password= / pwd= / connectionString= 形式的非占位符值（空值、%变量%、$(变量)、含 encrypted/protected/DataProtection 的值与 ***** 已跳过）。普通用户或其他进程若能读取这些配置文件即可拿到数据库/接口口令；证据只保留前 2 个字符并用 *** 代替其余部分。",
        "Config files contain password= / pwd= / connectionString= assignments with non-placeholder values (empty, %VAR%, $(VAR), values containing encrypted/protected/DataProtection and ***** are skipped). Any user or process able to read these files can recover database/interface credentials; evidence keeps at most the first 2 characters and masks the rest with ***."
    );
    let mut ev = vec![snapshot_line()];
    ev.extend(res.evidence);
    if res.hits > 40 {
        ev.push(format!("... (+{} more)", res.hits - 40));
    }
    if res.truncated {
        ev.push("scan truncated (bounded walk / file limits)".into());
    }
    f.evidence = ev;
    f.advice = t!(
        "改用 Windows DPAPI / 厂商支持的加密配置保存凭据，收紧配置文件 ACL 仅允许服务账户与管理员读取，并轮换已可能泄露的数据库/接口口令。",
        "Move credentials to Windows DPAPI or vendor-supported encrypted configuration, restrict config file ACLs to the service account and administrators, and rotate any database/interface passwords that may have leaked."
    );
    Ok(vec![f])
}

// ---------------------------------------------------------------------------------------------
// erp_patch_staleness
// ---------------------------------------------------------------------------------------------

/// Whole days between `modified` and now. Future timestamps and clock skew yield 0.
fn days_since(modified: SystemTime) -> u64 {
    SystemTime::now()
        .duration_since(modified)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

fn fmt_system_time(t: SystemTime) -> String {
    let dt: chrono::DateTime<chrono::Local> = t.into();
    dt.format("%Y-%m-%d %H:%M").to_string()
}

fn newest_file(root: &Path) -> Option<(PathBuf, SystemTime)> {
    let walk = walk_bounded(&[root.to_path_buf()], MAX_WALK_DEPTH, MAX_WALK_FILES);
    let mut best: Option<(PathBuf, SystemTime)> = None;
    for f in walk.files {
        if let Ok(meta) = std::fs::metadata(&f) {
            if let Ok(m) = meta.modified() {
                if best.as_ref().map(|(_, bm)| m > *bm).unwrap_or(true) {
                    best = Some((f, m));
                }
            }
        }
    }
    best
}

fn patch_staleness(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let sites = iis::sites();
    let base = erp_scan_roots(&sites);
    if base.is_empty() {
        let mut f = ctx.ok(t!(
            "未检测到业务系统 Web 目录，无法评估补丁 / 文件更新时间",
            "No business-system web directory detected; patch / file age cannot be assessed"
        ));
        f.detail = t!(
            "没有匹配用友/金蝶目录特征的目录，无法计算最新文件修改时间。",
            "No directory matching a Yonyou/Kingdee directory fingerprint was found, so the newest file modification time could not be computed."
        );
        f.advice = t!(
            "如果本机部署了 ERP，请确认 IIS 站点物理路径或安装目录名位于产品目录下。",
            "If an ERP is deployed here, check that its IIS physical path or install directory is inside the product directory."
        );
        f.evidence = vec![snapshot_line()];
        return Ok(vec![f]);
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for r in &base {
        let k = r.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        if seen.insert(k) {
            roots.push(r.clone());
        }
        for sub in ["bin", "patch", "App_Data"] {
            let p = r.join(sub);
            if p.is_dir() {
                let k = p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
                if seen.insert(k) {
                    roots.push(p);
                }
            }
        }
    }
    let mut stale: Vec<String> = Vec::new();
    let mut fresh: Vec<String> = Vec::new();
    let mut any_file = false;
    for r in &roots {
        if let Some((file, mtime)) = newest_file(r) {
            any_file = true;
            let days = days_since(mtime);
            let line = format!(
                "{} — newest: {} ({}, {} days ago)",
                r.display(),
                file.display(),
                fmt_system_time(mtime),
                days
            );
            if days > STALE_DAYS {
                stale.push(line);
            } else {
                fresh.push(line);
            }
        }
    }
    if !stale.is_empty() {
        let mut f = ctx.review(
            Severity::Medium,
            tf!(
                "业务系统目录超过 {d} 天没有文件更新（{n} 个目录，启发式）",
                "Business-system directories have had no file update for more than {d} days ({n} dirs, heuristic)",
                d = STALE_DAYS,
                n = stale.len()
            ),
        );
        f.detail = t!(
            "最新文件修改时间距今超过 180 天，可能意味着补丁/升级长期未做，也可能只是系统稳定运行、配置与上传文件未变。这是启发式信号，不等同于“存在未修补漏洞”，需对照厂商安全公告与补丁记录确认。",
            "The newest file modification time is more than 180 days old. That may mean patches/upgrades have not been applied for a long time, or simply that the system is stable and config/uploaded files have not changed. This is a heuristic signal, not proof of an unpatched vulnerability; confirm against vendor security advisories and patch records."
        );
        let mut ev = vec![snapshot_line()];
        ev.extend(stale.iter().take(12).cloned());
        f.evidence = ev;
        f.advice = t!(
            "核对该产品版本与官方补丁记录（用友安全中心 security.yonyou.com、金蝶信任中心 trust.kingdee.com），在维护窗口安装适用补丁；不要仅以文件时间作为唯一依据。",
            "Check the product version against official patch records (Yonyou Security Center security.yonyou.com, Kingdee Trust Center trust.kingdee.com) and apply applicable patches in a maintenance window; do not rely on file timestamps alone."
        );
        return Ok(vec![f]);
    }
    if !any_file {
        let mut f = ctx.ok(t!(
            "业务系统目录存在但未找到可读取的文件，无法评估更新时间",
            "Business-system directories exist but no readable files were found; age cannot be assessed"
        ));
        f.detail = t!(
            "目录为空或没有读取权限，未计算最新文件时间。",
            "The directories are empty or unreadable, so the newest file time was not computed."
        );
        f.advice = t!(
            "以管理员身份重新扫描，或核对产品实际安装路径。",
            "Re-run as administrator or confirm the actual product install path."
        );
        f.evidence = vec![snapshot_line()];
        return Ok(vec![f]);
    }
    let mut f = ctx.ok(tf!(
        "业务系统目录最近 {d} 天内仍有文件更新（{n} 个目录）",
        "Business-system directories have file updates within the last {d} days ({n} dirs)",
        d = STALE_DAYS,
        n = fresh.len()
    ));
    f.detail = t!(
        "最新文件修改时间在 180 天以内，说明目录近期有补丁、配置或数据变更；仍需以厂商公告与补丁版本为准。",
        "The newest file modification time is within 180 days, so the directories saw recent patch, config or data changes; still verify against vendor advisories and patch versions."
    );
    f.advice = t!(
        "继续保持补丁更新，并定期核对官方安全公告。",
        "Keep patches current and check official security advisories periodically."
    );
    let mut ev = vec![snapshot_line()];
    ev.extend(fresh.iter().take(12).cloned());
    f.evidence = ev;
    Ok(vec![f])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    // ---------------------------------------------------------------- register

    #[test]
    fn register_produces_exactly_six_fast_checks() {
        let mut v = Vec::new();
        register(&mut v);
        let got: Vec<(&str, u32, bool, Domain)> = v
            .iter()
            .map(|c| (c.id, c.weight, c.slow, c.domain))
            .collect();
        assert_eq!(
            got,
            vec![
                ("erp_inventory", 2, false, Domain::Erp),
                ("erp_public_exposure", 3, false, Domain::Erp),
                ("erp_service_account", 2, false, Domain::Erp),
                ("erp_web_component", 2, false, Domain::Erp),
                ("erp_plaintext_secret", 2, false, Domain::Erp),
                ("erp_patch_staleness", 2, false, Domain::Erp),
            ]
        );
    }

    // ---------------------------------------------------------------- firewall exposure logic

    fn fw_rule(name: &str, proto: i32, ports: &str) -> FwRule {
        FwRule {
            name: name.into(),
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
            profiles: PROFILE_PUBLIC,
            edge_traversal: false,
        }
    }

    fn endpoint(port: u16, ip: &str) -> ErpEndpoint {
        ErpEndpoint {
            port,
            ip: ip.into(),
            proto: "TCP".into(),
            source: "test".into(),
        }
    }

    fn state(enabled: bool, blocked: bool, rules: Vec<FwRule>) -> FwState {
        FwState {
            public_enabled: enabled,
            default_blocked: blocked,
            rules,
        }
    }

    #[test]
    fn ip_reachability() {
        assert!(ip_is_reachable("*"));
        assert!(ip_is_reachable("0.0.0.0"));
        assert!(ip_is_reachable("::"));
        assert!(ip_is_reachable("[::]"));
        assert!(ip_is_reachable(""));
        assert!(ip_is_reachable("192.168.1.5"));
        assert!(!ip_is_reachable("127.0.0.1"));
        assert!(!ip_is_reachable("127.0.0.2"));
        assert!(!ip_is_reachable("::1"));
        assert!(!ip_is_reachable("localhost"));
    }

    #[test]
    fn global_allow_rule_matching() {
        let global = fw_rule("HTTP 443", 6, "443");
        assert!(global_allow_exposes(&global, "TCP", 443));
        assert!(!global_allow_exposes(&global, "TCP", 80));
        assert!(!global_allow_exposes(&global, "UDP", 443));

        // port range
        let range = fw_rule("ERP range", 6, "8000-8100");
        assert!(global_allow_exposes(&range, "TCP", 8080));
        assert!(!global_allow_exposes(&range, "TCP", 8101));

        // wildcard port rule with concrete protocol counts
        let anyport = fw_rule("Any port", 6, "*");
        assert!(global_allow_exposes(&anyport, "TCP", 9999));

        // program-scoped rule does not count
        let mut prog = fw_rule("ERP exe", 6, "443");
        prog.app = r"C:\U8SOFT\U8Web.exe".into();
        assert!(!global_allow_exposes(&prog, "TCP", 443));

        // service-scoped rule does not count
        let mut svc = fw_rule("ERP service", 6, "443");
        svc.service = "K3CloudManager".into();
        assert!(!global_allow_exposes(&svc, "TCP", 443));

        // UWP capability rule (protocol Any + app Any) does not count
        let uwp = fw_rule("Microsoft Store", 256, "*");
        assert!(!global_allow_exposes(&uwp, "TCP", 443));

        // disabled / block / outbound / other profile do not count
        let mut off = fw_rule("off", 6, "443");
        off.enabled = false;
        assert!(!global_allow_exposes(&off, "TCP", 443));
        let mut block = fw_rule("block", 6, "443");
        block.allow = false;
        assert!(!global_allow_exposes(&block, "TCP", 443));
        let mut outbound = fw_rule("out", 6, "443");
        outbound.inbound = false;
        assert!(!global_allow_exposes(&outbound, "TCP", 443));
        let mut private_only = fw_rule("private", 6, "443");
        private_only.profiles = crate::sys::fw::PROFILE_DOMAIN | crate::sys::fw::PROFILE_PRIVATE;
        assert!(!global_allow_exposes(&private_only, "TCP", 443));
    }

    #[test]
    fn exposure_hits_decisions() {
        let eps = vec![endpoint(443, "*"), endpoint(8080, "0.0.0.0")];

        // public profile off -> never flagged (handled by fw_profiles)
        assert!(exposure_hits(&eps, &state(false, true, vec![])).is_empty());

        // default inbound allow -> any reachable endpoint exposed
        let hits = exposure_hits(&eps, &state(true, false, vec![]));
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|h| h.via_default_allow && h.rule.is_none()));

        // default block + no rules -> none
        assert!(exposure_hits(&eps, &state(true, true, vec![])).is_empty());

        // default block + global allow rule for 443 -> only 443 flagged with rule name
        let hits = exposure_hits(
            &eps,
            &state(true, true, vec![fw_rule("Allow HTTPS", 6, "443")]),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].endpoint.port, 443);
        assert_eq!(hits[0].rule.as_deref(), Some("Allow HTTPS"));
        assert!(!hits[0].via_default_allow);

        // program-scoped rule does not expose
        let mut prog = fw_rule("ERP exe", 6, "443");
        prog.app = r"C:\U8SOFT\U8Web.exe".into();
        assert!(exposure_hits(&eps, &state(true, true, vec![prog])).is_empty());
        // service-scoped rule does not expose
        let mut svc = fw_rule("ERP svc", 6, "443");
        svc.service = "K3CloudManager".into();
        assert!(exposure_hits(&eps, &state(true, true, vec![svc])).is_empty());
        // UWP Any/Any does not expose
        assert!(exposure_hits(&eps, &state(true, true, vec![fw_rule("UWP", 256, "*")])).is_empty());

        // explicit global block rule (as created by the fix) suppresses the hit
        let mut blk = fw_rule("NetSafe Block ERP Web Ports Public", 6, "443");
        blk.allow = false;
        let hits = exposure_hits(
            &eps,
            &state(true, true, vec![fw_rule("Allow HTTPS", 6, "443"), blk]),
        );
        assert!(hits.is_empty());

        // loopback-only endpoints are never flagged
        let loopback = vec![endpoint(443, "127.0.0.1"), endpoint(8443, "::1")];
        assert!(exposure_hits(&loopback, &state(true, false, vec![])).is_empty());
    }

    // ---------------------------------------------------------------- secrets

    #[test]
    fn masking_never_reveals_the_value() {
        assert_eq!(mask_secret("SuperSecret123"), "Su***");
        assert_eq!(mask_secret("x"), "x***");
        assert_eq!(mask_secret(""), "***");
        assert_eq!(mask_secret("密码值"), "密码***");
        let masked = mask_secret("hunter2");
        assert!(!masked.contains("hunter"));
        assert!(!masked.contains("nter2"));
    }

    #[test]
    fn secret_line_matching_and_placeholders() {
        let h = secret_hit_line("db.password=SuperSecret123").unwrap();
        assert_eq!(h.key, "password");
        assert_eq!(h.masked, "Su***");

        let h = secret_hit_line("  pwd = abcdef").unwrap();
        assert_eq!(h.key, "pwd");
        assert_eq!(h.masked, "ab***");

        let h = secret_hit_line(
            r#"<add connectionString="Server=db;User Id=sa;Password=Plain123;" />"#,
        )
        .unwrap();
        assert_eq!(h.key, "connectionString");
        assert_eq!(h.masked, "Se***");

        // placeholders / encrypted markers / empty are skipped
        assert!(secret_hit_line("password=").is_none());
        assert!(secret_hit_line("password=\"\"").is_none());
        assert!(secret_hit_line("password=%DB_PASSWORD%").is_none());
        assert!(secret_hit_line("password=$(PASSWORD)").is_none());
        assert!(secret_hit_line("password=ENC(encrypted)").is_none());
        assert!(secret_hit_line("password=DataProtectionProtected").is_none());
        assert!(secret_hit_line("password=*****").is_none());
        // no "=" / unrelated lines
        assert!(secret_hit_line("pwd hint text").is_none());
        assert!(secret_hit_line("username=admin").is_none());
    }

    #[test]
    fn plaintext_scan_masks_values_on_disk() {
        let dir = std::env::temp_dir().join(format!(
            "netsafe-erp-secret-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("config")).unwrap();
        std::fs::write(
            dir.join("config").join("db.config"),
            "Server=db01;\npassword=VerySecretValue9\npswd=ignored\nconnectionString=Server=x;pwd=TopSecret2;\npassword=%ENV_PLACEHOLDER%\n",
        )
        .unwrap();
        std::fs::write(dir.join("notes.txt"), "password=NotConfigExt\n").unwrap();
        let res = scan_plaintext_secrets(std::slice::from_ref(&dir));
        assert_eq!(res.files_examined, 1);
        assert!(res.hits >= 2, "hits: {} {:?}", res.hits, res.evidence);
        let joined = res.evidence.join("\n");
        assert!(joined.contains("db.config:2: password=Ve***"), "{joined}");
        assert!(!joined.contains("VerySecretValue9"), "{joined}");
        assert!(!joined.contains("TopSecret2"), "{joined}");
        assert!(!joined.contains("ENV_PLACEHOLDER"), "{joined}");
        assert!(!joined.contains("NotConfigExt"), "{joined}");
        // evidence lines always carry file:line
        assert!(res.evidence.iter().all(|l| l.contains("db.config:")));
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---------------------------------------------------------------- web components

    #[test]
    fn detects_bsh_and_lists_risky_servlets() {
        let dir = std::env::temp_dir().join(format!(
            "netsafe-erp-web-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("WEB-INF").join("lib")).unwrap();
        std::fs::write(
            dir.join("WEB-INF").join("web.xml"),
            "<web-app>\n  <servlet><servlet-class>bsh.servlet.BshServlet</servlet-class></servlet>\n  <servlet><servlet-class>nc.bs.framework.server.ServiceDispatcherServlet</servlet-class></servlet>\n</web-app>\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("WEB-INF").join("lib").join("bsh-2.0b6.jar"),
            b"jar",
        )
        .unwrap();

        let scan = scan_web_components(std::slice::from_ref(&dir));
        assert!(scan.bsh_hits.iter().any(|h| h.contains("bsh-2.0b6.jar")));
        assert!(scan
            .bsh_hits
            .iter()
            .any(|h| h.contains("web.xml") && h.contains("bsh.servlet.BshServlet")));
        assert!(scan
            .risky_servlets
            .iter()
            .any(|h| h.contains("ServiceDispatcherServlet")));
        assert_eq!(scan.files_scanned, 2);

        // second fixture: only a risky servlet, no bsh
        let dir2 = dir.join("clean");
        std::fs::create_dir_all(&dir2).unwrap();
        std::fs::write(
            dir2.join("web.xml"),
            "<web-app><servlet-class>com.kingdee.NCCloudGatewayServlet</servlet-class></web-app>",
        )
        .unwrap();
        // NOTE: NCCloudGatewayServlet is a valid RISKY_SERVLETS entry; bsh must stay empty here
        let scan2 = scan_web_components(std::slice::from_ref(&dir2));
        assert!(scan2.bsh_hits.is_empty());
        assert!(!scan2.risky_servlets.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    // ---------------------------------------------------------------- staleness

    #[test]
    fn days_since_is_whole_days_and_handles_future() {
        let now = SystemTime::now();
        assert_eq!(days_since(now), 0);
        let old = now - Duration::from_secs(200 * 86_400);
        assert_eq!(days_since(old), 200);
        let future = now + Duration::from_secs(3_600);
        assert_eq!(days_since(future), 0);
        let just_over = now - Duration::from_secs(181 * 86_400);
        assert!(days_since(just_over) > STALE_DAYS);
        let fresh = now - Duration::from_secs(10 * 86_400);
        assert!(days_since(fresh) <= STALE_DAYS);
    }

    #[test]
    fn newest_file_walk_is_bounded_and_works() {
        let dir = std::env::temp_dir().join(format!(
            "netsafe-erp-stale-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("bin").join("app.dll"), b"x").unwrap();
        let newest = newest_file(&dir);
        assert!(newest.is_some());
        let (file, mtime) = newest.unwrap();
        assert!(file.ends_with("app.dll"));
        assert!(days_since(mtime) <= 1);
        std::fs::remove_dir_all(&dir).ok();
    }
}
