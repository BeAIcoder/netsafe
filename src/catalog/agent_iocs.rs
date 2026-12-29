//! IoC reference data for the AI coding agent security domain (NetSafe v0.7.0).
//!
//! Everything here is a point-in-time snapshot (`SNAPSHOT_DATE`). Sources:
//! - Wiz `shai-hulud-2-packages.csv` (fetched 2026-12-29): `npm_iocs.csv` (795 package rows,
//!   1,089 name@version pairs after expanding multi-version cells).
//! - StepSecurity "ChainDrop" npm worm analysis (2026-08-04): dropper/stage-2 sizes, SHA-256
//!   hashes, filenames, temporary artifact names and content signatures.
//! - Invariant Labs MCP tool poisoning (2025) and NVD OpenClaw CVEs (fetched 2026-12-29).
//!
//! Only public facts (names, versions, sizes, hashes, strings) are recorded; no third-party
//! detection rules or code are copied. The list is a snapshot, not a claim of completeness.
use std::cmp::Ordering;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const SNAPSHOT_DATE: &str = "2026-12-29";

/// ChainDrop files whose SHA-256 (and exact byte size) was published by StepSecurity.
pub struct ChainDropHash {
    pub file: &'static str,
    pub size: u64,
    pub sha256: &'static str,
    pub note: &'static str,
}

pub const CHAIN_DROP_SHA256: &[ChainDropHash] = &[
    ChainDropHash {
        file: "setup.mjs",
        size: 29_918,
        sha256: "54dc7ea54a1317cca0e890a2770630cf7fa6c97813e0cb9d2caa93012b350668",
        note: "ChainDrop setup.mjs dropper (stage 1)",
    },
    ChainDropHash {
        file: "setup.mjs",
        size: 11_017,
        sha256: "fd3ca4007b225fdf8de7af4345a19179d5efa8c4bb9205f88cda806e5684b1eb",
        note: "ChainDrop setup.mjs dropper variant (stage 1)",
    },
    ChainDropHash {
        file: "Math_Symbol.js",
        size: 727_680,
        sha256: "9fc2570b7cef51c1b8df116d144d11ff4096357be7d2c4c6367cfc2509cf1bcc",
        note: "ChainDrop second stage (Math_Symbol.js / math_init.js / router_runtime.js)",
    },
];

pub const MATH_SYMBOL_SHA256: &str =
    "9fc2570b7cef51c1b8df116d144d11ff4096357be7d2c4c6367cfc2509cf1bcc";
pub const MATH_SYMBOL_SIZE: u64 = 727_680;
pub const SETUP_MJS_SIZES: &[u64] = &[29_918, 11_017];

/// Does `(file, sha256)` match a published ChainDrop hash?
pub fn chain_drop_hash_match(file: &str, sha256: &str) -> Option<&'static ChainDropHash> {
    let name = file.trim();
    let hash = sha256.trim();
    if hash.is_empty() {
        return None;
    }
    CHAIN_DROP_SHA256
        .iter()
        .find(|h| h.file.eq_ignore_ascii_case(name) && h.sha256.eq_ignore_ascii_case(hash))
}

/// Is `size` one of the published ChainDrop `setup.mjs` sizes?
pub fn chain_drop_is_setup_size(size: u64) -> bool {
    SETUP_MJS_SIZES.contains(&size)
}

/// Known ChainDrop / Shai-Hulud dropped file names (matched by exact name anywhere).
pub const IOC_FILENAMES: &[&str] = &[
    "Math_Symbol.js",
    "math_init.js",
    "router_runtime.js",
    "gh-token-monitor.sh",
];

/// Files that are Confirmed IoCs by exact name when they appear under a project / node_modules.
pub const IOC_CONFIRMED_FILENAMES: &[&str] =
    &["Math_Symbol.js", "math_init.js", "router_runtime.js"];

/// Repo-level persistence files planted by ChainDrop.
pub const IOC_REPO_FILES: &[&str] = &[
    ".claude/setup.mjs",
    ".vscode/setup.mjs",
    ".claude/math_init.js",
];

pub const IOC_TEMP_DIR_PREFIX: &str = "bun-dl-";
pub const IOC_TEMP_LOCK_PREFIXES: &[&str] = &["tmp.dpkg-", "tmp.dpkg_"];

/// Returns a label when `name` is a ChainDrop temporary artifact name (`bun-dl-*` dirs or
/// `tmp.dpkg-*.lock` files).
pub fn is_temp_ioc_name(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with(IOC_TEMP_DIR_PREFIX) {
        return Some("bun-dl-*");
    }
    for p in IOC_TEMP_LOCK_PREFIXES {
        if lower.starts_with(p) && lower.ends_with(".lock") {
            return Some("tmp.dpkg-*.lock");
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Content signatures
// ---------------------------------------------------------------------------------------------

pub const SIG_NPM_CACHE_ROUTER: &str = "npm-cache.com/router";
pub const SIG_ETH_CONTRACT: &str = "0xE1f2395ee43e45A1556EC6438a88c31B83493103";
pub const SIG_MARKER: &str = "thebeautifulmarchoftime";
pub const SIG_OVEN_BUN_RELEASES: &str = "oven-sh/bun/releases";
pub const SIG_TOJSON_SECRETS: &str = "toJSON(secrets)";
pub const SIG_IS_SECRET: &str = "\"isSecret\":true";
pub const SIG_PROC: &str = "/proc/";
pub const SIG_SECRET_PROC_LABEL: &str = "\"isSecret\":true + /proc/";

/// Content signatures that count on their own (in any candidate file).
pub const CONTENT_SIGNATURES: &[&str] = &[
    SIG_NPM_CACHE_ROUTER,
    SIG_ETH_CONTRACT,
    SIG_MARKER,
    SIG_TOJSON_SECRETS,
];

/// Matches ChainDrop content signatures in `text`.
///
/// `setup_mjs` gates `oven-sh/bun/releases` because that URL alone is only meaningful together
/// with `setup.mjs`; `"isSecret":true` only counts together with `/proc/` (runner memory scrape).
pub fn content_sig_hits(text: &str, setup_mjs: bool) -> Vec<&'static str> {
    let mut hits = Vec::new();
    if text.contains(SIG_NPM_CACHE_ROUTER) {
        hits.push(SIG_NPM_CACHE_ROUTER);
    }
    if text.contains(SIG_ETH_CONTRACT) {
        hits.push(SIG_ETH_CONTRACT);
    }
    if text.contains(SIG_MARKER) {
        hits.push(SIG_MARKER);
    }
    if setup_mjs && text.contains(SIG_OVEN_BUN_RELEASES) {
        hits.push(SIG_OVEN_BUN_RELEASES);
    }
    if text.contains(SIG_TOJSON_SECRETS) {
        hits.push(SIG_TOJSON_SECRETS);
    }
    let has_secret = text.contains("\"isSecret\":true") || text.contains("\"isSecret\": true");
    if has_secret && text.contains(SIG_PROC) {
        hits.push(SIG_SECRET_PROC_LABEL);
    }
    hits
}

// ---------------------------------------------------------------------------------------------
// Malicious npm packages: Shai-Hulud 2.0 CSV + ChainDrop carriers
// ---------------------------------------------------------------------------------------------

const NPM_IOCS_CSV: &str = include_str!("npm_iocs.csv");

/// ChainDrop carrier packages (exact name@version; the broad `@cacheable/*` scope is
/// deliberately NOT matched).
pub const CHAIN_DROP_CARRIERS: &[(&str, &str)] = &[
    ("keyv", "6.0.0"),
    ("flat-cache", "6.1.24"),
    ("file-entry-cache", "11.1.6"),
    ("cacheable-request", "13.0.20"),
    ("cacheable", "2.5.1"),
    ("cache-manager", "7.2.10"),
    ("ecto", "5.0.1"),
];

fn clean_version(v: &str) -> &str {
    let mut s = v.trim();
    if let Some(rest) = s.strip_prefix('=') {
        s = rest.trim();
    }
    s
}

fn npm_ioc_set() -> &'static HashSet<(&'static str, &'static str)> {
    static SET: OnceLock<HashSet<(&'static str, &'static str)>> = OnceLock::new();
    SET.get_or_init(|| {
        let mut set = HashSet::new();
        for raw in NPM_IOCS_CSV.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((name, versions)) = line.split_once(',') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            // Wiz cells may hold several versions: `0.0.7 || = 0.0.8` (and occasionally more).
            for part in versions.split("||") {
                let v = clean_version(part);
                if !v.is_empty() {
                    set.insert((name, v));
                }
            }
        }
        for (name, version) in CHAIN_DROP_CARRIERS {
            set.insert((*name, *version));
        }
        set
    })
}

/// Exact (case-sensitive name, exact version) lookup against the malicious npm list.
pub fn npm_ioc_match(name: &str, version: &str) -> bool {
    let name = name.trim();
    let version = clean_version(version);
    if name.is_empty() || version.is_empty() {
        return false;
    }
    npm_ioc_set().contains(&(name, version))
}

/// Number of malicious `name@version` entries loaded (CSV expanded + ChainDrop carriers).
pub fn npm_ioc_count() -> usize {
    npm_ioc_set().len()
}

// ---------------------------------------------------------------------------------------------
// AI coding agent products
// ---------------------------------------------------------------------------------------------

/// An AI coding agent / editor product used for inventory and classification.
pub struct AgentProduct {
    pub name: &'static str,
    /// Config directories/files relative to `%USERPROFILE%` (some entries may contain `%VAR%`
    /// and be absolute once expanded).
    pub config_dirs: &'static [&'static str],
    /// Executable names (bare name = looked up on PATH; otherwise a path with env vars).
    pub exes: &'static [&'static str],
    /// Process names (lower-case, with or without `.exe`).
    pub proc_names: &'static [&'static str],
    /// Lower-case fragments matched against registry DisplayName / Publisher and VS Code
    /// extension folder names.
    pub uninstall_fragments: &'static [&'static str],
}

pub const AGENT_PRODUCTS: &[AgentProduct] = &[
    AgentProduct {
        name: "Claude Code",
        config_dirs: &[".claude"],
        exes: &["claude.exe", "claude.cmd"],
        proc_names: &["claude.exe", "claude"],
        uninstall_fragments: &[
            "Claude Code",
            "Anthropic Claude",
            "claude-code",
            "claude-dev",
        ],
    },
    AgentProduct {
        name: "OpenAI Codex CLI",
        config_dirs: &[".codex"],
        exes: &["codex.exe", "codex.cmd"],
        proc_names: &["codex.exe", "codex"],
        uninstall_fragments: &["Codex CLI", "OpenAI Codex"],
    },
    AgentProduct {
        name: "Cursor",
        config_dirs: &[".cursor"],
        exes: &["%LOCALAPPDATA%\\Programs\\cursor\\Cursor.exe", "cursor.exe"],
        proc_names: &["cursor.exe", "cursor"],
        uninstall_fragments: &["Cursor"],
    },
    AgentProduct {
        name: "Visual Studio Code",
        config_dirs: &["%APPDATA%\\Code", ".vscode"],
        exes: &[
            "%LOCALAPPDATA%\\Programs\\Microsoft VS Code\\Code.exe",
            "code.exe",
        ],
        proc_names: &["code.exe", "code"],
        uninstall_fragments: &["Microsoft Visual Studio Code", "Visual Studio Code"],
    },
    AgentProduct {
        name: "Windsurf",
        config_dirs: &[".windsurf", "%APPDATA%\\Windsurf"],
        exes: &[
            "%LOCALAPPDATA%\\Programs\\Windsurf\\Windsurf.exe",
            "windsurf.exe",
        ],
        proc_names: &["windsurf.exe", "windsurf"],
        uninstall_fragments: &["Windsurf", "Codeium Windsurf"],
    },
    AgentProduct {
        name: "OpenClaw",
        config_dirs: &[".openclaw"],
        exes: &["openclaw.exe", "openclaw.cmd", "openclaw"],
        proc_names: &["openclaw.exe", "openclaw"],
        uninstall_fragments: &["OpenClaw", "Clawdbot", "Moltbot"],
    },
    AgentProduct {
        name: "Qoder",
        config_dirs: &[".qoder", "%APPDATA%\\Qoder"],
        exes: &["%LOCALAPPDATA%\\Programs\\Qoder\\Qoder.exe", "qoder.exe"],
        proc_names: &["qoder.exe", "qoder"],
        uninstall_fragments: &["Qoder"],
    },
    AgentProduct {
        name: "Trae",
        config_dirs: &[".trae", "%APPDATA%\\Trae"],
        exes: &["%LOCALAPPDATA%\\Programs\\Trae\\Trae.exe", "trae.exe"],
        proc_names: &["trae.exe", "trae"],
        uninstall_fragments: &["Trae"],
    },
    AgentProduct {
        name: "Gemini CLI",
        config_dirs: &[".gemini"],
        exes: &["gemini.exe", "gemini.cmd"],
        proc_names: &["gemini.exe", "gemini"],
        uninstall_fragments: &["Gemini CLI"],
    },
    AgentProduct {
        name: "Aider",
        config_dirs: &[".aider", ".aider.conf.yml"],
        exes: &["aider.exe"],
        proc_names: &["aider.exe", "aider"],
        uninstall_fragments: &["Aider"],
    },
    AgentProduct {
        name: "GitHub Copilot",
        config_dirs: &[],
        exes: &[],
        proc_names: &[],
        uninstall_fragments: &["GitHub Copilot", "copilot"],
    },
    AgentProduct {
        name: "Roo Code",
        config_dirs: &[".roo"],
        exes: &[],
        proc_names: &[],
        uninstall_fragments: &["Roo Code", "roo-cline", "roo"],
    },
    AgentProduct {
        name: "Cline",
        config_dirs: &[".cline"],
        exes: &[],
        proc_names: &[],
        uninstall_fragments: &["Cline", "cline"],
    },
];

/// Resolves a product config path spec (`~`, `%VAR%`, absolute or relative to `home`).
pub fn resolve_user_path(home: &Path, spec: &str) -> PathBuf {
    let s = spec.trim();
    if s.is_empty() {
        return home.to_path_buf();
    }
    if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
        return home.join(rest.replace('/', "\\"));
    }
    let expanded = crate::sys::sysinfo::expand_env(s).replace('/', "\\");
    let bytes = expanded.as_bytes();
    let absolute = (bytes.len() >= 2 && bytes[1] == b':')
        || expanded.starts_with("\\\\")
        || expanded.starts_with('\\');
    if absolute {
        PathBuf::from(expanded)
    } else {
        home.join(expanded)
    }
}

// ---------------------------------------------------------------------------------------------
// OpenClaw CVEs
// ---------------------------------------------------------------------------------------------

pub const OPENCLAW_MIN_SAFE: &str = "2026.2.23";

pub struct OpenClawCve {
    pub id: &'static str,
    /// First OpenClaw version that fixes this CVE.
    pub fixed: &'static str,
    pub cvss: &'static str,
    pub summary_zh: &'static str,
    pub summary_en: &'static str,
}

pub const OPENCLAW_CVES: &[OpenClawCve] = &[
    OpenClawCve {
        id: "CVE-2026-25253",
        fixed: "2026.1.29",
        cvss: "8.8",
        summary_zh: "从 query string 取 gatewayUrl 并自动建立 WebSocket、发送 token",
        summary_en: "gatewayUrl taken from the query string auto-connects and sends the token",
    },
    OpenClawCve {
        id: "CVE-2026-24763",
        fixed: "2026.1.29",
        cvss: "8.8",
        summary_zh: "Docker sandbox 命令注入",
        summary_en: "Docker sandbox command injection",
    },
    OpenClawCve {
        id: "CVE-2026-25157",
        fixed: "2026.1.29",
        cvss: "7.7",
        summary_zh: "sshNodeCommand 的 Project Root Path 命令注入",
        summary_en: "command injection in sshNodeCommand Project Root Path",
    },
    OpenClawCve {
        id: "CVE-2026-25593",
        fixed: "2026.1.20",
        cvss: "8.4",
        summary_zh: "未认证本地客户端可经 Gateway WebSocket API 写入不安全 cliPath",
        summary_en: "unauthenticated local client can set an unsafe cliPath via Gateway WebSocket API",
    },
    OpenClawCve {
        id: "CVE-2026-27002",
        fixed: "2026.2.15",
        cvss: "9.8",
        summary_zh: "Docker tool sandbox 配置注入（bind mounts / host 等危险选项）",
        summary_en: "Docker tool sandbox config injection (bind mounts, host and other dangerous options)",
    },
    OpenClawCve {
        id: "CVE-2026-28363",
        fixed: "2026.2.23",
        cvss: "9.9",
        summary_zh: "tools.exec.safeBins 对 sort 的校验可被长选项缩写绕过，导致免审批执行",
        summary_en: "tools.exec.safeBins sort check bypassed via GNU long-option abbreviations (approval-free exec)",
    },
];

/// Numeric version comparison (`2026.1.9` < `2026.1.20` < `2026.2.23`).
pub fn version_lt(a: &str, b: &str) -> bool {
    crate::catalog::software::cmp_versions(a, b) == Ordering::Less
}

pub fn openclaw_is_vulnerable(version: &str) -> bool {
    let v = version.trim();
    !v.is_empty() && version_lt(v, OPENCLAW_MIN_SAFE)
}

/// CVEs whose fixed version is newer than `version`.
pub fn openclaw_vulns_for(version: &str) -> Vec<&'static OpenClawCve> {
    let v = version.trim();
    if v.is_empty() {
        return Vec::new();
    }
    OPENCLAW_CVES
        .iter()
        .filter(|c| version_lt(v, c.fixed))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_date_and_source_table() {
        assert_eq!(SNAPSHOT_DATE, "2026-12-29");
        assert_eq!(CHAIN_DROP_SHA256.len(), 3);
        assert_eq!(MATH_SYMBOL_SIZE, 727_680);
        assert_eq!(IOC_FILENAMES.len(), 4);
        assert_eq!(IOC_REPO_FILES.len(), 3);
    }

    #[test]
    fn npm_iocs_load_and_match() {
        assert!(
            npm_ioc_count() >= 795,
            "expected at least 795 malicious npm entries, got {}",
            npm_ioc_count()
        );
        // ChainDrop carrier
        assert!(npm_ioc_match("keyv", "6.0.0"));
        assert!(!npm_ioc_match("keyv", "6.0.1"));
        assert!(npm_ioc_match("flat-cache", "6.1.24"));
        assert!(npm_ioc_match("ecto", "5.0.1"));
        // Shai-Hulud 2.0 CSV row (single version)
        assert!(npm_ioc_match("02-echo", "0.0.7"));
        // case-sensitive names
        assert!(!npm_ioc_match("02-ECHO", "0.0.7"));
        assert!(!npm_ioc_match("Keyv", "6.0.0"));
        // multi-version CSV cell `0.0.7 || = 0.0.8`
        assert!(npm_ioc_match("@alexcolls/nuxt-socket.io", "0.0.7"));
        assert!(npm_ioc_match("@alexcolls/nuxt-socket.io", "0.0.8"));
        assert!(!npm_ioc_match("@alexcolls/nuxt-socket.io", "9.9.9"));
        // scoped package from the CSV
        assert!(npm_ioc_match("@accordproject/concerto-analysis", "3.24.1"));
        assert!(!npm_ioc_match("definitely-not-a-package", "1.0.0"));
        // broad @cacheable/* is not blindly matched
        assert!(!npm_ioc_match("@cacheable/memory", "1.0.0"));
        assert!(npm_ioc_match("cacheable", "2.5.1"));
    }

    #[test]
    fn chain_drop_hashes_and_sizes() {
        let h = chain_drop_hash_match("setup.mjs", MATH_SYMBOL_SHA256);
        assert!(h.is_none(), "hash belongs to Math_Symbol.js, not setup.mjs");
        let m = chain_drop_hash_match("Math_Symbol.js", MATH_SYMBOL_SHA256).expect("hash");
        assert_eq!(m.size, 727_680);
        let s = chain_drop_hash_match(
            "SETUP.MJS",
            "54dc7ea54a1317cca0e890a2770630cf7fa6c97813e0cb9d2caa93012b350668",
        )
        .expect("case-insensitive file");
        assert_eq!(s.size, 29_918);
        assert!(chain_drop_is_setup_size(29_918));
        assert!(chain_drop_is_setup_size(11_017));
        assert!(!chain_drop_is_setup_size(727_680));
        assert!(chain_drop_hash_match("setup.mjs", "deadbeef").is_none());
    }

    #[test]
    fn temp_artifact_names() {
        assert_eq!(is_temp_ioc_name("bun-dl-abc123"), Some("bun-dl-*"));
        assert_eq!(
            is_temp_ioc_name("tmp.dpkg-1234.lock"),
            Some("tmp.dpkg-*.lock")
        );
        assert_eq!(
            is_temp_ioc_name("tmp.dpkg_99.lock"),
            Some("tmp.dpkg-*.lock")
        );
        assert!(is_temp_ioc_name("tmp.dpkg-1234.tmp").is_none());
        assert!(is_temp_ioc_name("bun-download").is_none());
        assert!(is_temp_ioc_name("normal.tmp").is_none());
    }

    #[test]
    fn content_signatures_are_context_aware() {
        assert!(
            content_sig_hits("fetch('https://npm-cache.com/router')", false)
                .contains(&SIG_NPM_CACHE_ROUTER)
        );
        assert!(
            content_sig_hits("to=0xE1f2395ee43e45A1556EC6438a88c31B83493103", false)
                .contains(&SIG_ETH_CONTRACT)
        );
        assert!(content_sig_hits("// thebeautifulmarchoftime", false).contains(&SIG_MARKER));
        // oven-sh/bun/releases only with setup.mjs
        assert!(
            content_sig_hits("https://github.com/oven-sh/bun/releases/download", false).is_empty()
        );
        assert!(
            content_sig_hits("https://github.com/oven-sh/bun/releases/download", true)
                .contains(&SIG_OVEN_BUN_RELEASES)
        );
        // toJSON(secrets)
        assert!(
            content_sig_hits("run: ${{ toJSON(secrets) }}", false).contains(&SIG_TOJSON_SECRETS)
        );
        // isSecret only with /proc/
        assert!(content_sig_hits("\"isSecret\":true", false).is_empty());
        assert!(content_sig_hits("\"isSecret\":true", true).is_empty());
        assert!(content_sig_hits("\"isSecret\":true /proc/123/mem", false)
            .contains(&SIG_SECRET_PROC_LABEL));
    }

    #[test]
    fn resolves_config_paths() {
        let home = Path::new(r"C:\Users\bob");
        assert_eq!(
            resolve_user_path(home, ".claude"),
            PathBuf::from(r"C:\Users\bob\.claude")
        );
        assert_eq!(
            resolve_user_path(home, "~/.openclaw"),
            PathBuf::from(r"C:\Users\bob\.openclaw")
        );
        assert_eq!(
            resolve_user_path(home, r"D:\work\repo"),
            PathBuf::from(r"D:\work\repo")
        );
    }

    #[test]
    fn agent_products_cover_expected_tools() {
        let names: Vec<&str> = AGENT_PRODUCTS.iter().map(|p| p.name).collect();
        for want in [
            "Claude Code",
            "OpenAI Codex CLI",
            "Cursor",
            "Visual Studio Code",
            "Windsurf",
            "OpenClaw",
            "Qoder",
            "Trae",
            "Gemini CLI",
            "Aider",
            "Cline",
            "Roo Code",
        ] {
            assert!(names.contains(&want), "missing product {want}");
        }
        let claude = AGENT_PRODUCTS
            .iter()
            .find(|p| p.name == "Claude Code")
            .unwrap();
        assert!(claude.config_dirs.contains(&".claude"));
        assert!(claude.proc_names.contains(&"claude"));
    }

    #[test]
    fn openclaw_versions_and_cves() {
        assert!(openclaw_is_vulnerable("2026.1.10"));
        assert!(openclaw_is_vulnerable("2026.1.29"));
        assert!(openclaw_is_vulnerable("2026.2.15"));
        assert!(!openclaw_is_vulnerable("2026.2.23"));
        assert!(!openclaw_is_vulnerable("2026.2.24"));
        assert!(!openclaw_is_vulnerable(""));
        assert_eq!(openclaw_vulns_for("2026.1.10").len(), 6);
        let at_129: Vec<&str> = openclaw_vulns_for("2026.1.29")
            .iter()
            .map(|c| c.id)
            .collect();
        assert_eq!(at_129, vec!["CVE-2026-27002", "CVE-2026-28363"]);
        assert!(openclaw_vulns_for("2026.2.23").is_empty());
        assert!(version_lt("2026.1.9", "2026.1.20"));
    }
}
