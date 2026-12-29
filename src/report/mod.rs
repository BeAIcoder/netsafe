//! Report files: `report.json` (complete data, machine readable) and `report.html`
//! (self-contained graphical report, no external resources).

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

use crate::model::ScanReport;

pub mod html;

pub const JSON_NAME: &str = "report.json";
pub const HTML_NAME: &str = "report.html";

/// Writes `report.json` (UTF-8, indented).
pub fn write_json(dir: &Path, report: &ScanReport) -> Result<PathBuf> {
    let path = dir.join(JSON_NAME);
    let text = serde_json::to_string_pretty(report).context("serialise report")?;
    std::fs::write(&path, text.as_bytes()).with_context(|| format!("write {}", path.display()))?;
    Ok(path)
}

pub fn read_json(path: &Path) -> Result<ScanReport> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))
}

/// Writes `report.html` next to the JSON.
pub fn write_html(dir: &Path, report: &ScanReport) -> Result<PathBuf> {
    let path = dir.join(HTML_NAME);
    let html = html::render(report);
    std::fs::write(&path, html.as_bytes()).with_context(|| format!("write {}", path.display()))?;
    Ok(path)
}

/// Writes every report file and returns their paths.
pub fn write_all(dir: &Path, report: &ScanReport) -> Result<Vec<PathBuf>> {
    let mut out = vec![write_json(dir, report)?];
    match write_html(dir, report) {
        Ok(p) => out.push(p),
        Err(e) => tracing::warn!("html report failed: {e:#}"),
    }
    Ok(out)
}

pub const REDACTED_JSON_NAME: &str = "report.redacted.json";
pub const REDACTED_HTML_NAME: &str = "report.redacted.html";

/// Writes a redacted copy next to the originals without touching the original report:
/// `report.redacted.json` and `report.redacted.html`.
pub fn write_redacted(dir: &Path, report: &ScanReport) -> Result<Vec<PathBuf>> {
    let red = redact(report);
    let json_path = dir.join(REDACTED_JSON_NAME);
    let text = serde_json::to_string_pretty(&red).context("serialise redacted report")?;
    std::fs::write(&json_path, text.as_bytes())
        .with_context(|| format!("write {}", json_path.display()))?;
    let html_path = dir.join(REDACTED_HTML_NAME);
    let html = html::render(&red);
    std::fs::write(&html_path, html.as_bytes())
        .with_context(|| format!("write {}", html_path.display()))?;
    Ok(vec![json_path, html_path])
}

/// Replaces machine name, user name (in `\Users\<name>` paths and as a standalone token unless it
/// is a generic built-in name) and IPv4 addresses in every free-text field. `meta.computer` and
/// `meta.user` become `<HOST>` / `<USER>`. Useful before sharing a report.
pub fn redact(report: &ScanReport) -> ScanReport {
    let mut r = report.clone();
    let host = r.meta.computer.trim().to_string();
    let user = r.meta.user.trim().to_string();
    let user_generic = matches!(
        user.to_ascii_lowercase().as_str(),
        "" | "administrator" | "admin" | "user" | "guest" | "system" | "defaultuser0"
    );
    r.meta.computer = "<HOST>".into();
    r.meta.user = "<USER>".into();
    let fix = |s: &mut String| {
        let mut t = s.clone();
        if host.len() >= 2 {
            t = replace_ci(&t, &host, "<HOST>");
        }
        if user.len() >= 2 {
            t = replace_ci(&t, &format!(r"\Users\{user}"), r"\Users\<USER>");
        }
        if !user_generic && user.len() >= 3 {
            t = replace_ci(&t, &user, "<USER>");
        }
        *s = redact_ips(&t);
    };
    for res in &mut r.results {
        if let Some(e) = &mut res.error {
            fix(e);
        }
        for f in &mut res.findings {
            fix(&mut f.title);
            fix(&mut f.detail);
            fix(&mut f.advice);
            for e in &mut f.evidence {
                fix(e);
            }
            for m in &mut f.manual {
                fix(m);
            }
        }
    }
    r
}

fn replace_ci(hay: &str, needle: &str, repl: &str) -> String {
    if needle.is_empty() {
        return hay.to_string();
    }
    let lower_hay = hay.to_lowercase();
    let lower_needle = needle.to_lowercase();
    if lower_hay.len() != hay.len() || lower_needle.len() != needle.len() {
        // Unicode case mapping changed byte lengths; a case-sensitive replace is still safe.
        return hay.replace(needle, repl);
    }
    let hay_b = hay.as_bytes();
    let low_b = lower_hay.as_bytes();
    let needle_b = lower_needle.as_bytes();
    let mut out = String::with_capacity(hay.len());
    let mut i = 0;
    while i < hay_b.len() {
        if i + needle_b.len() <= hay_b.len() && low_b[i..i + needle_b.len()] == *needle_b {
            out.push_str(repl);
            i += needle_b.len();
        } else {
            let ch = hay[i..].chars().next().unwrap_or('\u{fffd}');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn ipv4_at(b: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    for part in 0..4 {
        let s = i;
        while i < b.len() && b[i].is_ascii_digit() && i - s < 3 {
            i += 1;
        }
        if i == s {
            return None;
        }
        let n: u32 = std::str::from_utf8(&b[s..i]).ok()?.parse().ok()?;
        if n > 255 {
            return None;
        }
        if part < 3 {
            if i >= b.len() || b[i] != b'.' {
                return None;
            }
            i += 1;
        }
    }
    if i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
        return None;
    }
    Some(i)
}

/// Replaces dotted IPv4 addresses with `<IP>`.
fn redact_ips(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            if let Some(end) = ipv4_at(b, i) {
                out.push_str("<IP>");
                i = end;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CheckResult, Domain, Finding, Meta, Severity, Tier};

    fn sample() -> ScanReport {
        ScanReport {
            meta: Meta {
                run_id: "scan-1".into(),
                tool_version: "0.6.0".into(),
                started: String::new(),
                finished: String::new(),
                elapsed_ms: 0,
                computer: "DESKTOP-ABC123".into(),
                user: "alice".into(),
                elevated: true,
                os: "Windows 11 Pro".into(),
                os_display_version: "25H2".into(),
                os_build: "26200.1".into(),
                install_date: String::new(),
                last_boot: String::new(),
                ui_language: "zh".into(),
                lookback_days: 14,
                canceled: false,
                schema_version: 0,
                score_version: 0,
                score: 0,
                score_confirmed: 0,
                review_count: 0,
            },
            results: vec![CheckResult {
                id: "c".into(),
                domain: Domain::Processes,
                title: "t".into(),
                weight: 1,
                findings: vec![Finding {
                    id: "c#0".into(),
                    check_id: "c".into(),
                    domain: Domain::Processes,
                    severity: Severity::High,
                    tier: Tier::Confirmed,
                    title: "DESKTOP-ABC123 has a connection to 192.168.1.20".into(),
                    detail: r"alice ran C:\Users\alice\tool.exe from \\DESKTOP-ABC123".into(),
                    evidence: vec![
                        "remote 10.0.0.5:445 (local 192.168.1.20:50000)".into(),
                        "version 10.0.26200.1 stays".into(),
                    ],
                    advice: "ask alice".into(),
                    fix: None,
                    manual: vec!["Open C:\\Users\\alice\\Desktop".into()],
                }],
                elapsed_ms: 0,
                error: None,
            }],
        }
    }

    #[test]
    fn redacts_host_user_and_ipv4() {
        let r = redact(&sample());
        assert_eq!(r.meta.computer, "<HOST>");
        assert_eq!(r.meta.user, "<USER>");
        let f = &r.results[0].findings[0];
        assert!(!f.title.contains("DESKTOP-ABC123") && f.title.contains("<HOST>"));
        assert!(f.title.contains("<IP>") && !f.title.contains("192.168.1.20"));
        assert!(!f.detail.contains("alice") && f.detail.contains(r"\Users\<USER>"));
        assert!(!f.evidence[0].contains("10.0.0.5") && f.evidence[0].contains("<IP>"));
        // the OS build "10.0.26200" has only three groups and must not be redacted as an IP
        assert!(f.evidence[1].contains("10.0.26200.1"));
        assert_eq!(f.advice, "ask <USER>");
        assert!(!f.manual[0].contains("alice"));
    }

    #[test]
    fn redaction_keeps_generic_administrator_word() {
        let mut r = sample();
        r.meta.user = "Administrator".into();
        r.results[0].findings[0].detail =
            "内置 Administrator 账户；C:\\Users\\Administrator\\x".into();
        let out = redact(&r);
        let d = &out.results[0].findings[0].detail;
        assert!(d.contains("内置 Administrator 账户"), "{d}");
        assert!(d.contains(r"C:\Users\<USER>\x"), "{d}");
    }
}
