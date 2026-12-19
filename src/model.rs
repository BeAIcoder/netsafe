//! The data model shared by the scan engine, the fix engine, the reports and the UI.
use serde::{Deserialize, Serialize};

use crate::t;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Domain {
    Defender,
    Patches,
    Firewall,
    Ports,
    Smb,
    Remote,
    Accounts,
    Persistence,
    Processes,
    Events,
    Audit,
    SystemSecurity,
    Software,
}

impl Domain {
    pub const ALL: [Domain; 13] = [
        Domain::Defender,
        Domain::Patches,
        Domain::Firewall,
        Domain::Ports,
        Domain::Smb,
        Domain::Remote,
        Domain::Accounts,
        Domain::Persistence,
        Domain::Processes,
        Domain::Events,
        Domain::Audit,
        Domain::SystemSecurity,
        Domain::Software,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Domain::Defender => "defender",
            Domain::Patches => "patches",
            Domain::Firewall => "firewall",
            Domain::Ports => "ports",
            Domain::Smb => "smb",
            Domain::Remote => "remote",
            Domain::Accounts => "accounts",
            Domain::Persistence => "persistence",
            Domain::Processes => "processes",
            Domain::Events => "events",
            Domain::Audit => "audit",
            Domain::SystemSecurity => "system",
            Domain::Software => "software",
        }
    }

    pub fn name(self) -> String {
        match self {
            Domain::Defender => t!("杀毒与防护", "Antivirus & protection"),
            Domain::Patches => t!("系统补丁与更新", "Patches & updates"),
            Domain::Firewall => t!("防火墙", "Firewall"),
            Domain::Ports => t!("端口与协议防护", "Ports & protocol protection"),
            Domain::Smb => t!("SMB 与局域网共享", "SMB & LAN shares"),
            Domain::Remote => t!("远程访问", "Remote access"),
            Domain::Accounts => t!("账户与安全策略", "Accounts & policy"),
            Domain::Persistence => t!("自启动与驻留排查", "Autostart & persistence"),
            Domain::Processes => t!("进程与网络连接", "Processes & network"),
            Domain::Events => t!("安全事件", "Security events"),
            Domain::Audit => t!("审计与日志", "Auditing & logs"),
            Domain::SystemSecurity => t!("系统安全特性", "System security features"),
            Domain::Software => t!("应用软件与浏览器", "Software & browsers"),
        }
    }
}

/// Ordered from most to least severe; `Ok` / `Skipped` / `Error` are not issues.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
    Ok,
    Skipped,
    Error,
}

impl Severity {
    pub fn is_issue(self) -> bool {
        matches!(self, Severity::Critical | Severity::High | Severity::Medium | Severity::Low | Severity::Info)
    }

    /// Points subtracted from the 100-point score.
    pub fn penalty(self) -> i32 {
        match self {
            Severity::Critical => 15,
            Severity::High => 8,
            Severity::Medium => 3,
            Severity::Low => 1,
            Severity::Info | Severity::Ok | Severity::Skipped | Severity::Error => 0,
        }
    }

    pub fn name(self) -> String {
        match self {
            Severity::Critical => t!("严重", "Critical"),
            Severity::High => t!("高危", "High"),
            Severity::Medium => t!("中危", "Medium"),
            Severity::Low => t!("低危", "Low"),
            Severity::Info => t!("提示", "Info"),
            Severity::Ok => t!("通过", "OK"),
            Severity::Skipped => t!("跳过", "Skipped"),
            Severity::Error => t!("出错", "Error"),
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
            Severity::Ok => "ok",
            Severity::Skipped => "skipped",
            Severity::Error => "error",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub check_id: String,
    pub domain: Domain,
    pub severity: Severity,
    pub title: String,
    /// Why it matters / what was found, in plain words.
    pub detail: String,
    /// Raw evidence lines (actual values, names, paths).
    pub evidence: Vec<String>,
    /// What to do when there is no automatic fix, or in addition to it.
    pub advice: String,
    /// Id of the fix that resolves this finding, if any.
    pub fix: Option<String>,
    /// Steps that must be done by hand (router, passwords, BIOS ...).
    pub manual: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub domain: Domain,
    pub title: String,
    pub weight: u32,
    pub findings: Vec<Finding>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}

impl CheckResult {
    /// The worst severity among the findings of this check.
    pub fn worst(&self) -> Severity {
        if self.error.is_some() {
            return Severity::Error;
        }
        self.findings.iter().map(|f| f.severity).min().unwrap_or(Severity::Skipped)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Meta {
    pub run_id: String,
    pub tool_version: String,
    pub started: String,
    pub finished: String,
    pub elapsed_ms: u64,
    pub computer: String,
    pub user: String,
    pub elevated: bool,
    pub os: String,
    pub os_display_version: String,
    pub os_build: String,
    pub install_date: String,
    pub last_boot: String,
    pub ui_language: String,
    pub lookback_days: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanReport {
    pub meta: Meta,
    pub results: Vec<CheckResult>,
}

impl ScanReport {
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.results.iter().flat_map(|r| r.findings.iter())
    }

    pub fn count(&self, sev: Severity) -> usize {
        self.findings().filter(|f| f.severity == sev).count()
    }

    /// Score from 0 to 100. Every domain starts at 100 and loses points per severity level that
    /// is present in it (critical -25, high -12, medium -5, low -1), so a dozen similar findings
    /// in one domain do not collapse the score. The total is the mean of the twelve domains.
    pub fn score(&self) -> i32 {
        let mut total = 0i32;
        for d in Domain::ALL {
            let mut crit = false;
            let mut high = false;
            let mut med = false;
            let mut low = false;
            for f in self.findings().filter(|f| f.domain == d) {
                match f.severity {
                    Severity::Critical => crit = true,
                    Severity::High => high = true,
                    Severity::Medium => med = true,
                    Severity::Low => low = true,
                    _ => {}
                }
            }
            let mut pen = 0;
            if crit {
                pen += 25;
            }
            if high {
                pen += 12;
            }
            if med {
                pen += 5;
            }
            if low {
                pen += 1;
            }
            total += (100 - pen).max(0);
        }
        (total as f32 / Domain::ALL.len() as f32).round() as i32
    }

    pub fn issue_count(&self) -> usize {
        self.findings().filter(|f| f.severity.is_issue() && f.severity != Severity::Info).count()
    }

    /// Issues sorted by severity, then by domain order.
    pub fn sorted_findings(&self) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = self.findings().filter(|f| f.severity.is_issue()).collect();
        v.sort_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.domain.cmp(&b.domain)));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(sevs: &[Severity]) -> ScanReport {
        let results = sevs
            .iter()
            .map(|s| CheckResult {
                id: "c".into(),
                domain: Domain::Accounts,
                title: String::new(),
                weight: 1,
                findings: vec![Finding {
                    id: "c#0".into(),
                    check_id: "c".into(),
                    domain: Domain::Accounts,
                    severity: *s,
                    title: String::new(),
                    detail: String::new(),
                    evidence: vec![],
                    advice: String::new(),
                    fix: None,
                    manual: vec![],
                }],
                elapsed_ms: 0,
                error: None,
            })
            .collect();
        ScanReport {
            meta: Meta {
                run_id: String::new(),
                tool_version: String::new(),
                started: String::new(),
                finished: String::new(),
                elapsed_ms: 0,
                computer: String::new(),
                user: String::new(),
                elevated: true,
                os: String::new(),
                os_display_version: String::new(),
                os_build: String::new(),
                install_date: String::new(),
                last_boot: String::new(),
                ui_language: String::new(),
                lookback_days: 14,
            },
            results,
        }
    }

    #[test]
    fn score_per_domain_and_floors() {
        // clean machine
        assert_eq!(report(&[Severity::Ok, Severity::Ok]).score(), 100);
        // one High in one domain: that domain 88, the others 100 -> 99
        let mut r = report(&[Severity::High]);
        r.results[0].domain = Domain::Firewall;
        r.results[0].findings[0].domain = Domain::Firewall;
        assert_eq!(r.score(), 99);
        // several findings of the same severity in one domain count once: Accounts 95, others
        // 100 -> (95 + 1100) / 12 = 99.58 -> 100
        let r = report(&[Severity::Medium; 6]);
        assert_eq!(r.score(), 100);
        // a medium in every domain: each domain 95 -> 95
        let mut res = vec![];
        for d in Domain::ALL {
            let mut rr = report(&[Severity::Critical]);
            rr.results[0].domain = d;
            rr.results[0].findings[0].domain = d;
            res.extend(rr.results);
        }
        let mut r = report(&[]);
        r.results = res;
        assert_eq!(r.score(), 75);
    }

    #[test]
    fn severity_order() {
        assert!(Severity::Critical < Severity::High);
        assert!(Severity::High < Severity::Medium);
        assert!(Severity::Info < Severity::Ok);
        assert!(Severity::Ok.is_issue() == false);
        assert!(Severity::Info.is_issue());
    }
}
