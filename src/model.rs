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
    Erp,
    AiAgent,
}

impl Domain {
    pub const ALL: [Domain; 15] = [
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
        Domain::Erp,
        Domain::AiAgent,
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
            Domain::Erp => "erp",
            Domain::AiAgent => "ai_agent",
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
            Domain::Erp => t!(
                "业务系统（用友 / 金蝶）",
                "Business apps (Yonyou / Kingdee)"
            ),
            Domain::AiAgent => t!("AI 编程 Agent 安全", "AI coding agent security"),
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
        matches!(
            self,
            Severity::Critical | Severity::High | Severity::Medium | Severity::Low | Severity::Info
        )
    }

    /// Points subtracted from the 100-point score. Used per finding in `ScanReport::score`.
    pub fn penalty(self) -> i32 {
        match self {
            Severity::Critical => 25,
            Severity::High => 12,
            Severity::Medium => 5,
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

/// How certain a finding is. `Confirmed` findings are direct observations of a risky setting or
/// state; `Review` findings are heuristic signals (unsigned binaries, user-writable locations,
/// browser extension permissions ...) that need a person to claim them. Review findings count
/// for half their severity penalty in the score so noise cannot outweigh confirmed exposures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    #[default]
    Confirmed,
    Review,
}

impl Tier {
    pub fn name(self) -> String {
        match self {
            Tier::Confirmed => t!("确定", "Confirmed"),
            Tier::Review => t!("需确认", "Needs review"),
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Tier::Confirmed => "confirmed",
            Tier::Review => "review",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub check_id: String,
    pub domain: Domain,
    pub severity: Severity,
    #[serde(default)]
    pub tier: Tier,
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

impl Finding {
    /// Penalty this finding contributes to its domain score. Review-tier (heuristic) findings
    /// contribute half of the severity penalty, rounded up, so they matter but cannot drown out
    /// confirmed exposures.
    pub fn points(&self) -> i32 {
        let p = self.severity.penalty();
        if self.tier == Tier::Review {
            (p + 1) / 2
        } else {
            p
        }
    }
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
        self.findings
            .iter()
            .map(|f| f.severity)
            .min()
            .unwrap_or(Severity::Skipped)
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
    /// True when the scan was stopped by the user before every check ran (partial report).
    #[serde(default)]
    pub canceled: bool,
    /// `report.json` structure version; 0 / absent in v0.6.0 reports.
    #[serde(default)]
    pub schema_version: u32,
    /// Scoring formula version the stored `score` was computed with; 0 / absent in old reports.
    #[serde(default)]
    pub score_version: u32,
    /// Total score frozen when the report was generated (see `ScanReport::score`).
    #[serde(default)]
    pub score: i32,
    /// Total score when only Confirmed-tier findings count (Review counted as zero).
    #[serde(default)]
    pub score_confirmed: i32,
    /// Number of Review-tier findings with severity above Info.
    #[serde(default)]
    pub review_count: u32,
}

/// Current `report.json` structure version (bumped when fields change meaning).
pub const CURRENT_SCHEMA_VERSION: u32 = 2;
/// Current scoring formula version. Reports whose `meta.score_version` differs must be labelled
/// as recomputed rather than silently compared with newer ones.
pub const CURRENT_SCORE_VERSION: u32 = 1;

/// The two score views shown side by side: the main score (Review findings count at half weight)
/// and the confirmed-only score (Review findings count as zero), plus the share that Review
/// findings take. The score is a todo-ordering signal, not a risk measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreBreakdown {
    pub score: i32,
    pub confirmed_score: i32,
    /// Points the Review-tier findings subtract in total (after the half-weight rounding).
    pub review_points: i32,
    pub review_count: u32,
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

    /// Score from 0 to 100. Every domain starts at 100 and loses the points of each finding in it
    /// (critical 25, high 12, medium 5, low 1; a review-tier finding counts half), floored at 0.
    /// The total blends the mean of the fifteen domains (40%) with the weakest domain (60%): a
    /// weak spot in one domain matters, while overall spread still counts. The score is floored at
    /// 0 and reaches 0 when every domain is emptied, so the full 0–100 range is reachable.
    pub fn score(&self) -> i32 {
        self.score_impl(true)
    }

    fn score_impl(&self, include_review: bool) -> i32 {
        let mut total = 0i32;
        let mut worst = 100i32;
        for d in Domain::ALL {
            let mut pen = 0i32;
            for f in self.findings().filter(|f| f.domain == d) {
                if include_review || f.tier == Tier::Confirmed {
                    pen += f.points();
                }
            }
            let ds = (100 - pen).max(0);
            total += ds;
            worst = worst.min(ds);
        }
        let mean = total as f32 / Domain::ALL.len() as f32;
        (0.4 * mean + 0.6 * worst as f32).round().clamp(0.0, 100.0) as i32
    }

    /// The main score, the confirmed-only score and the Review share.
    pub fn score_breakdown(&self) -> ScoreBreakdown {
        let mut review_points = 0i32;
        let mut review_count = 0u32;
        for f in self.findings() {
            if f.tier == Tier::Review && f.severity.is_issue() {
                review_points += f.points();
                review_count += 1;
            }
        }
        ScoreBreakdown {
            score: self.score(),
            confirmed_score: self.score_impl(false),
            review_points,
            review_count,
        }
    }

    /// Score to display for this report: the frozen `meta.score` when the report was written with
    /// the current scoring version, otherwise a live recomputation (old reports are labelled).
    pub fn stored_score(&self) -> i32 {
        if self.meta.score_version == CURRENT_SCORE_VERSION {
            self.meta.score
        } else {
            self.score()
        }
    }

    /// Freezes the current score view and version markers into `meta`. Call once when the report
    /// is complete, before it is written/sent anywhere.
    pub fn finalize(&mut self) {
        let b = self.score_breakdown();
        self.meta.schema_version = CURRENT_SCHEMA_VERSION;
        self.meta.score_version = CURRENT_SCORE_VERSION;
        self.meta.score = b.score;
        self.meta.score_confirmed = b.confirmed_score;
        self.meta.review_count = b.review_count;
    }

    pub fn issue_count(&self) -> usize {
        self.findings()
            .filter(|f| f.severity.is_issue() && f.severity != Severity::Info)
            .count()
    }

    /// Issues sorted by severity, then by domain order.
    pub fn sorted_findings(&self) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = self.findings().filter(|f| f.severity.is_issue()).collect();
        v.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| a.domain.cmp(&b.domain))
        });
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
                    tier: Tier::Confirmed,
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
                canceled: false,
                schema_version: 0,
                score_version: 0,
                score: 0,
                score_confirmed: 0,
                review_count: 0,
            },
            results,
        }
    }

    /// Builds a report with `n` findings of `sev` (tier `Review` when asked) in `domain`.
    fn pile(domain: Domain, sev: Severity, n: usize, tier: Tier) -> ScanReport {
        let mut r = report(&[]);
        let mut findings = Vec::new();
        for i in 0..n {
            findings.push(Finding {
                id: format!("c#{i}"),
                check_id: "c".into(),
                domain,
                severity: sev,
                tier,
                title: String::new(),
                detail: String::new(),
                evidence: vec![],
                advice: String::new(),
                fix: None,
                manual: vec![],
            });
        }
        r.results.push(CheckResult {
            id: "c".into(),
            domain,
            title: String::new(),
            weight: 1,
            findings,
            elapsed_ms: 0,
            error: None,
        });
        r
    }

    #[test]
    fn score_per_finding_and_floors() {
        // clean machine
        assert_eq!(report(&[Severity::Ok, Severity::Ok]).score(), 100);
        // one High in Firewall: that domain 88, mean 99.08; 0.4*99.08 + 0.6*88 = 92.4 -> 92
        let mut r = report(&[Severity::High]);
        r.results[0].domain = Domain::Firewall;
        r.results[0].findings[0].domain = Domain::Firewall;
        assert_eq!(r.score(), 92);
        // findings count one by one: six Mediums in one domain cost 30 -> 70 there;
        // 0.4*97.69 + 0.6*70 = 81.1 -> 81
        let r = pile(Domain::Accounts, Severity::Medium, 6, Tier::Confirmed);
        assert_eq!(r.score(), 81);
        // a Critical in every domain: each domain 75 -> 75
        let mut r = report(&[]);
        for d in Domain::ALL {
            r.results
                .extend(pile(d, Severity::Critical, 1, Tier::Confirmed).results);
        }
        assert_eq!(r.score(), 75);
        // the score reaches 0: four Criticals in every domain empty every domain
        let mut r = report(&[]);
        for d in Domain::ALL {
            r.results
                .extend(pile(d, Severity::Critical, 4, Tier::Confirmed).results);
        }
        assert_eq!(r.score(), 0);
    }

    #[test]
    fn review_tier_counts_half() {
        // a review-tier High costs 6 instead of 12
        let f = &pile(Domain::Firewall, Severity::High, 1, Tier::Review).results[0].findings[0];
        assert_eq!(f.points(), 6);
        let c = &pile(Domain::Firewall, Severity::High, 1, Tier::Confirmed).results[0].findings[0];
        assert_eq!(c.points(), 12);
        // four review Highs in one domain: 100 - 24 = 76 -> 0.4*98.15 + 0.6*76 = 84.9 -> 85
        let r = pile(Domain::Firewall, Severity::High, 4, Tier::Review);
        assert_eq!(r.score(), 85);
        // the same four confirmed Highs: 100 - 48 = 52 -> 0.4*96.31 + 0.6*52 = 69.7 -> 70
        let r = pile(Domain::Firewall, Severity::High, 4, Tier::Confirmed);
        assert_eq!(r.score(), 70);
    }

    #[test]
    fn severity_order() {
        assert!(Severity::Critical < Severity::High);
        assert!(Severity::High < Severity::Medium);
        assert!(Severity::Info < Severity::Ok);
        assert!(!Severity::Ok.is_issue());
        assert!(Severity::Info.is_issue());
    }

    #[test]
    fn breakdown_and_finalize_freeze_the_score() {
        // four Review Highs in Firewall: 76 there -> main score 85; confirmed-only is a clean 100
        let mut r = pile(Domain::Firewall, Severity::High, 4, Tier::Review);
        let b = r.score_breakdown();
        assert_eq!(b.review_count, 4);
        assert_eq!(b.review_points, 24);
        assert_eq!(b.score, 85);
        assert_eq!(b.confirmed_score, 100);
        assert_eq!(b.score, r.score());
        // an unfinalised / old report recomputes
        assert_eq!(r.stored_score(), r.score());
        r.finalize();
        assert_eq!(r.meta.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(r.meta.score_version, CURRENT_SCORE_VERSION);
        assert_eq!(r.meta.score, r.score());
        assert_eq!(r.meta.score_confirmed, b.confirmed_score);
        assert_eq!(r.meta.review_count, 4);
        assert_eq!(r.stored_score(), r.meta.score);
        // stale score_version: display recomputes instead of trusting a wrong frozen value
        r.meta.score_version = 0;
        r.meta.score = 1;
        assert_eq!(r.stored_score(), r.score());
    }

    #[test]
    fn old_report_json_without_new_meta_fields_still_loads() {
        let r = pile(Domain::Firewall, Severity::High, 1, Tier::Confirmed);
        let mut v = serde_json::to_value(&r).unwrap();
        for k in [
            "schema_version",
            "score_version",
            "score",
            "score_confirmed",
            "review_count",
        ] {
            v["meta"].as_object_mut().unwrap().remove(k);
        }
        let back: ScanReport = serde_json::from_value(v).unwrap();
        assert_eq!(back.meta.schema_version, 0);
        assert_eq!(back.meta.score_version, 0);
        assert_eq!(back.stored_score(), back.score());
    }
}
