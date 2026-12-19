//! Scan engine.
//!
//! The checks form a fixed list with weights, so the progress bar shows real progress:
//! `done weight / total weight`. Checks run on a few worker threads; every state change is written to
//! the shared `Progress` (polled by the UI) and sent through the `Event` channel.
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::Result;

use crate::fix::FixRunReport;
use crate::model::{CheckResult, Domain, Finding, Meta, ScanReport, Severity};
use crate::sys::sysinfo;
use crate::sys::wmi::{RowExt, Wmi};
use crate::tf;

/// Everything one check may need. Created per worker thread; never crosses threads.
pub struct Ctx {
    pub days: u32,
    pub deep: bool,
    pub current: &'static str,
    pub current_domain: Domain,
    wmi: Option<Wmi>,
}

impl Ctx {
    fn new(days: u32, deep: bool) -> Ctx {
        Ctx { days, deep, current: "", current_domain: Domain::SystemSecurity, wmi: None }
    }

    /// Connection to `root\cimv2`, opened on first use in this thread.
    pub fn wmi(&mut self) -> Result<&Wmi> {
        if self.wmi.is_none() {
            self.wmi = Some(Wmi::cimv2()?);
        }
        Ok(self.wmi.as_ref().unwrap())
    }

    /// A fresh connection to another namespace.
    pub fn wmi_ns(&self, namespace: &str) -> Result<Wmi> {
        Wmi::ns(namespace)
    }

    /// A finding belonging to the check that is currently running (ids are assigned by the engine).
    pub fn finding(&self, sev: Severity, title: impl Into<String>) -> Finding {
        Finding {
            id: String::new(),
            check_id: self.current.to_string(),
            domain: self.current_domain,
            severity: sev,
            title: title.into(),
            detail: String::new(),
            evidence: vec![],
            advice: String::new(),
            fix: None,
            manual: vec![],
        }
    }

    pub fn ok(&self, title: impl Into<String>) -> Finding {
        self.finding(Severity::Ok, title)
    }

    pub fn skipped(&self, why: impl Into<String>) -> Vec<Finding> {
        let mut f = self.finding(Severity::Skipped, tf!("检查已跳过", "Check skipped"));
        f.detail = why.into();
        vec![f]
    }
}

pub struct CheckDef {
    pub id: &'static str,
    pub domain: Domain,
    /// Relative cost for the progress bar.
    pub weight: u32,
    /// Long-running checks (online Windows Update search, deep file walks) can be skipped with `--fast`.
    pub slow: bool,
    pub title: fn() -> String,
    pub run: fn(&mut Ctx) -> Result<Vec<Finding>>,
}

pub fn add(
    v: &mut Vec<CheckDef>,
    id: &'static str,
    domain: Domain,
    weight: u32,
    slow: bool,
    title: fn() -> String,
    run: fn(&mut Ctx) -> Result<Vec<Finding>>,
) {
    v.push(CheckDef { id, domain, weight, slow, title, run });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Scanning,
    ScanDone,
    Fixing,
    FixDone,
}

#[derive(Clone, Debug)]
pub struct RunningItem {
    pub id: &'static str,
    pub title: String,
    pub domain: Domain,
}

#[derive(Clone, Debug)]
pub struct Progress {
    pub phase: Phase,
    pub total: usize,
    pub done: usize,
    pub total_weight: u32,
    pub done_weight: u32,
    pub running: Vec<RunningItem>,
}

impl Progress {
    pub fn new() -> Progress {
        Progress { phase: Phase::Idle, total: 0, done: 0, total_weight: 0, done_weight: 0, running: vec![] }
    }

    /// 0.0 ..= 1.0
    pub fn fraction(&self) -> f32 {
        if self.total_weight == 0 {
            0.0
        } else {
            self.done_weight as f32 / self.total_weight as f32
        }
    }
}

impl Default for Progress {
    fn default() -> Self {
        Progress::new()
    }
}

pub type SharedProgress = Arc<Mutex<Progress>>;

pub enum Event {
    ScanStart { total: usize },
    CheckStart { id: &'static str, title: String, domain: Domain },
    CheckDone(Box<CheckResult>),
    ScanDone(Box<ScanReport>),
    FixStart { run_id: String, total: usize },
    FixStepStart { index: usize, total: usize, id: String, title: String },
    FixStepDone { index: usize, total: usize, id: String, title: String, status: String, summary: String, reboot: bool },
    FixDone(Box<FixRunReport>),
    /// Finished a rollback (GUI background thread).
    UndoDone { run_id: String, failed: usize, total: usize, error: Option<String> },
    Fatal(String),
}

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub lookback_days: u32,
    /// Deep file scans (bigger directories).
    pub deep: bool,
    /// Skip checks marked `slow`.
    pub fast: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions { lookback_days: 14, deep: false, fast: false }
    }
}

fn meta(opts: &ScanOptions, started: &Instant, finished: bool, run_id: &str) -> Meta {
    let os = sysinfo::os_info();
    let (user, computer) = crate::sys::reg::identity();
    Meta {
        run_id: run_id.to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        started: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        finished: if finished { chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string() } else { String::new() },
        elapsed_ms: if finished { started.elapsed().as_millis() as u64 } else { 0 },
        computer,
        user,
        elevated: sysinfo::is_elevated(),
        os: os.product_name.clone(),
        os_display_version: os.display_version.clone(),
        os_build: os.full_build.clone(),
        install_date: os.install_date.clone(),
        last_boot: String::new(),
        ui_language: if crate::i18n::zh() { "zh".into() } else { "en".into() },
        lookback_days: opts.lookback_days,
    }
}

fn log_verdict(res: &CheckResult, done: usize, total: usize) {
    use crate::logging::ACTION;
    let prefix = format!("[{done}/{total}]");
    if let Some(e) = &res.error {
        tracing::warn!(target: ACTION, "{prefix} {} - {}: {} ({})", res.domain.name(), res.title, crate::t!("检查出错", "check failed"), e);
        return;
    }
    if res.findings.is_empty() {
        tracing::info!(target: ACTION, "{prefix} {} - {}: {}", res.domain.name(), res.title, crate::t!("无发现", "nothing to report"));
    }
    for f in &res.findings {
        tracing::info!(target: ACTION, "{prefix} {} - {} [{}] ({} ms)", res.domain.name(), f.title, f.severity.name(), res.elapsed_ms);
        for e in &f.evidence {
            tracing::debug!(target: ACTION, "    {e}");
        }
    }
}

/// Runs every check and returns the report. Blocks until done; progress is reported through `progress` and `tx`.
pub fn run_scan(opts: &ScanOptions, progress: &SharedProgress, tx: &Sender<Event>, run_id: &str) -> ScanReport {
    use crate::logging::ACTION;
    let started = Instant::now();
    let all = crate::checks::all();
    let checks: Vec<CheckDef> = if opts.fast { all.into_iter().filter(|c| !c.slow).collect() } else { all };
    let total = checks.len();
    let total_weight: u32 = checks.iter().map(|c| c.weight).sum();
    {
        let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
        *p = Progress { phase: Phase::Scanning, total, done: 0, total_weight, done_weight: 0, running: vec![] };
    }
    tracing::info!(target: ACTION, "{}", tf!("开始体检：共 {n} 项检查（安全事件回看 {d} 天）", "Starting the check: {n} items ({d} days of event history)", n = total, d = opts.lookback_days));
    let _ = tx.send(Event::ScanStart { total });

    let checks = Arc::new(checks);
    let next = Arc::new(AtomicUsize::new(0));
    let results: Arc<Mutex<Vec<(usize, CheckResult)>>> = Arc::new(Mutex::new(vec![]));
    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(2, 6);
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let checks = checks.clone();
        let next = next.clone();
        let results = results.clone();
        let progress = progress.clone();
        let tx = tx.clone();
        let opts = opts.clone();
        handles.push(std::thread::spawn(move || {
            crate::sys::com::init_thread();
            let mut ctx = Ctx::new(opts.lookback_days, opts.deep);
            loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= checks.len() {
                    break;
                }
                let def = &checks[i];
                ctx.current = def.id;
                ctx.current_domain = def.domain;
                let title = (def.title)();
                {
                    let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
                    p.running.push(RunningItem { id: def.id, title: title.clone(), domain: def.domain });
                }
                let _ = tx.send(Event::CheckStart { id: def.id, title: title.clone(), domain: def.domain });
                let t0 = Instant::now();
                let outcome = catch_unwind(AssertUnwindSafe(|| (def.run)(&mut ctx)));
                let (mut findings, error) = match outcome {
                    Ok(Ok(f)) => (f, None),
                    Ok(Err(e)) => (vec![], Some(format!("{e:#}"))),
                    Err(_) => (vec![], Some("internal error (panic) in this check".to_string())),
                };
                for (n, f) in findings.iter_mut().enumerate() {
                    f.id = format!("{}#{}", def.id, n);
                    f.check_id = def.id.to_string();
                    f.domain = def.domain;
                }
                let res = CheckResult {
                    id: def.id.to_string(),
                    domain: def.domain,
                    title,
                    weight: def.weight,
                    findings,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    error,
                };
                tracing::debug!(check = def.id, ms = res.elapsed_ms, "check finished");
                let done = {
                    let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
                    p.running.retain(|r| r.id != def.id);
                    p.done += 1;
                    p.done_weight += def.weight;
                    p.done
                };
                log_verdict(&res, done, total);
                let _ = tx.send(Event::CheckDone(Box::new(res.clone())));
                results.lock().unwrap_or_else(|e| e.into_inner()).push((i, res));
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    let mut done = results.lock().unwrap_or_else(|e| e.into_inner()).clone();
    done.sort_by_key(|(i, _)| *i);
    let results: Vec<CheckResult> = done.into_iter().map(|(_, r)| r).collect();

    let mut m = meta(opts, &started, true, run_id);
    if let Ok(w) = Wmi::cimv2() {
        if let Ok(Some(row)) = w.first("SELECT LastBootUpTime FROM Win32_OperatingSystem") {
            if let Some(v) = row.get_val("LastBootUpTime") {
                m.last_boot = v.dt().map(|d| d.format("%Y-%m-%d %H:%M").to_string()).unwrap_or_else(|| v.display());
            }
        }
    }
    let report = ScanReport { meta: m, results };
    {
        let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
        p.phase = Phase::ScanDone;
        p.running.clear();
    }
    let issues = report.issue_count();
    let info = report.count(Severity::Info);
    tracing::info!(
        target: ACTION,
        "{}",
        tf!(
            "体检完成：得分 {score}，风险 {issues} 项（严重 {c} / 高危 {h} / 中危 {m} / 低危 {l}），另有提示 {info} 项，用时 {sec} 秒",
            "Check finished: score {score}, {issues} issues (critical {c} / high {h} / medium {m} / low {l}), {info} notes, {sec} s",
            score = report.score(),
            issues = issues,
            c = report.count(Severity::Critical),
            h = report.count(Severity::High),
            m = report.count(Severity::Medium),
            l = report.count(Severity::Low),
            info = info,
            sec = started.elapsed().as_secs()
        )
    );
    let _ = tx.send(Event::ScanDone(Box::new(report.clone())));
    report
}
