//! Command line interface. Without arguments the GUI starts; the subcommands are for scripts.
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};

use crate::engine::{self, Event, Progress, ScanOptions, SharedProgress};
use crate::i18n;
use crate::logging;
use crate::model::{ScanReport, Severity};
use crate::paths;
use crate::report;
use crate::{t, ts};

#[derive(Parser, Debug)]
#[command(
    name = "NetSafe",
    version,
    about = ts!("Windows 网络安全体检与加固工具（单文件、离线运行、修复可回滚）", "Windows network security check and hardening tool (single file, offline, reversible)"),
    subcommand_help_heading = ts!("子命令", "Commands")
)]
pub struct Cli {
    /// Language of the texts and reports (default: follow Windows).
    #[arg(long, global = true, value_name = "zh|en", help = ts!("界面与报告的语言（默认跟随系统）", "Language of the texts and reports (default: follow Windows)"))]
    pub lang: Option<String>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the check and write the report.
    #[command(about = ts!("体检：检查系统与软件的安全风险并生成报告", "Check the system and software for security risks and write a report"))]
    Scan(ScanArgs),
    /// Apply fixes for the findings of a report.
    #[command(about = ts!("修复：按体检报告修复风险项（可回滚）", "Fix the risks found in a report (reversible)"))]
    Fix(FixArgs),
    /// Roll back a previous fix run.
    #[command(about = ts!("回滚：撤销一次修复", "Undo a previous fix run"))]
    Undo(UndoArgs),
    /// Re-create the HTML report from an existing report.json.
    #[command(about = ts!("报告：用已有的 report.json 重新生成网页报告", "Re-create the HTML report from an existing report.json"))]
    Report(ReportArgs),
    /// Create or refresh the file integrity baseline.
    #[command(about = ts!("基线：建立/更新文件完整性基线（hosts、启动文件夹、计划任务），供 fim_changes 检查对比", "Baseline: create/update the file integrity baseline (hosts, startup folders, scheduled tasks) for the fim_changes check"))]
    Baseline,
    /// Start the graphical interface (same as starting without arguments).
    #[command(about = ts!("图形界面（等同于不带参数启动）", "Graphical interface (same as starting without arguments)"))]
    Gui,
}

#[derive(Args, Debug)]
pub struct ScanArgs {
    /// Print the JSON report to stdout instead of the summary.
    #[arg(long, help = ts!("把 JSON 报告输出到标准输出", "Print the JSON report to stdout"))]
    pub json: bool,
    /// Put the report files into this directory (default: Documents\NetSafe\reports\<run id>).
    #[arg(long, value_name = "DIR", help = ts!("报告输出目录（默认 文档\\NetSafe\\reports\\<运行号>）", "Report directory (default Documents\\NetSafe\\reports\\<run id>)"))]
    pub out: Option<PathBuf>,
    /// Days of security events to look back.
    #[arg(long, default_value_t = 14, value_name = "DAYS", help = ts!("安全事件回看天数", "Days of security events to look back"))]
    pub days: u32,
    /// Skip the slow checks (online Windows Update search, deep file walks).
    #[arg(long, help = ts!("跳过耗时检查（联机查更新、深度文件扫描）", "Skip the slow checks (online update search, deep file walks)"))]
    pub fast: bool,
    /// Walk bigger directories (startup folders, shares, browser profiles).
    #[arg(long, help = ts!("更彻底的文件扫描（启动目录、共享、浏览器配置）", "Walk bigger directories (startup folders, shares, browser profiles)"))]
    pub deep: bool,
    /// Print only the summary.
    #[arg(long, help = ts!("只输出结论", "Print only the summary"))]
    pub quiet: bool,
    /// Also print debug output to the console.
    #[arg(long, help = ts!("控制台同时输出调试信息", "Also print debug output to the console"))]
    pub verbose: bool,
    /// Exit code 1 when any risk (notes not counted) is found.
    #[arg(long, help = ts!("发现风险时退出码为 1（不含提示项）", "Exit code 1 when any risk is found (notes not counted)"))]
    pub fail_on_risk: bool,
    /// Mask host name, user name and IPv4 addresses in the written report (safe to share).
    #[arg(long, help = ts!("脱敏导出：报告中隐藏主机名、用户名与 IPv4 地址", "Redact the report: mask host name, user name and IPv4 addresses"))]
    pub redact: bool,
}

#[derive(Args, Debug)]
pub struct FixArgs {
    /// Scan report to base the fixes on (default: the newest report).
    #[arg(long, value_name = "REPORT_JSON", help = ts!("依据的体检报告（默认取最新一份）", "Scan report to base the fixes on (default: the newest)"))]
    pub report: Option<PathBuf>,
    /// Only show what would be changed.
    #[arg(long, help = ts!("只演练：显示会改什么，不实际修改", "Dry run: only show what would be changed"))]
    pub dry_run: bool,
    /// Only these fixes (comma separated ids).
    #[arg(long, value_name = "ID[,ID...]", help = ts!("只执行这些修复项（逗号分隔的编号）", "Only these fixes (comma separated ids)"))]
    pub only: Option<String>,
    /// Which fixes to apply: recommended (default), confirm, all.
    #[arg(long, default_value = "recommended", value_name = "GROUP", help = ts!("修复范围：recommended（默认）/ confirm / all", "Fix group: recommended (default) / confirm / all"))]
    pub group: String,
    /// Apply without asking for confirmation.
    #[arg(long, help = ts!("不再询问确认", "Apply without asking"))]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct UndoArgs {
    /// Fix run to roll back.
    #[arg(long, value_name = "RUN_ID", help = ts!("要撤销的修复运行号", "Fix run to roll back"))]
    pub id: Option<String>,
    /// Roll back the newest fix run.
    #[arg(long, help = ts!("撤销最近一次修复", "Roll back the newest fix run"))]
    pub last: bool,
    /// List the fix runs that can be rolled back.
    #[arg(long, help = ts!("列出可回滚的修复运行", "List the fix runs that can be rolled back"))]
    pub list: bool,
    /// Roll back without asking for confirmation.
    #[arg(long, help = ts!("不再询问确认", "Roll back without asking"))]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct ReportArgs {
    /// Path of an existing report.json.
    #[arg(long, value_name = "REPORT_JSON", help = ts!("已有的 report.json 路径", "Path of an existing report.json"))]
    pub json: PathBuf,
    /// Where to write report.html (default: next to the JSON).
    #[arg(long, value_name = "DIR", help = ts!("网页报告输出目录（默认与 JSON 同目录）", "Directory for report.html (default: next to the JSON)"))]
    pub out: Option<PathBuf>,
    /// Write redacted copies (report.redacted.html + report.redacted.json) instead of report.html.
    #[arg(long, help = ts!("输出脱敏副本 report.redacted.html / report.redacted.json（不覆盖原报告）", "Write redacted copies report.redacted.html / report.redacted.json (does not overwrite the original)"))]
    pub redact: bool,
}

/// Exit code of the process.
pub fn run() -> i32 {
    let raw: Vec<std::ffi::OsString> = std::env::args_os().collect();
    i18n::set_lang(i18n::detect_lang());
    // The language must be known before the help texts are built.
    for i in 0..raw.len() {
        let s = raw[i].to_string_lossy();
        if let Some(v) = s.strip_prefix("--lang=") {
            if let Some(l) = i18n::parse_lang(v) {
                i18n::set_lang(l);
            }
        } else if s == "--lang" {
            if let Some(v) = raw.get(i + 1) {
                if let Some(l) = i18n::parse_lang(&v.to_string_lossy()) {
                    i18n::set_lang(l);
                }
            }
        }
    }
    let cli = match Cli::try_parse_from(&raw) {
        Ok(c) => c,
        Err(e) => e.exit(),
    };
    if let Some(l) = cli.lang.as_deref().and_then(i18n::parse_lang) {
        i18n::set_lang(l);
    }

    let result = match cli.command {
        None | Some(Command::Gui) => gui(),
        Some(Command::Scan(a)) => scan(a),
        Some(Command::Fix(a)) => crate::fix::cli_fix(&a),
        Some(Command::Undo(a)) => crate::fix::cli_undo(&a),
        Some(Command::Report(a)) => rerender(a),
        Some(Command::Baseline) => crate::fim::cli_baseline(),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{} {e:#}", t!("错误:", "error:"));
            2
        }
    }
}

#[cfg(feature = "gui")]
fn gui() -> Result<i32> {
    crate::ui::run()?;
    Ok(0)
}

#[cfg(not(feature = "gui"))]
fn gui() -> Result<i32> {
    bail!(
        "{}",
        t!(
            "此构建不含图形界面，请使用子命令 scan / fix / undo。",
            "This build has no graphical interface; use the subcommands scan / fix / undo."
        )
    );
}

fn scan(a: ScanArgs) -> Result<i32> {
    let run_id = paths::new_run_id("scan-");
    let dir = match &a.out {
        Some(p) => {
            let d = p.join(&run_id);
            std::fs::create_dir_all(&d).with_context(|| format!("create {}", d.display()))?;
            d
        }
        None => paths::make_run_dir(&run_id)?,
    };
    let console = !a.json && !a.quiet;
    logging::init(Some(&dir), console, a.verbose);
    let opts = ScanOptions {
        lookback_days: a.days,
        deep: a.deep,
        fast: a.fast,
        cancel: None,
    };
    let progress: SharedProgress = Arc::new(Mutex::new(Progress::new()));
    let (tx, rx) = mpsc::channel::<Event>();
    let p2 = progress.clone();
    let rid = run_id.clone();
    let dir_text = dir.display().to_string();
    let worker = std::thread::spawn(move || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            engine::run_scan(&opts, &p2, &tx, &rid);
        }))
        .map_err(|_| format!("internal error while scanning, see debug.log in {dir_text}"))
    });
    drop(progress);

    let mut report: Option<ScanReport> = None;
    let mut fatal: Option<String> = None;
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Event::ScanDone(r)) => report = Some(*r),
            Ok(Event::Fatal(e)) => fatal = Some(e),
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if report.is_some() || fatal.is_some() {
            break;
        }
    }
    match worker.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => fatal = Some(e),
        Err(_) => fatal = Some(t!("体检线程异常退出", "the scan thread aborted")),
    }
    if let Some(e) = fatal {
        bail!("{e}");
    }
    let report = report.context("the scan produced no report")?;
    let report = if a.redact {
        report::redact(&report)
    } else {
        report
    };

    let files = report::write_all(&dir, &report)?;
    if a.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(0);
    }
    print_summary(&report);
    for f in &files {
        println!("{} {}", t!("报告:", "Report:"), f.display());
    }
    println!("{} {}", t!("日志:", "Logs:"), dir.display());
    if a.fail_on_risk && report.issue_count() > 0 {
        return Ok(1);
    }
    Ok(0)
}

fn print_summary(report: &ScanReport) {
    let checks = report.results.len();
    let failed = report.results.iter().filter(|r| r.error.is_some()).count();
    println!(
        "{}  {}/100   {} {} {}   {} {} {}",
        t!("体检完成，得分", "Check finished, score"),
        report.score(),
        t!("检查项", "checks"),
        checks,
        t!("用时(秒)", "seconds"),
        report.meta.elapsed_ms / 1000,
        t!("出错项", "failed checks"),
        failed
    );
    println!(
        "{} {}   {} {}   {} {}   {} {}   {} {}",
        t!("严重", "Critical"),
        report.count(Severity::Critical),
        t!("高危", "High"),
        report.count(Severity::High),
        t!("中危", "Medium"),
        report.count(Severity::Medium),
        t!("低危", "Low"),
        report.count(Severity::Low),
        t!("提示", "Info"),
        report.count(Severity::Info)
    );
    for f in report
        .sorted_findings()
        .iter()
        .filter(|f| f.severity <= Severity::Medium)
        .take(40)
    {
        println!("  [{}] {}", f.severity.name(), f.title);
    }
}

fn rerender(a: ReportArgs) -> Result<i32> {
    logging::init(None, true, false);
    let report = report::read_json(&a.json)?;
    let dir = match (a.out, a.json.parent()) {
        (Some(d), _) => d,
        (None, Some(p)) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    std::fs::create_dir_all(&dir)?;
    if a.redact {
        let files = report::write_redacted(&dir, &report)?;
        for f in files {
            println!("{} {}", t!("脱敏报告:", "Redacted report:"), f.display());
        }
        return Ok(0);
    }
    let path = report::write_html(&dir, &report)?;
    println!("{} {}", t!("报告:", "Report:"), path.display());
    Ok(0)
}
