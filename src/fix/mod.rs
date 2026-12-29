//! Fix engine: dry run -> apply -> verify (every step verifies itself) -> incremental undo journal.
//! Roll back with `undo`, which replays the journal in reverse.
pub mod agent_steps;
pub mod ctx;
pub mod erp_steps;
pub mod steps;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::engine::{Event, Phase, RunningItem, SharedProgress};
use crate::fix::ctx::{apply_undo_op, FixCtx, UndoOp};
use crate::fix::steps::{Group, FIXES};
use crate::paths;
use crate::{t, tf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    /// Changed and verified by reading the setting back.
    Applied,
    /// Nothing to do - the setting already had the wanted value.
    AlreadyOk,
    /// Dry run: the step would make changes.
    Planned,
    /// Tried, but the read-back does not show the wanted value, or the step refused.
    Failed,
    /// Not executed.
    Skipped,
    /// Change staged; a reboot is needed before it takes effect.
    NeedsReboot,
}

impl StepStatus {
    pub fn name(self) -> String {
        match self {
            StepStatus::Applied => t!("已修复", "Fixed"),
            StepStatus::AlreadyOk => t!("无需处理", "Already OK"),
            StepStatus::Planned => t!("演练（将修改）", "dry-run (would change)"),
            StepStatus::Failed => t!("失败", "Failed"),
            StepStatus::Skipped => t!("跳过", "Skipped"),
            StepStatus::NeedsReboot => {
                t!("已修改，重启后生效", "Changed, takes effect after reboot")
            }
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            StepStatus::Applied => "applied",
            StepStatus::AlreadyOk => "already_ok",
            StepStatus::Planned => "planned",
            StepStatus::Failed => "failed",
            StepStatus::Skipped => "skipped",
            StepStatus::NeedsReboot => "needs_reboot",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StepResult {
    pub id: String,
    pub title: String,
    pub status: StepStatus,
    pub summary: String,
    /// Rule-by-rule log lines (what was changed / what would change).
    pub detail: Vec<String>,
    pub reboot_required: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FixRunReport {
    pub run_id: String,
    /// `dry_run` or `apply`
    pub mode: String,
    /// Run id of the scan report the fixes were based on.
    pub based_on: Option<String>,
    pub steps: Vec<StepResult>,
    pub started: String,
    pub finished: String,
    pub reboot_required: bool,
    /// `%ProgramData%\NetSafe\undo\<run id>` when changes were applied.
    pub undo_dir: Option<String>,
    /// True when at least one reversible step changed something and the undo run can restore it.
    #[serde(default)]
    pub undoable: bool,
    /// True when the user stopped the run between steps (remaining steps are marked skipped).
    #[serde(default)]
    pub canceled: bool,
}

#[derive(Clone, Debug)]
pub struct FixOptions {
    pub dry_run: bool,
    /// Explicit list of fix ids (ignores the report and the group).
    pub only: Option<Vec<String>>,
    /// `recommended` (default), `confirm` or `all`.
    pub group: String,
    /// Directory holding `report.json` (default: the newest report under the report root).
    pub report_dir: Option<PathBuf>,
    /// Pre-chosen run id (so the caller can already open the log directory).
    pub run_id: Option<String>,
    /// Set by the GUI's Stop button; remaining steps are marked skipped after the current one.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for FixOptions {
    fn default() -> Self {
        FixOptions {
            dry_run: false,
            only: None,
            group: "recommended".into(),
            report_dir: None,
            run_id: None,
            cancel: None,
        }
    }
}

impl FixOptions {
    pub fn is_canceled(&self) -> bool {
        self.cancel
            .as_ref()
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(false)
    }
}

fn report_fix_ids(dir: &Path) -> Result<(String, Vec<String>)> {
    let json = dir.join(crate::report::JSON_NAME);
    let report =
        crate::report::read_json(&json).with_context(|| format!("read {}", json.display()))?;
    let mut ids: Vec<String> = Vec::new();
    for f in report.findings() {
        if let Some(id) = &f.fix {
            if steps::find(id).is_some() && !ids.contains(id) {
                ids.push(id.clone());
            }
        }
    }
    Ok((report.meta.run_id.clone(), ids))
}

/// Works out which fixes to run: an explicit `only` list wins; otherwise the fix ids of the newest
/// scan report (or `report_dir`) are filtered by group.
pub fn select_fixes(opts: &FixOptions) -> Result<(Option<String>, Vec<&'static steps::FixDef>)> {
    if let Some(ids) = &opts.only {
        let mut v: Vec<&'static steps::FixDef> = Vec::new();
        for id in ids {
            let id = id.trim();
            if id.is_empty() {
                continue;
            }
            match steps::find(id) {
                Some(d) => {
                    if !v.iter().any(|x| x.id == d.id) {
                        v.push(d);
                    }
                }
                None => bail!("{} {}", t!("未知的修复编号：", "unknown fix id:"), id),
            }
        }
        return Ok((None, v));
    }
    let dir = match &opts.report_dir {
        Some(d) => {
            if d.join(crate::report::JSON_NAME).is_file() {
                d.clone()
            } else if d.is_file() {
                d.parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| d.clone())
            } else {
                d.clone()
            }
        }
        None => {
            let dirs = paths::list_run_dirs();
            match dirs.into_iter().find(|d| d.join(crate::report::JSON_NAME).is_file()) {
                Some(d) => d,
                None => bail!("{}", t!("没有找到体检报告（请先运行体检，或用 --report 指定 report.json）。", "No scan report found (run a scan first, or pass --report with a report.json).")),
            }
        }
    };
    let (scan_id, ids) = report_fix_ids(&dir)?;
    if ids.is_empty() {
        return Ok((Some(scan_id), vec![]));
    }
    let group = opts.group.to_ascii_lowercase();
    let want_group = |g: Group| -> bool {
        match group.as_str() {
            "all" => true,
            "confirm" => g == Group::Confirm,
            _ => g == Group::Recommended,
        }
    };
    let v: Vec<&'static steps::FixDef> = ids
        .iter()
        .filter_map(|id| steps::find(id))
        .filter(|d| want_group(d.group))
        .collect();
    Ok((Some(scan_id), v))
}

fn write_manifest(dir: &Path, report: &FixRunReport) {
    if let Ok(text) = serde_json::to_string_pretty(report) {
        let _ = std::fs::write(dir.join("manifest.json"), text);
    }
}

/// Writes `journal.sha256` next to the journal once a fix run has finished, so a later `undo`
/// can tell whether the journal was changed in between.
fn seal_journal(dir: &Path) {
    let journal = dir.join("journal.jsonl");
    if !journal.is_file() {
        return;
    }
    match crate::fim::sha256_file(&journal) {
        Ok(hex) => {
            if let Err(e) = std::fs::write(dir.join("journal.sha256"), format!("{hex}\n")) {
                tracing::warn!(target: crate::logging::ACTION, "cannot write journal.sha256: {e}");
            }
        }
        Err(e) => {
            tracing::warn!(target: crate::logging::ACTION, "cannot hash undo journal: {e:#}");
        }
    }
}

/// Checks the journal against its seal (`journal.sha256`). A missing seal is accepted for old
/// runs; a mismatch refuses the rollback.
pub(crate) fn verify_journal_seal(dir: &Path) -> Result<()> {
    let seal = dir.join("journal.sha256");
    if !seal.is_file() {
        return Ok(());
    }
    let expected = std::fs::read_to_string(&seal)
        .with_context(|| format!("read {}", seal.display()))?
        .trim()
        .to_string();
    if expected.is_empty() {
        bail!(
            "{}",
            tf!(
                "回滚日志校验失败（journal.sha256 为空），拒绝回滚；请检查目录归属与文件是否被篡改。",
                "Undo journal seal is empty (journal.sha256); refusing to roll back."
            )
        );
    }
    let journal = dir.join("journal.jsonl");
    if !journal.is_file() {
        bail!(
            "{}",
            tf!(
                "回滚日志校验失败（找不到 journal.jsonl），拒绝回滚。",
                "Undo journal is missing (journal.jsonl); refusing to roll back."
            )
        );
    }
    let actual =
        crate::fim::sha256_file(&journal).with_context(|| format!("hash {}", journal.display()))?;
    if !actual.eq_ignore_ascii_case(&expected) {
        bail!(
            "{}",
            tf!(
                "回滚日志校验失败（journal.sha256 不匹配），拒绝回滚；请检查目录归属与文件是否被篡改。",
                "Undo journal seal mismatch (journal.sha256); refusing to roll back."
            )
        );
    }
    Ok(())
}

/// Runs the selected fixes. Blocks until done; progress is reported through `progress` and `tx`.
pub fn run_fix(
    opts: &FixOptions,
    progress: &SharedProgress,
    tx: &Sender<Event>,
) -> Result<FixRunReport> {
    use crate::logging::ACTION;
    let (scan_id, defs) = select_fixes(opts)?;
    let run_id = opts
        .run_id
        .clone()
        .unwrap_or_else(|| paths::new_run_id("fix-"));
    let undo_dir = paths::undo_root().join(&run_id);
    let undo_text = undo_dir.to_string_lossy().to_string();
    let started = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mode = if opts.dry_run { "dry_run" } else { "apply" };
    let verb = if opts.dry_run {
        t!("修复演练", "fix dry-run")
    } else {
        t!("修复", "fix")
    };
    let total = defs.len();
    // Warn once when the machine is domain-joined or MDM-managed: local fixes may be overridden.
    if let Some(hint) = crate::sys::sysinfo::managed_environment_hint() {
        tracing::info!(target: ACTION, "{}", tf!("受管环境提示：{}", "Managed environment: {}", hint));
    }
    tracing::info!(target: ACTION, "{}", tf!("开始{mode} {run_id}：共 {n} 项", "Starting {mode} {run_id}: {n} step(s)", mode = verb, run_id = run_id, n = total));
    if !opts.dry_run {
        if cfg!(test) {
            let _ = std::fs::create_dir_all(&undo_dir);
        } else {
            crate::sys::security::ensure_private_dir(&undo_dir)
                .with_context(|| format!("create {}", undo_dir.display()))?;
        }
        let initial = FixRunReport {
            run_id: run_id.clone(),
            mode: mode.to_string(),
            based_on: scan_id.clone(),
            steps: vec![],
            started: started.clone(),
            finished: String::new(),
            reboot_required: false,
            undo_dir: Some(undo_text.clone()),
            undoable: false,
            canceled: false,
        };
        write_manifest(&undo_dir, &initial);
    }
    {
        let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
        p.phase = Phase::Fixing;
        p.total = total;
        p.done = 0;
        p.total_weight = total as u32;
        p.done_weight = 0;
        p.running.clear();
        p.started = Some(Instant::now());
    }
    let _ = tx.send(Event::FixStart {
        run_id: run_id.clone(),
        total,
    });

    crate::sys::com::init_thread();
    let mut results: Vec<StepResult> = Vec::new();
    let mut any_reboot = false;
    let mut any_undoable = false;
    let mut canceled = false;
    let (mut n_changed, mut n_already, mut n_failed, mut n_planned) =
        (0usize, 0usize, 0usize, 0usize);

    for (i, def) in defs.iter().enumerate() {
        if opts.is_canceled() {
            canceled = true;
            for remaining in &defs[i..] {
                let title = (remaining.title)();
                results.push(StepResult {
                    id: remaining.id.to_string(),
                    title,
                    status: StepStatus::Skipped,
                    summary: t!(
                        "已取消（当前步骤完成后停止）",
                        "cancelled (stopped after the current step)"
                    ),
                    detail: vec![],
                    reboot_required: false,
                });
            }
            tracing::info!(target: ACTION, "{}", tf!("已取消：剩余 {n} 项未执行", "Cancelled: {n} step(s) not run", n = defs.len() - i));
            break;
        }
        let title = (def.title)();
        {
            let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
            p.running.push(RunningItem {
                id: def.id,
                title: title.clone(),
                domain: crate::model::Domain::SystemSecurity,
            });
        }
        let _ = tx.send(Event::FixStepStart {
            index: i + 1,
            total,
            id: def.id.to_string(),
            title: title.clone(),
        });

        let mut c = FixCtx::new(opts.dry_run, &undo_dir)?;
        let r = (def.run)(&mut c);
        let (status, summary) = match r {
            Err(e) => {
                let msg = format!("{e:#}");
                c.log(format!("ERROR: {msg}"));
                (StepStatus::Failed, msg)
            }
            Ok(()) => {
                if opts.dry_run {
                    if c.planned > 0 {
                        (
                            StepStatus::Planned,
                            tf!(
                                "演练：将执行 {n} 处修改",
                                "dry-run: {n} change(s) planned",
                                n = c.planned
                            ),
                        )
                    } else {
                        (StepStatus::AlreadyOk, t!("无需修改", "nothing to change"))
                    }
                } else if c.changed > 0 {
                    if c.reboot {
                        (
                            StepStatus::NeedsReboot,
                            tf!(
                                "已完成 {n} 处修改，重启后生效",
                                "{n} change(s) done, takes effect after reboot",
                                n = c.changed
                            ),
                        )
                    } else {
                        (
                            StepStatus::Applied,
                            tf!(
                                "已完成 {n} 处修改",
                                "{n} change(s) completed",
                                n = c.changed
                            ),
                        )
                    }
                } else {
                    (StepStatus::AlreadyOk, t!("无需修改", "nothing to change"))
                }
            }
        };
        match status {
            StepStatus::Applied | StepStatus::NeedsReboot => {
                n_changed += 1;
                if def.reversible() {
                    any_undoable = true;
                }
            }
            StepStatus::AlreadyOk => n_already += 1,
            StepStatus::Planned => n_planned += 1,
            StepStatus::Failed => n_failed += 1,
            StepStatus::Skipped => {}
        }
        any_reboot |= c.reboot;
        tracing::info!(target: ACTION, "[{}/{}] {} → {}", i + 1, total, title, status.name());
        for l in &c.lines {
            tracing::info!(target: ACTION, "    {l}");
        }
        if matches!(
            status,
            StepStatus::Failed | StepStatus::AlreadyOk | StepStatus::Planned
        ) {
            tracing::info!(target: ACTION, "    {}", summary);
        }
        {
            let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
            p.running.retain(|x| x.id != def.id);
            p.done += 1;
            p.done_weight += 1;
        }
        let _ = tx.send(Event::FixStepDone {
            index: i + 1,
            total,
            id: def.id.to_string(),
            title: title.clone(),
            status: status.name(),
            summary: summary.clone(),
            reboot: c.reboot,
        });
        results.push(StepResult {
            id: def.id.to_string(),
            title,
            status,
            summary,
            detail: c.lines.clone(),
            reboot_required: c.reboot,
        });
    }

    let finished = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let report = FixRunReport {
        run_id: run_id.clone(),
        mode: mode.to_string(),
        based_on: scan_id,
        steps: results,
        started,
        finished,
        reboot_required: any_reboot,
        undo_dir: if opts.dry_run { None } else { Some(undo_text) },
        undoable: any_undoable,
        canceled,
    };
    if !opts.dry_run {
        write_manifest(&undo_dir, &report);
        seal_journal(&undo_dir);
    }
    if let Ok(dir) = paths::make_run_dir(&run_id) {
        if let Ok(text) = serde_json::to_string_pretty(&report) {
            let _ = std::fs::write(dir.join("fix_report.json"), text);
        }
    }
    {
        let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
        if canceled {
            p.done = total;
            p.done_weight = total as u32;
        }
        p.phase = Phase::FixDone;
        p.running.clear();
    }
    tracing::info!(
        target: ACTION,
        "{}",
        tf!(
            "{verb}结束：已修改 {a} 项，无需处理 {b} 项，失败 {f} 项{reboot}",
            "{verb} finished: {a} changed, {b} already ok, {f} failed{reboot}",
            verb = verb,
            a = n_changed,
            b = n_already,
            f = n_failed,
            reboot = if any_reboot { tf!("，有修改需要重启后生效", "; some changes need a reboot to take effect") } else { String::new() }
        )
    );
    if opts.dry_run && n_planned > 0 {
        tracing::info!(target: ACTION, "{}", tf!("演练结束：{n} 项将发生修改（未改动系统）", "Dry run finished: {n} step(s) would change something (nothing was modified)", n = n_planned));
    }
    if !opts.dry_run && any_undoable {
        tracing::info!(target: ACTION, "{}", tf!("回滚编号：{id}（NetSafe undo --id {id} 可撤销本次全部修改）", "Undo id: {id} (run 'NetSafe undo --id {id}' to roll everything back)", id = run_id));
    } else if !opts.dry_run && n_changed > 0 {
        tracing::info!(target: ACTION, "{}", t!("本次只有单向操作（病毒库更新 / 更新安装），没有可回滚的修改。", "Only one-way operations ran (signature update / update installation); there is nothing to roll back."));
    }
    let _ = tx.send(Event::FixDone(Box::new(report.clone())));
    Ok(report)
}

// ---------------------------------------------------------------------------------------------
// Undo
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UndoLine {
    pub index: usize,
    pub ok: bool,
    pub op: String,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct UndoReport {
    pub run_id: String,
    pub lines: Vec<UndoLine>,
    pub failed: usize,
}

pub fn op_name(op: &UndoOp) -> &'static str {
    match op {
        UndoOp::Reg { .. } => "registry",
        UndoOp::ServiceStart { .. } => "service start",
        UndoOp::FirewallRule { .. } => "firewall rule",
        UndoOp::FwRuleRemove { .. } => "firewall block rule",
        UndoOp::FwProfile { .. } => "firewall profile",
        UndoOp::FileAcl { .. } => "file ACL",
        UndoOp::FileMove { .. } => "file quarantine",
        UndoOp::FileRestore { .. } => "file restore",
        UndoOp::Audit { .. } => "audit policy",
        UndoOp::LogSize { .. } => "log size",
        UndoOp::FwLog { .. } => "firewall logging",
        UndoOp::SecPolBackup { .. } => "security policy",
        UndoOp::DismFeature { .. } => "windows feature",
        UndoOp::UserFlags { .. } => "user flags",
        UndoOp::Note { .. } => "note",
    }
}

#[derive(Clone, Debug)]
pub struct UndoSummary {
    pub run_id: String,
    pub when: String,
    pub based_on: String,
    pub entries: usize,
    pub reboot: bool,
    /// Already rolled back, or nothing was changed in that run.
    pub undone: bool,
}

fn count_journal(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join("journal.jsonl"))
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0)
}

/// All fix runs that left an undo directory, newest first.
pub fn list_undo_runs() -> Vec<UndoSummary> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(paths::undo_root()) {
        Ok(r) => r,
        Err(_) => return out,
    };
    for e in rd.flatten() {
        let dir = e.path();
        if !dir.is_dir() {
            continue;
        }
        let run_id = e.file_name().to_string_lossy().to_string();
        if !paths::valid_run_id(&run_id) {
            continue;
        }
        let manifest: Option<FixRunReport> = std::fs::read_to_string(dir.join("manifest.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        let entries = count_journal(&dir);
        let undone = dir.join("undone.txt").is_file()
            || !dir.join("journal.jsonl").is_file()
            || entries == 0;
        let (when, based_on, reboot) = match &manifest {
            Some(m) => (
                m.started.clone(),
                m.based_on.clone().unwrap_or_default(),
                m.reboot_required,
            ),
            None => (String::new(), String::new(), false),
        };
        out.push(UndoSummary {
            run_id,
            when,
            based_on,
            entries,
            reboot,
            undone,
        });
    }
    out.sort_by(|a, b| b.run_id.cmp(&a.run_id));
    out
}

/// Replays a run's journal in reverse. When every entry succeeds the journal is renamed so the run
/// cannot be rolled back twice; with failures the journal stays for a retry.
pub fn run_undo(run_id: &str) -> Result<UndoReport> {
    use crate::logging::ACTION;
    if !paths::valid_run_id(run_id) {
        bail!(
            "{}",
            tf!("无效的修复运行号：{}", "Invalid fix run id: {}", run_id)
        );
    }
    let dir = paths::undo_root().join(run_id);
    if !dir.is_dir() {
        bail!(
            "{}",
            tf!(
                "找不到回滚目录：{}",
                "Undo directory not found: {}",
                dir.display()
            )
        );
    }
    if !crate::sys::security::dir_is_trusted(&dir) {
        bail!(
            "{}",
            tf!(
                "回滚目录归属/权限异常（应为 SYSTEM 或 Administrators 独占），拒绝回滚：{}",
                "Undo directory ownership/ACL is not trusted (must be SYSTEM/Administrators only); refusing to roll back: {}",
                dir.display()
            )
        );
    }
    if dir.join("undone.txt").is_file() || !dir.join("journal.jsonl").is_file() {
        bail!(
            "{}",
            tf!(
                "{} 已经回滚过，或者没有可回滚的记录。",
                "{} has already been rolled back, or has no journal.",
                run_id
            )
        );
    }
    if !dir.join("journal.sha256").is_file() {
        tracing::warn!(
            target: ACTION,
            "{}",
            tf!(
                "该回滚目录没有 journal.sha256（旧版本或未封存）；继续回滚，但请确认目录来源可信。",
                "This undo directory has no journal.sha256 (legacy or unsealed run); rolling back, but verify the directory's origin."
            )
        );
    }
    verify_journal_seal(&dir)?;
    let journal = dir.join("journal.jsonl");
    let text = std::fs::read_to_string(&journal)?;
    let mut ops: Vec<UndoOp> = Vec::new();
    let mut bad = 0usize;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        match serde_json::from_str::<UndoOp>(line) {
            Ok(op) => ops.push(op),
            Err(e) => {
                bad += 1;
                tracing::warn!(target: ACTION, "undo journal line could not be parsed: {e}");
            }
        }
    }
    let total = ops.len();
    tracing::info!(target: ACTION, "{}", tf!("开始回滚 {run_id}：共 {n} 条记录（按写入的逆序还原）", "Rolling back {run_id}: {n} journal entries (newest first)", run_id = run_id, n = total));
    crate::sys::com::init_thread();
    let mut fw: Option<crate::sys::fw::Fw> = None;
    let mut lines = Vec::new();
    let mut failed = 0usize;
    for (i, op) in ops.iter().enumerate().rev() {
        let res = apply_undo_op(op, &dir, &mut fw);
        let (ok, msg) = match res {
            Ok(m) => (true, m),
            Err(e) => {
                failed += 1;
                (false, format!("{e:#}"))
            }
        };
        if ok {
            tracing::info!(target: ACTION, "[{}/{}] {}", i + 1, total, msg);
        } else {
            tracing::warn!(target: ACTION, "[{}/{}] {}: {}", i + 1, total, t!("回滚失败", "undo failed"), msg);
        }
        lines.push(UndoLine {
            index: i + 1,
            ok,
            op: op_name(op).to_string(),
            message: msg,
        });
    }
    if failed == 0 {
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
        let _ = std::fs::rename(&journal, dir.join(format!("journal.undone-{stamp}.jsonl")));
        let _ = std::fs::write(
            dir.join("undone.txt"),
            format!(
                "undone at {}\n{total} entries restored\n",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
            ),
        );
        tracing::info!(target: ACTION, "{}", tf!("回滚完成：{total} 条记录已全部还原", "Rollback complete: all {total} entries restored", total = total));
    } else {
        tracing::warn!(
            target: ACTION,
            "{}",
            tf!("回滚结束，但有 {failed} 条记录失败（journal 已保留，可再次执行 undo 重试）", "Rollback finished with {failed} failed entries (the journal is kept; run undo again to retry)", failed = failed)
        );
    }
    if bad > 0 {
        tracing::warn!(target: ACTION, "{}", tf!("有 {bad} 行无法解析的记录被忽略", "{bad} unreadable journal lines were ignored", bad = bad));
    }
    Ok(UndoReport {
        run_id: run_id.to_string(),
        lines,
        failed,
    })
}

// ---------------------------------------------------------------------------------------------
// Command line glue (called from cli.rs)
// ---------------------------------------------------------------------------------------------

pub fn cli_fix(a: &crate::cli::FixArgs) -> Result<i32> {
    let only = a.only.as_ref().map(|s| {
        s.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect::<Vec<String>>()
    });
    let run_id = paths::new_run_id("fix-");
    let dir = if a.dry_run {
        None
    } else {
        paths::make_run_dir(&run_id).ok()
    };
    crate::logging::init(dir.as_deref(), true, false);
    let opts = FixOptions {
        dry_run: a.dry_run,
        only,
        group: a.group.clone(),
        report_dir: a.report.clone(),
        run_id: Some(run_id),
        cancel: None,
    };
    let (_, defs) = select_fixes(&opts)?;
    if defs.is_empty() {
        println!(
            "{}",
            t!(
                "没有选中任何修复项（当前范围内没有对应的体检发现）。可用 --group confirm|all 或 --only <编号> 指定。",
                "No fixes selected (no matching findings in the current scope). Use --group confirm|all or --only <id>."
            )
        );
        return Ok(0);
    }
    println!(
        "{}",
        tf!(
            "选中的修复项（{n} 项）：",
            "Selected fixes ({n}):",
            n = defs.len()
        )
    );
    for (i, d) in defs.iter().enumerate() {
        let one_way = if d.one_way() {
            t!("（单向操作，不可回滚）", " (one-way, not reversible)")
        } else {
            String::new()
        };
        println!(
            "  {:2}. {} [{}]{} — {}",
            i + 1,
            d.id,
            d.group.id(),
            one_way,
            (d.title)()
        );
    }
    if a.dry_run {
        println!(
            "{}",
            t!(
                "（演练模式：不会改动系统）",
                "(dry-run: nothing will be changed)"
            )
        );
    } else if !a.yes {
        print!(
            "{}",
            t!(
                "输入 y 回车继续执行，其它键取消：",
                "Type y and press Enter to apply, anything else cancels: "
            )
        );
        let _ = std::io::stdout().flush();
        let mut s = String::new();
        std::io::stdin().read_line(&mut s)?;
        if !s.trim().eq_ignore_ascii_case("y") {
            println!("{}", t!("已取消。", "Cancelled."));
            return Ok(0);
        }
    }
    let progress: SharedProgress = Arc::new(std::sync::Mutex::new(crate::engine::Progress::new()));
    let (tx, rx) = std::sync::mpsc::channel::<Event>();
    let p2 = progress.clone();
    let o2 = opts.clone();
    let worker = std::thread::spawn(move || run_fix(&o2, &p2, &tx));
    let mut report: Option<FixRunReport> = None;
    let mut fatal: Option<String> = None;
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Event::FixDone(r)) => report = Some(*r),
            Ok(Event::Fatal(e)) => fatal = Some(e),
            Ok(_) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if report.is_some() || fatal.is_some() {
            break;
        }
    }
    match worker.join() {
        Ok(Ok(r)) => report = Some(r),
        Ok(Err(e)) => fatal = Some(format!("{e:#}")),
        Err(_) => fatal = Some(t!("修复线程异常退出", "the fix worker thread aborted")),
    }
    if let Some(e) = fatal {
        bail!("{e}");
    }
    let report = report.context("the fix run produced no report")?;
    let failed = report
        .steps
        .iter()
        .filter(|s| s.status == StepStatus::Failed)
        .count();
    if !a.dry_run {
        if let Some(d) = &dir {
            println!(
                "{} {}",
                t!("修复报告:", "Fix report:"),
                d.join("fix_report.json").display()
            );
        }
        if report.undoable {
            println!("{} {}", t!("回滚编号:", "Undo id:"), report.run_id);
        } else if report
            .steps
            .iter()
            .any(|s| s.status == StepStatus::Applied || s.status == StepStatus::NeedsReboot)
        {
            println!("{}", t!("本次只有单向操作（病毒库更新 / 更新安装），没有可回滚的修改。", "Only one-way operations ran (signature update / update installation); there is nothing to roll back."));
        }
    }
    Ok(if failed > 0 { 1 } else { 0 })
}

pub fn cli_undo(a: &crate::cli::UndoArgs) -> Result<i32> {
    crate::logging::init(None, true, false);
    let runs = list_undo_runs();
    let list_only = a.list || (a.id.is_none() && !a.last);
    if list_only {
        if runs.is_empty() {
            println!(
                "{}",
                t!("没有可回滚的修复运行。", "No fix runs to roll back.")
            );
            return Ok(0);
        }
        println!(
            "{}",
            t!("修复运行（回滚记录）：", "Fix runs (undo journals):")
        );
        for r in &runs {
            println!(
                "  {}  {}  {}  entries={}  {}",
                r.run_id,
                if r.when.is_empty() {
                    "-"
                } else {
                    r.when.as_str()
                },
                if r.undone {
                    "已回滚/无修改"
                } else {
                    "可回滚"
                },
                r.entries,
                if r.based_on.is_empty() {
                    String::new()
                } else {
                    format!("(based on {})", r.based_on)
                }
            );
        }
        return Ok(0);
    }
    if let Some(id) = &a.id {
        if !paths::valid_run_id(id) {
            bail!(
                "{}",
                tf!("无效的修复运行号：{}", "Invalid fix run id: {}", id)
            );
        }
    }
    let run_id = match &a.id {
        Some(id) => id.clone(),
        None => match runs.iter().find(|r| !r.undone) {
            Some(r) => r.run_id.clone(),
            None => {
                println!(
                    "{}",
                    t!("没有可回滚的修复运行。", "No fix run to roll back.")
                );
                return Ok(0);
            }
        },
    };
    if !a.yes {
        print!("{}", tf!("将回滚 {run_id}（逆序还原其 journal 中的全部修改）。输入 y 回车继续：", "This will roll back {run_id} (replaying its journal in reverse). Type y and press Enter: ", run_id = run_id));
        let _ = std::io::stdout().flush();
        let mut s = String::new();
        std::io::stdin().read_line(&mut s)?;
        if !s.trim().eq_ignore_ascii_case("y") {
            println!("{}", t!("已取消。", "Cancelled."));
            return Ok(0);
        }
    }
    let rep = run_undo(&run_id)?;
    if rep.failed == 0 {
        println!(
            "{}",
            tf!(
                "回滚完成：{} 条记录已还原。",
                "Rollback complete: {} entries restored.",
                rep.lines.len()
            )
        );
        Ok(0)
    } else {
        println!(
            "{}",
            tf!(
                "回滚结束，但有 {} 条失败（journal 已保留，可重试）。",
                "Rollback finished with {} failed entries (journal kept for a retry).",
                rep.failed
            )
        );
        Ok(1)
    }
}

/// `FixDef` re-export for UIs that want the catalogue.
pub fn catalogue() -> &'static [steps::FixDef] {
    FIXES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_ids_are_unique_and_resolvable() {
        let mut seen = std::collections::HashSet::new();
        for f in FIXES {
            assert!(seen.insert(f.id), "duplicate fix id {}", f.id);
            assert!(steps::find(f.id).is_some());
            let _ = (f.title)();
        }
        assert!(steps::find("nope").is_none());
    }

    #[test]
    fn canceled_fix_run_marks_remaining_steps_skipped() {
        let cancel = Arc::new(AtomicBool::new(true));
        let opts = FixOptions {
            dry_run: true,
            only: Some(vec!["ps_logging".into(), "wdigest_off".into()]),
            cancel: Some(cancel),
            ..Default::default()
        };
        let progress: SharedProgress =
            Arc::new(std::sync::Mutex::new(crate::engine::Progress::new()));
        let (tx, _rx) = std::sync::mpsc::channel();
        let rep = run_fix(&opts, &progress, &tx).expect("canceled fix run");
        assert!(rep.canceled);
        assert_eq!(rep.steps.len(), 2);
        assert!(rep.steps.iter().all(|s| s.status == StepStatus::Skipped));
        assert!(!rep.undoable);
    }

    #[test]
    fn run_undo_rejects_path_traversal_ids() {
        for bad in ["../x", "a/b", r"a\b", "..", ""] {
            let err = run_undo(bad).expect_err("bad run id must be rejected");
            let msg = format!("{err:#}");
            assert!(msg.contains("Invalid") || msg.contains("无效"), "{msg}");
        }
    }

    #[test]
    fn verify_journal_seal_accepts_missing_and_rejects_tampered() {
        let dir = std::env::temp_dir().join(format!("netsafe-seal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // no seal at all: accepted (legacy run)
        verify_journal_seal(&dir).expect("missing seal accepted");
        let journal = dir.join("journal.jsonl");
        std::fs::write(&journal, "{\"op\":\"note\",\"text\":\"a\"}\n").unwrap();
        // seal written for the current content: accepted
        let hex = crate::fim::sha256_file(&journal).unwrap();
        std::fs::write(dir.join("journal.sha256"), format!("{hex}\n")).unwrap();
        verify_journal_seal(&dir).expect("matching seal accepted");
        // journal changed after sealing: rejected
        std::fs::write(&journal, "{\"op\":\"note\",\"text\":\"b\"}\n").unwrap();
        let err = verify_journal_seal(&dir).expect_err("tampered journal rejected");
        assert!(format!("{err:#}").contains("journal.sha256"), "{err:#}");
        // seal present but journal missing: rejected
        let _ = std::fs::remove_file(&journal);
        assert!(verify_journal_seal(&dir).is_err());
        // empty seal: rejected
        std::fs::write(&journal, "x\n").unwrap();
        std::fs::write(dir.join("journal.sha256"), "  \n").unwrap();
        assert!(verify_journal_seal(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_undo_rejects_bad_id_before_prompting() {
        let a = crate::cli::UndoArgs {
            id: Some("../x".into()),
            last: false,
            list: false,
            yes: false,
        };
        let err = cli_undo(&a).expect_err("bad id must be rejected before the prompt");
        assert!(format!("{err:#}").contains("Invalid") || format!("{err:#}").contains("无效"));
    }
}
