//! egui application: Scan / Fix / Undo tabs, real progress bar with the currently processed
//! checks, findings browser, fix selection with dry run and confirmation, undo list, and a live
//! activity log at the bottom.
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use eframe::egui::{self, Color32, RichText};

use crate::engine::{self, Event, Progress, ScanOptions, SharedProgress};
use crate::fix::steps::{FixDef, Group};
use crate::fix::{self, FixOptions, FixRunReport, StepStatus, UndoSummary};
use crate::i18n::{self, Lang};
use crate::logging::{self, LogBuffer, Logger, ACTION};
use crate::model::{ScanReport, Severity, Tier};
use crate::paths;
use crate::settings::Settings;
use crate::{t, tf};

const C_CRIT: Color32 = Color32::from_rgb(255, 105, 125);
const C_HIGH: Color32 = Color32::from_rgb(255, 138, 101);
const C_MED: Color32 = Color32::from_rgb(255, 193, 94);
const C_LOW: Color32 = Color32::from_rgb(130, 177, 255);
const C_INFO: Color32 = Color32::from_rgb(165, 175, 190);
const C_OK: Color32 = Color32::from_rgb(105, 205, 145);
const C_ERR: Color32 = Color32::from_rgb(205, 140, 210);
const C_MUTED: Color32 = Color32::from_rgb(150, 158, 170);

fn sev_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => C_CRIT,
        Severity::High => C_HIGH,
        Severity::Medium => C_MED,
        Severity::Low => C_LOW,
        Severity::Info => C_INFO,
        Severity::Ok => C_OK,
        Severity::Skipped => C_MUTED,
        Severity::Error => C_ERR,
    }
}

fn open_in_explorer(p: &std::path::Path) {
    let _ = std::process::Command::new("explorer").arg(p).spawn();
}

fn phase_text(p: engine::Phase) -> String {
    match p {
        engine::Phase::Idle => t!("空闲", "idle"),
        engine::Phase::Scanning => t!("正在体检", "scanning"),
        engine::Phase::ScanDone => t!("体检完成", "scan finished"),
        engine::Phase::Fixing => t!("正在修复", "fixing"),
        engine::Phase::FixDone => t!("修复完成", "fix finished"),
    }
}

pub fn run() -> anyhow::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 780.0])
            .with_min_inner_size([920.0, 620.0])
            .with_title("NetSafe"),
        ..Default::default()
    };
    let mut fonts = egui::FontDefinitions::default();
    let cjk_font_missing = !load_system_fonts(&mut fonts);
    eframe::run_native(
        "NetSafe",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_fonts(fonts);
            // The colour palette is designed for a dark console-like surface.
            let mut visuals = egui::Visuals::dark();
            visuals.panel_fill = Color32::from_rgb(23, 26, 32);
            visuals.window_fill = Color32::from_rgb(28, 32, 39);
            visuals.extreme_bg_color = Color32::from_rgb(16, 18, 23);
            cc.egui_ctx.set_visuals(visuals);
            let mut style = (*cc.egui_ctx.style()).clone();
            style
                .text_styles
                .insert(egui::TextStyle::Body, egui::FontId::proportional(15.0));
            style
                .text_styles
                .insert(egui::TextStyle::Button, egui::FontId::proportional(15.0));
            cc.egui_ctx.set_style(style);
            Ok(Box::new(App::new(cjk_font_missing)))
        }),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Adds the Chinese UI font of Windows (Microsoft YaHei) for the CJK glyphs egui does not ship.
/// Returns false when no CJK font could be loaded (the UI then shows a warning banner).
fn load_system_fonts(fonts: &mut egui::FontDefinitions) -> bool {
    let candidates = [
        "msyh.ttc",
        "msyh.ttf",
        "simhei.ttf",
        "simsun.ttc",
        "Deng.ttf",
    ];
    let fonts_dir = format!(r"{}\Fonts", crate::sys::sysinfo::windows_dir());
    for name in candidates {
        let path = std::path::Path::new(&fonts_dir).join(name);
        if let Ok(data) = std::fs::read(&path) {
            let mut fd = egui::FontData::from_owned(data);
            fd.index = 0;
            fonts
                .font_data
                .insert("system_cjk".to_string(), std::sync::Arc::new(fd));
            for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts
                    .families
                    .entry(family)
                    .or_default()
                    .push("system_cjk".to_string());
            }
            return true;
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Scan,
    Fix,
    Undo,
    History,
}

struct HistoryItem {
    run_id: String,
    dir: PathBuf,
    when: String,
    score: Option<i32>,
    issues: Option<usize>,
    canceled: bool,
    has_html: bool,
}

enum HistoryAction {
    Load(usize),
    OpenHtml(usize),
    OpenDir(usize),
}

struct FixItem {
    def: &'static FixDef,
    checked: bool,
    in_report: bool,
    live: Option<String>,
}

pub struct App {
    _logger: Logger,
    progress: SharedProgress,
    action_log: LogBuffer,
    tx: Sender<Event>,
    rx: Receiver<Event>,
    busy: bool,
    cancel: Arc<AtomicBool>,
    elevated: bool,
    tab: Tab,
    // scan page
    fast: bool,
    deep: bool,
    days: u32,
    report: Option<ScanReport>,
    report_dir: Option<PathBuf>,
    filter: Option<Severity>,
    show_ok: bool,
    search: String,
    // fix page
    fix_items: Vec<FixItem>,
    fix_result: Option<FixRunReport>,
    fix_is_dry: bool,
    confirm_apply: bool,
    // undo page
    undo_runs: Vec<UndoSummary>,
    confirm_undo: Option<String>,
    undo_note: Option<(String, bool)>,
    // history page
    history: Vec<HistoryItem>,
    // generic message banner: (text, ok)
    notice: Option<(String, bool)>,
    /// Last persisted settings; `update` writes the file when the current values differ.
    saved_settings: Settings,
    /// True when Windows has no CJK font that egui could load.
    cjk_font_missing: bool,
    /// Test hook: with NETSAFE_GUI_AUTOSCAN=1 in the environment the first frame starts a scan.
    pending_autoscan: bool,
}

impl App {
    fn new(cjk_font_missing: bool) -> App {
        let logger = logging::init(None, false, false);
        let (tx, rx) = std::sync::mpsc::channel();
        let saved = Settings::load();
        if let Some(l) = saved.lang.as_deref().and_then(i18n::parse_lang) {
            i18n::set_lang(l);
        }
        let fix_items = fix::catalogue()
            .iter()
            .map(|d| FixItem {
                def: d,
                checked: false,
                in_report: false,
                live: None,
            })
            .collect();
        let mut app = App {
            action_log: logger.action_buffer.clone(),
            _logger: logger,
            progress: std::sync::Arc::new(Mutex::new(Progress::new())),
            tx,
            rx,
            busy: false,
            cancel: Arc::new(AtomicBool::new(false)),
            elevated: crate::sys::sysinfo::is_elevated(),
            tab: Tab::Scan,
            fast: saved.fast,
            deep: saved.deep,
            days: saved.days,
            report: None,
            report_dir: None,
            filter: None,
            show_ok: saved.show_ok,
            search: String::new(),
            fix_items,
            fix_result: None,
            fix_is_dry: false,
            confirm_apply: false,
            undo_runs: fix::list_undo_runs(),
            confirm_undo: None,
            undo_note: None,
            history: Vec::new(),
            notice: None,
            saved_settings: saved,
            cjk_font_missing,
            pending_autoscan: std::env::var_os("NETSAFE_GUI_AUTOSCAN").is_some(),
        };
        app.refresh_history();
        app
    }

    fn current_settings(&self) -> Settings {
        let lang = Some(if i18n::zh() {
            "zh".to_string()
        } else {
            "en".to_string()
        });
        Settings {
            fast: self.fast,
            deep: self.deep,
            days: self.days.clamp(1, 90),
            lang,
            show_ok: self.show_ok,
        }
    }

    /// Saves changed GUI preferences (`%APPDATA%\NetSafe\settings.json`).
    fn persist_settings(&mut self) {
        let cur = self.current_settings();
        if cur != self.saved_settings {
            if let Err(e) = cur.save() {
                tracing::debug!("settings save failed: {e}");
            }
            self.saved_settings = cur;
        }
    }

    fn refresh_history(&mut self) {
        let mut out = Vec::new();
        for dir in paths::list_run_dirs() {
            if out.len() >= 60 {
                break;
            }
            let run_id = dir
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if !paths::valid_run_id(&run_id) {
                continue;
            }
            let json = dir.join(crate::report::JSON_NAME);
            // fix-* directories hold fix reports, not scan reports; the History tab lists scans.
            if !json.is_file() {
                continue;
            }
            let parsed = crate::report::read_json(&json).ok();
            let (when, score, issues, canceled) = match &parsed {
                Some(r) => (
                    r.meta.started.clone(),
                    Some(r.score()),
                    Some(r.issue_count()),
                    r.meta.canceled,
                ),
                None => (String::new(), None, None, false),
            };
            out.push(HistoryItem {
                run_id,
                has_html: dir.join(crate::report::HTML_NAME).is_file(),
                dir,
                when,
                score,
                issues,
                canceled,
            });
        }
        self.history = out;
    }

    fn refresh_fix_items(&mut self) {
        let mut ids: Vec<String> = Vec::new();
        if let Some(rep) = &self.report {
            for f in rep.findings() {
                if let Some(id) = &f.fix {
                    if !ids.contains(id) {
                        ids.push(id.clone());
                    }
                }
            }
        }
        for it in &mut self.fix_items {
            it.live = None;
            it.in_report = ids.iter().any(|x| x == it.def.id);
            it.checked = it.in_report && it.def.group == Group::Recommended;
        }
    }

    fn refresh_undo_runs(&mut self) {
        self.undo_runs = fix::list_undo_runs();
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                Event::ScanStart { .. } => {
                    self.report = None;
                    self.report_dir = None;
                }
                Event::CheckStart { .. } | Event::CheckDone(_) => {}
                Event::ScanDone(rep) => {
                    let report = *rep;
                    let dir = paths::report_root().join(&report.meta.run_id);
                    let _ = std::fs::create_dir_all(&dir);
                    match crate::report::write_all(&dir, &report) {
                        Ok(_) => {
                            tracing::info!(target: ACTION, "{}: {}", t!("报告已生成", "report written"), dir.display());
                            self.report_dir = Some(dir);
                        }
                        Err(e) => {
                            self.notice = Some((
                                tf!("写入报告失败：{e:#}", "writing the report failed: {e:#}"),
                                false,
                            ))
                        }
                    }
                    self.report = Some(report);
                    self.busy = false;
                    self.refresh_fix_items();
                    self.refresh_history();
                }
                Event::FixStart { .. } => {}
                Event::FixStepStart { id, .. } => {
                    if let Some(it) = self.fix_items.iter_mut().find(|i| i.def.id == id) {
                        it.live = Some(t!("进行中…", "running…"));
                    }
                }
                Event::FixStepDone {
                    id,
                    status,
                    summary,
                    ..
                } => {
                    if let Some(it) = self.fix_items.iter_mut().find(|i| i.def.id == id) {
                        it.live = Some(format!("{status} — {summary}"));
                    }
                }
                Event::FixDone(rep) => {
                    let rep = *rep;
                    self.fix_is_dry = rep.mode == "dry_run";
                    for s in &rep.steps {
                        if let Some(it) = self.fix_items.iter_mut().find(|i| i.def.id == s.id) {
                            it.live = Some(format!("{} — {}", s.status.name(), s.summary));
                        }
                    }
                    self.fix_result = Some(rep);
                    self.busy = false;
                    self.refresh_undo_runs();
                }
                Event::UndoDone {
                    run_id,
                    failed,
                    total,
                    error,
                } => {
                    self.busy = false;
                    self.undo_note = Some(match error {
                        Some(e) => (e, false),
                        None if failed == 0 => (
                            tf!(
                                "回滚完成：{n} 条记录已全部还原（{id}）",
                                "Rollback complete: all {n} entries restored ({id})",
                                n = total,
                                id = run_id
                            ),
                            true,
                        ),
                        None => (
                            tf!(
                                "回滚有 {f} 条失败（回滚记录已保留，可再次尝试）",
                                "Rollback had {f} failed entries (journal kept for a retry)",
                                f = failed
                            ),
                            false,
                        ),
                    });
                    self.refresh_undo_runs();
                }
                Event::Fatal(e) => {
                    self.busy = false;
                    self.notice = Some((e, false));
                }
            }
        }
    }

    fn start_scan(&mut self) {
        if self.busy {
            return;
        }
        let run_id = paths::new_run_id("scan-");
        if let Ok(dir) = paths::make_run_dir(&run_id) {
            logging::redirect_to(&dir);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel = cancel.clone();
        let opts = ScanOptions {
            lookback_days: self.days,
            deep: self.deep,
            fast: self.fast,
            cancel: Some(cancel),
        };
        let progress = self.progress.clone();
        let tx = self.tx.clone();
        self.busy = true;
        self.notice = None;
        self.report = None;
        self.report_dir = None;
        if let Ok(mut p) = self.progress.lock() {
            *p = Progress::new();
        }
        std::thread::spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                engine::run_scan(&opts, &progress, &tx, &run_id);
            }));
            if r.is_err() {
                let _ = tx.send(Event::Fatal(
                    "internal error while scanning (panic); see debug.log".into(),
                ));
            }
        });
    }

    fn start_fix(&mut self, dry: bool) {
        if self.busy {
            return;
        }
        let ids: Vec<String> = self
            .fix_items
            .iter()
            .filter(|i| i.checked)
            .map(|i| i.def.id.to_string())
            .collect();
        if ids.is_empty() {
            self.notice = Some((
                t!("请先勾选至少一个修复项。", "Select at least one fix first.").to_string(),
                false,
            ));
            return;
        }
        let run_id = paths::new_run_id("fix-");
        if let Ok(dir) = paths::make_run_dir(&run_id) {
            logging::redirect_to(&dir);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel = cancel.clone();
        let opts = FixOptions {
            dry_run: dry,
            only: Some(ids),
            group: "recommended".into(),
            report_dir: self.report_dir.clone(),
            run_id: Some(run_id),
            cancel: Some(cancel),
        };
        let progress = self.progress.clone();
        let tx = self.tx.clone();
        self.busy = true;
        self.notice = None;
        self.fix_result = None;
        for it in &mut self.fix_items {
            it.live = None;
        }
        std::thread::spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = fix::run_fix(&opts, &progress, &tx);
            }));
            if r.is_err() {
                let _ = tx.send(Event::Fatal(
                    "internal error while fixing (panic); see debug.log".into(),
                ));
            }
        });
    }

    fn start_undo(&mut self, run_id: String) {
        if self.busy {
            return;
        }
        if !paths::valid_run_id(&run_id) {
            self.notice = Some((
                tf!("无效的回滚编号：{}", "Invalid undo id: {}", run_id),
                false,
            ));
            return;
        }
        self.busy = true;
        self.undo_note = None;
        logging::redirect_to(&paths::report_root().join(&run_id));
        let tx = self.tx.clone();
        let rid = run_id.clone();
        std::thread::spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fix::run_undo(&rid)));
            match r {
                Ok(Ok(rep)) => {
                    let _ = tx.send(Event::UndoDone {
                        run_id: rep.run_id,
                        failed: rep.failed,
                        total: rep.lines.len(),
                        error: None,
                    });
                }
                Ok(Err(e)) => {
                    let _ = tx.send(Event::UndoDone {
                        run_id,
                        failed: 1,
                        total: 0,
                        error: Some(format!("{e:#}")),
                    });
                }
                Err(_) => {
                    let _ = tx.send(Event::UndoDone {
                        run_id,
                        failed: 1,
                        total: 0,
                        error: Some("internal error during rollback (panic)".into()),
                    });
                }
            }
        });
    }

    // ------------------------------------------------------------------ UI: scan page

    fn ui_scan(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let start = egui::Button::new(RichText::new(t!("开始体检", "Start scan")).strong());
            if ui.add_enabled(!self.busy, start).clicked() {
                self.start_scan();
            }
            ui.checkbox(
                &mut self.fast,
                t!(
                    "快速模式（跳过联机更新搜索与深度文件扫描）",
                    "Fast mode (skip online update search and deep file walks)"
                ),
            );
            ui.checkbox(&mut self.deep, t!("深度文件扫描", "Deep file scan"));
            ui.add(
                egui::DragValue::new(&mut self.days)
                    .range(1..=90)
                    .prefix(t!("事件回看 ", "Events: "))
                    .suffix(t!(" 天", " days")),
            );
            if self.busy {
                ui.spinner();
                ui.label(t!("正在体检…", "scanning…"));
                if ui.button(t!("停止扫描", "Stop scan")).clicked() {
                    self.cancel.store(true, Ordering::Relaxed);
                    self.notice = Some((
                        t!(
                            "正在停止：等待当前检查完成后停止。",
                            "Stopping: will stop after the checks already running finish."
                        )
                        .to_string(),
                        true,
                    ));
                }
            }
        });

        let (phase, frac, done, total, done_w, total_w, running, elapsed, eta, cancel_requested) = {
            let p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
            (
                p.phase,
                p.fraction(),
                p.done,
                p.total,
                p.done_weight,
                p.total_weight,
                p.running.clone(),
                p.elapsed_secs(),
                p.eta_secs(),
                self.cancel.load(Ordering::Relaxed),
            )
        };
        if phase == engine::Phase::Scanning {
            ui.add_space(6.0);
            ui.add(
                egui::ProgressBar::new(frac)
                    .show_percentage()
                    .animate(true)
                    .desired_height(18.0),
            );
            ui.horizontal(|ui| {
                ui.label(tf!(
                    "已完成 {done} / {total} 项检查（权重 {done_w} / {total_w}）",
                    "{done} / {total} checks done (weight {done_w} / {total_w})"
                ));
                let eta_txt = match eta {
                    Some(s) => tf!(
                        " · 已用 {e} 秒 · 预计剩余约 {s} 秒",
                        " · {e}s elapsed · about {s}s left",
                        e = elapsed,
                        s = s
                    ),
                    None => tf!(" · 已用 {e} 秒", " · {e}s elapsed", e = elapsed),
                };
                ui.label(RichText::new(eta_txt).weak());
                if cancel_requested {
                    ui.label(RichText::new(t!("正在停止…", "stopping…")).color(C_MED));
                }
            });
            if !running.is_empty() {
                ui.label(RichText::new(t!("正在处理：", "In progress:")).strong());
                for r in running.iter().take(8) {
                    ui.label(format!("    {} — {}", r.domain.name(), r.title));
                }
            }
            ui.separator();
        }

        let Some(rep) = &self.report else {
            if !self.busy {
                ui.add_space(24.0);
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new(tf!("点击“开始体检”检查本机的 {d} 个安全域、{n} 项检查点。", "Click 'Start scan' to check {d} security domains and {n} checks on this PC.", d = crate::model::Domain::ALL.len(), n = crate::checks::all().len())).weak());
                    ui.label(RichText::new(t!("体检是只读的：不会改动系统。需要管理员权限的项目在提权后自动生效。", "A scan is read-only: nothing is changed. Items needing administrator rights work because the tool is elevated.")).weak().small());
                });
            }
            return;
        };

        // ---- summary
        if rep.meta.canceled {
            ui.label(
                RichText::new(t!(
                    "本次体检已停止：结果只包含已完成的检查项。",
                    "This scan was stopped: the result only contains the checks that had finished."
                ))
                .color(C_MED)
                .strong(),
            );
        }
        let score = rep.score();
        let score_col = if score >= 90 {
            C_OK
        } else if score >= 75 {
            C_LOW
        } else if score >= 60 {
            C_MED
        } else {
            C_CRIT
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(tf!("得分 {s}", "Score {s}", s = score))
                    .heading()
                    .strong()
                    .color(score_col),
            );
            ui.label(
                RichText::new(tf!("风险 {n} 项", "{n} issues", n = rep.issue_count())).strong(),
            );
            ui.label(
                RichText::new(tf!(
                    "严重 {c} · 高危 {h} · 中危 {m} · 低危 {l} · 提示 {i}",
                    "critical {c} · high {h} · medium {m} · low {l} · info {i}",
                    c = rep.count(Severity::Critical),
                    h = rep.count(Severity::High),
                    m = rep.count(Severity::Medium),
                    l = rep.count(Severity::Low),
                    i = rep.count(Severity::Info)
                ))
                .weak(),
            );
            ui.label(
                RichText::new(tf!(
                    "用时 {s:.1} 秒",
                    "{s:.1} s",
                    s = rep.meta.elapsed_ms as f64 / 1000.0
                ))
                .weak()
                .small(),
            );
            if let Some(dir) = &self.report_dir {
                if ui
                    .button(t!("打开 HTML 报告", "Open HTML report"))
                    .clicked()
                {
                    let _ = std::process::Command::new("explorer")
                        .arg(dir.join(crate::report::HTML_NAME))
                        .spawn();
                }
                if ui
                    .button(t!("打开报告目录", "Open report folder"))
                    .clicked()
                {
                    let _ = std::process::Command::new("explorer").arg(dir).spawn();
                }
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.filter, None, t!("全部", "All"));
            for s in [
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Info,
            ] {
                ui.selectable_value(&mut self.filter, Some(s), s.name());
            }
            ui.checkbox(
                &mut self.show_ok,
                t!("显示通过/跳过项", "Show passed/skipped"),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text(t!(
                        "搜索标题、说明、证据…",
                        "Search title, detail, evidence…"
                    ))
                    .desired_width(230.0),
            );
        });
        ui.separator();

        // ---- findings list
        let filter = self.filter;
        let show_ok = self.show_ok;
        let needle = self.search.trim().to_lowercase();
        let mut shown = 0usize;
        let mut goto_fix: Option<String> = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut list: Vec<&crate::model::Finding> = rep.findings().collect();
                list.sort_by(|a, b| {
                    a.severity
                        .cmp(&b.severity)
                        .then_with(|| a.domain.cmp(&b.domain))
                        .then_with(|| a.title.cmp(&b.title))
                });
                for f in list {
                    if let Some(flt) = filter {
                        if f.severity != flt {
                            continue;
                        }
                    } else if !show_ok
                        && !matches!(
                            f.severity,
                            Severity::Critical
                                | Severity::High
                                | Severity::Medium
                                | Severity::Low
                                | Severity::Info
                        )
                    {
                        continue;
                    }
                    if !needle.is_empty() {
                        let hay = format!(
                            "{} {} {} {} {}",
                            f.title,
                            f.detail,
                            f.evidence.join(" "),
                            f.advice,
                            f.manual.join(" ")
                        )
                        .to_lowercase();
                        if !hay.contains(&needle) {
                            continue;
                        }
                    }
                    shown += 1;
                    let review = if f.tier == Tier::Review {
                        format!("[{}] ", t!("需确认", "needs review"))
                    } else {
                        String::new()
                    };
                    let header = format!(
                        "  [{}] {}{}   ·  {}",
                        f.severity.name(),
                        review,
                        f.title,
                        f.domain.name()
                    );
                    let head = RichText::new(header).color(sev_color(f.severity)).strong();
                    egui::CollapsingHeader::new(head)
                        .default_open(matches!(f.severity, Severity::Critical | Severity::High))
                        .show(ui, |ui| {
                            if !f.detail.trim().is_empty() {
                                ui.label(&f.detail);
                            }
                            if !f.evidence.is_empty() {
                                egui::Frame::group(ui.style()).show(ui, |ui| {
                                    for e in &f.evidence {
                                        ui.label(RichText::new(e).monospace().size(12.5));
                                    }
                                });
                            }
                            if !f.advice.trim().is_empty() {
                                ui.label(
                                    RichText::new(format!(
                                        "{}: {}",
                                        t!("建议", "Advice"),
                                        f.advice
                                    ))
                                    .color(C_OK),
                                );
                            }
                            for (i, m) in f.manual.iter().enumerate() {
                                ui.label(format!("  {}. {}", i + 1, m));
                            }
                            if let Some(fx) = &f.fix {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(tf!(
                                            "修复编号：{id}",
                                            "Fix id: {id}",
                                            id = fx
                                        ))
                                        .monospace()
                                        .weak(),
                                    );
                                    if ui.button(t!("在修复页勾选", "Select on Fix tab")).clicked()
                                    {
                                        goto_fix = Some(fx.clone());
                                    }
                                });
                            }
                        });
                }
                if shown == 0 {
                    ui.label(
                        RichText::new(t!(
                            "没有符合筛选条件的条目。",
                            "No findings match the filter."
                        ))
                        .weak(),
                    );
                }
            });
        if let Some(id) = goto_fix {
            self.tab = Tab::Fix;
            if let Some(it) = self.fix_items.iter_mut().find(|i| i.def.id == id) {
                it.checked = true;
            }
            self.notice = Some((
                tf!(
                    "已在修复页勾选：{id}",
                    "Selected on the Fix tab: {id}",
                    id = id
                ),
                true,
            ));
        }
    }

    // ------------------------------------------------------------------ UI: fix page

    fn ui_fix(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.heading(t!("修复", "Fix"));
            match &self.report_dir {
                Some(d) => ui.label(
                    RichText::new(tf!(
                        "依据体检报告：{d}",
                        "Based on report: {d}",
                        d = d.display()
                    ))
                    .weak(),
                ),
                None => ui.label(
                    RichText::new(t!(
                        "尚无体检报告：请先到“体检”页体检，或直接勾选下方项目。",
                        "No scan report yet: run a scan first, or just tick items below."
                    ))
                    .weak(),
                ),
            };
        });
        let any_checked = self.fix_items.iter().any(|i| i.checked);
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(!self.busy && any_checked, egui::Button::new(t!("演练（只显示会改什么，不动系统）", "Dry run (show changes, touch nothing)"))).clicked() {
                self.start_fix(true);
            }
            if ui.add_enabled(!self.busy && any_checked, egui::Button::new(RichText::new(t!("执行所选修复…", "Apply selected fixes…")).strong())).clicked() {
                self.confirm_apply = true;
            }
            if self.busy {
                ui.spinner();
                ui.label(t!("正在处理…", "working…"));
                if ui.button(t!("停止修复", "Stop fixing")).clicked() {
                    self.cancel.store(true, Ordering::Relaxed);
                    self.notice = Some((t!("正在停止：当前修复步骤完成后停止，剩余步骤跳过；已做的修改仍可回滚。", "Stopping: the current step will finish, remaining steps are skipped; changes already made can still be rolled back.").to_string(), true));
                }
            }
        });
        if self.busy {
            let (frac, done, total, elapsed, eta, running) = {
                let p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
                (
                    p.fraction(),
                    p.done,
                    p.total,
                    p.elapsed_secs(),
                    p.eta_secs(),
                    p.running.clone(),
                )
            };
            if total > 0 {
                ui.add(
                    egui::ProgressBar::new(frac)
                        .show_percentage()
                        .animate(true)
                        .desired_height(16.0),
                );
                let eta_txt = match eta {
                    Some(s) => tf!(
                        "已完成 {done} / {total} 步 · 已用 {e} 秒 · 预计剩余约 {s} 秒",
                        "{done} / {total} steps done · {e}s elapsed · about {s}s left",
                        e = elapsed,
                        s = s
                    ),
                    None => tf!(
                        "已完成 {done} / {total} 步 · 已用 {e} 秒",
                        "{done} / {total} steps done · {e}s elapsed",
                        e = elapsed
                    ),
                };
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(eta_txt).weak().small());
                    if self.cancel.load(Ordering::Relaxed) {
                        ui.label(
                            RichText::new(t!("正在停止…", "stopping…"))
                                .color(C_MED)
                                .small(),
                        );
                    }
                    for r in running.iter().take(2) {
                        ui.label(
                            RichText::new(format!(
                                "{} — {}",
                                t!("当前步骤", "current step"),
                                r.title
                            ))
                            .color(C_LOW)
                            .small(),
                        );
                    }
                });
            }
        }
        ui.label(RichText::new(t!("“推荐”组默认勾选；“需确认”组会改变局域网共享、登录方式或需要重启，默认不勾选。每处修改都先写入回滚记录，可在“回滚”页撤销。", "The Recommended group is pre-selected; the Confirm group changes LAN sharing / logon behaviour or needs a reboot and is off by default. Every change is journaled first and can be rolled back on the Undo tab.")).weak().small());
        ui.separator();

        let busy = self.busy;
        let mut result_h = 0.0f32;
        // result panel first when present, then the checklist
        let mut change: Option<(usize, bool)> = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if let Some(res) = &self.fix_result {
                    let title = if self.fix_is_dry {
                        t!("演练结果", "Dry-run result")
                    } else {
                        t!("修复结果", "Fix result")
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(title).strong().size(15.5));
                        if !self.fix_is_dry {
                            if res.undoable {
                                ui.label(
                                    RichText::new(tf!(
                                        "回滚编号：{id}",
                                        "Undo id: {id}",
                                        id = res.run_id
                                    ))
                                    .monospace()
                                    .color(C_LOW),
                                );
                            } else {
                                ui.label(
                                    RichText::new(t!(
                                        "本次只有单向操作，无可回滚记录",
                                        "Only one-way operations ran; nothing to roll back"
                                    ))
                                    .weak(),
                                );
                            }
                            if res.reboot_required {
                                ui.label(
                                    RichText::new(t!(
                                        "有修改需要重启后生效",
                                        "Some changes need a reboot to take effect"
                                    ))
                                    .color(C_MED),
                                );
                            }
                        }
                        if res.canceled {
                            ui.label(
                                RichText::new(t!(
                                    "已按请求停止：剩余步骤已跳过",
                                    "Stopped on request: remaining steps were skipped"
                                ))
                                .color(C_MED),
                            );
                        }
                    });
                    for s in &res.steps {
                        let col = match s.status {
                            StepStatus::Applied | StepStatus::NeedsReboot => C_OK,
                            StepStatus::AlreadyOk => C_MUTED,
                            StepStatus::Planned => C_LOW,
                            StepStatus::Failed => C_HIGH,
                            StepStatus::Skipped => C_MUTED,
                        };
                        let head = RichText::new(format!(
                            "[{}] {} — {}",
                            s.status.name(),
                            s.title,
                            s.summary
                        ))
                        .color(col);
                        egui::CollapsingHeader::new(head)
                            .default_open(s.status == StepStatus::Failed)
                            .show(ui, |ui| {
                                if s.detail.is_empty() {
                                    ui.label(
                                        RichText::new(t!("（没有细节）", "(no details)")).weak(),
                                    );
                                }
                                for l in &s.detail {
                                    ui.label(RichText::new(l).monospace().size(12.5));
                                }
                            });
                    }
                    ui.separator();
                }
                result_h = 0.0;
                for group in [Group::Recommended, Group::Confirm] {
                    ui.label(RichText::new(group.name()).strong());
                    ui.add_space(2.0);
                    for (idx, it) in self.fix_items.iter_mut().enumerate() {
                        if it.def.group != group {
                            continue;
                        }
                        ui.horizontal(|ui| {
                            let mut checked = it.checked;
                            if ui
                                .add_enabled(!busy, egui::Checkbox::new(&mut checked, ""))
                                .changed()
                            {
                                change = Some((idx, checked));
                            }
                            ui.vertical(|ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(it.def.id).monospace().small().color(C_MUTED),
                                    );
                                    ui.label(RichText::new((it.def.title)()).strong());
                                    if it.def.one_way() {
                                        ui.label(
                                            RichText::new(t!(
                                                "单向操作，不可回滚",
                                                "one-way, not reversible"
                                            ))
                                            .color(C_MED)
                                            .small(),
                                        );
                                    }
                                    if !it.in_report {
                                        ui.label(
                                            RichText::new(t!(
                                                "本次体检未涉及",
                                                "not in this report"
                                            ))
                                            .weak()
                                            .small(),
                                        );
                                    }
                                });
                                if let Some(l) = &it.live {
                                    ui.label(RichText::new(l).small().color(C_LOW));
                                }
                            });
                        });
                        ui.separator();
                    }
                }
            });
        if let Some((idx, v)) = change {
            if let Some(it) = self.fix_items.get_mut(idx) {
                it.checked = v;
            }
        }
        let _ = result_h;
    }

    // ------------------------------------------------------------------ UI: undo page

    fn ui_undo(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading(t!("回滚", "Undo"));
            if ui.button(t!("刷新列表", "Refresh")).clicked() {
                self.refresh_undo_runs();
            }
            if self.busy {
                ui.spinner();
                ui.label(t!("正在回滚…", "rolling back…"));
            }
        });
        ui.label(RichText::new(t!("每次修复都会生成一份回滚记录（%ProgramData%\\NetSafe\\undo\\<编号>）。选择一条记录即可按逆序还原其中的全部修改：注册表值、服务启动类型、防火墙规则、文件权限、审计策略、事件日志容量等。", "Every fix run leaves an undo journal (%ProgramData%\\NetSafe\\undo\\<id>). Pick a run to replay its changes in reverse: registry values, service start types, firewall rules, file ACLs, audit policy, log sizes and more.")).weak().small());
        if let Some((msg, ok)) = &self.undo_note {
            ui.add_space(4.0);
            ui.label(
                RichText::new(msg)
                    .strong()
                    .color(if *ok { C_OK } else { C_HIGH }),
            );
        }
        ui.separator();
        if self.undo_runs.is_empty() {
            ui.label(
                RichText::new(t!(
                    "还没有回滚记录（尚未执行过修复）。",
                    "No undo journals yet (no fix run has been applied)."
                ))
                .weak(),
            );
            return;
        }
        let busy = self.busy;
        let mut pending: Option<String> = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for r in &self.undo_runs {
                    ui.horizontal_wrapped(|ui| {
                        let state = if r.undone {
                            t!("已回滚 / 无修改", "rolled back / nothing changed")
                        } else {
                            t!("可回滚", "can roll back")
                        };
                        ui.label(RichText::new(&r.run_id).monospace().strong());
                        ui.label(
                            RichText::new(if r.when.is_empty() {
                                "-".into()
                            } else {
                                r.when.clone()
                            })
                            .weak(),
                        );
                        ui.label(
                            RichText::new(tf!("{n} 条记录", "{n} entries", n = r.entries)).weak(),
                        );
                        ui.label(RichText::new(state).color(if r.undone { C_MUTED } else { C_OK }));
                        if !r.based_on.is_empty() {
                            ui.label(
                                RichText::new(tf!("来自 {id}", "from {id}", id = r.based_on))
                                    .weak()
                                    .small(),
                            );
                        }
                        if !r.undone
                            && ui
                                .add_enabled(
                                    !busy,
                                    egui::Button::new(t!("回滚此项…", "Roll back…")),
                                )
                                .clicked()
                        {
                            pending = Some(r.run_id.clone());
                        }
                    });
                    ui.separator();
                }
            });
        if let Some(id) = pending {
            self.confirm_undo = Some(id);
        }
    }

    // ------------------------------------------------------------------ UI: history page

    fn ui_history(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading(t!("历史报告", "Report history"));
            if ui.button(t!("刷新列表", "Refresh")).clicked() {
                self.refresh_history();
            }
        });
        ui.label(RichText::new(t!("每次体检都会在 文档\\NetSafe\\reports\\<运行号> 留下报告。可在这里查看旧报告、打开 HTML 或把旧报告载入体检页。", "Every scan leaves a report under Documents\\NetSafe\\reports\\<run id>. View an old report, open its HTML or load it into the Scan tab here.")).weak().small());
        ui.separator();
        if self.history.is_empty() {
            ui.label(RichText::new(t!("还没有历史报告。", "No reports yet.")).weak());
            return;
        }
        let mut action: Option<HistoryAction> = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, h) in self.history.iter().enumerate() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&h.run_id).monospace().strong());
                        ui.label(
                            RichText::new(if h.when.is_empty() {
                                "-".into()
                            } else {
                                h.when.clone()
                            })
                            .weak(),
                        );
                        if let Some(s) = h.score {
                            let col = if s >= 90 {
                                C_OK
                            } else if s >= 75 {
                                C_LOW
                            } else if s >= 60 {
                                C_MED
                            } else {
                                C_CRIT
                            };
                            ui.label(
                                RichText::new(tf!("得分 {s}", "score {s}", s = s))
                                    .color(col)
                                    .strong(),
                            );
                        }
                        if let Some(n) = h.issues {
                            ui.label(RichText::new(tf!("风险 {n} 项", "{n} issues", n = n)).weak());
                        }
                        if h.canceled {
                            ui.label(
                                RichText::new(t!("已停止/部分", "stopped/partial"))
                                    .color(C_MED)
                                    .small(),
                            );
                        }
                        if ui.button(t!("查看", "View")).clicked() {
                            action = Some(HistoryAction::Load(i));
                        }
                        if h.has_html && ui.button(t!("打开 HTML", "Open HTML")).clicked() {
                            action = Some(HistoryAction::OpenHtml(i));
                        }
                        if ui.button(t!("打开目录", "Open folder")).clicked() {
                            action = Some(HistoryAction::OpenDir(i));
                        }
                    });
                    ui.separator();
                }
            });
        match action {
            Some(HistoryAction::Load(i)) => {
                if let Some(h) = self.history.get(i) {
                    match crate::report::read_json(&h.dir.join(crate::report::JSON_NAME)) {
                        Ok(rep) => {
                            self.report = Some(rep);
                            self.report_dir = Some(h.dir.clone());
                            self.tab = Tab::Scan;
                            self.refresh_fix_items();
                        }
                        Err(e) => {
                            self.notice = Some((
                                tf!(
                                    "读取旧报告失败：{e:#}",
                                    "Could not read the old report: {e:#}"
                                ),
                                false,
                            ))
                        }
                    }
                }
            }
            Some(HistoryAction::OpenHtml(i)) => {
                if let Some(h) = self.history.get(i) {
                    let html = h.dir.join(crate::report::HTML_NAME);
                    if html.is_file() {
                        open_in_explorer(&html);
                    } else if let Ok(rep) =
                        crate::report::read_json(&h.dir.join(crate::report::JSON_NAME))
                    {
                        match crate::report::write_html(&h.dir, &rep) {
                            Ok(p) => open_in_explorer(&p),
                            Err(e) => {
                                self.notice = Some((
                                    tf!(
                                        "生成 HTML 失败：{e:#}",
                                        "Could not write the HTML report: {e:#}"
                                    ),
                                    false,
                                ))
                            }
                        }
                    }
                }
            }
            Some(HistoryAction::OpenDir(i)) => {
                if let Some(h) = self.history.get(i) {
                    open_in_explorer(&h.dir);
                }
            }
            None => {}
        }
    }

    // ------------------------------------------------------------------ modals

    fn modals(&mut self, ctx: &egui::Context) {
        if self.confirm_apply {
            egui::Window::new(t!("确认执行修复", "Confirm applying fixes")).collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
                ui.set_max_width(560.0);
                ui.label(t!("将执行以下修复项。每一处修改都会在动手前写入回滚记录，事后可在“回滚”页撤销。", "The following fixes will be applied. Every single change is written to the undo journal before it is made and can be reversed on the Undo tab."));
                ui.add_space(6.0);
                let one_way: Vec<&FixItem> = self.fix_items.iter().filter(|i| i.checked && i.def.one_way()).collect();
                if !one_way.is_empty() {
                    ui.label(RichText::new(tf!(
                        "注意：已选 {n} 个单向操作（病毒库更新 / Windows 更新安装），执行后无法回滚。",
                        "Note: {n} selected step(s) are one-way operations (signature update / Windows Update installation) and cannot be rolled back.",
                        n = one_way.len()
                    )).color(C_MED).strong());
                }
                egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                    for it in self.fix_items.iter().filter(|i| i.checked) {
                        ui.label(format!("  •  {} — {}", it.def.id, (it.def.title)()));
                    }
                });
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button(RichText::new(t!("确认执行", "Apply")).strong()).clicked() {
                        self.confirm_apply = false;
                        self.start_fix(false);
                    }
                    if ui.button(t!("取消", "Cancel")).clicked() {
                        self.confirm_apply = false;
                    }
                });
            });
        }
        if let Some(rid) = self.confirm_undo.clone() {
            egui::Window::new(t!("确认回滚", "Confirm rollback"))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(tf!(
                        "将按逆序还原修复运行 {id} 中记录的全部修改。",
                        "All changes recorded in fix run {id} will be replayed in reverse.",
                        id = rid
                    ));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui
                            .button(RichText::new(t!("确认回滚", "Roll back")).strong())
                            .clicked()
                        {
                            self.confirm_undo = None;
                            self.start_undo(rid.clone());
                        }
                        if ui.button(t!("取消", "Cancel")).clicked() {
                            self.confirm_undo = None;
                        }
                    });
                });
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        if self.pending_autoscan {
            self.pending_autoscan = false;
            self.start_scan();
        }
        if self.busy {
            ctx.request_repaint_after(Duration::from_millis(100));
        }

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("NetSafe").heading().strong());
                ui.label(
                    RichText::new(t!(
                        "Windows 网络安全体检与加固",
                        "Windows network security check & hardening"
                    ))
                    .weak()
                    .small(),
                );
                ui.add_space(14.0);
                for (tab, label) in [
                    (Tab::Scan, t!("体检", "Scan")),
                    (Tab::Fix, t!("修复", "Fix")),
                    (Tab::Undo, t!("回滚", "Undo")),
                    (Tab::History, t!("历史", "History")),
                ] {
                    if ui
                        .selectable_label(self.tab == tab, RichText::new(label).size(15.5))
                        .clicked()
                    {
                        self.tab = tab;
                        if tab == Tab::History {
                            self.refresh_history();
                        }
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .weak()
                            .small(),
                    );
                    if self.elevated {
                        ui.label(RichText::new(t!("管理员", "elevated")).weak().small());
                    } else {
                        ui.label(
                            RichText::new(t!("未提权", "not elevated"))
                                .color(C_MED)
                                .small(),
                        );
                    }
                    if !i18n::zh() && ui.selectable_label(false, "中文").clicked() {
                        i18n::set_lang(Lang::Zh);
                    }
                    if i18n::zh() && ui.selectable_label(false, "English").clicked() {
                        i18n::set_lang(Lang::En);
                    }
                });
            });
            ui.add_space(4.0);
        });

        egui::TopBottomPanel::bottom("log")
            .resizable(true)
            .default_height(165.0)
            .min_height(70.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t!("处理日志", "Activity log")).strong());
                    let p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
                    ui.label(
                        RichText::new(format!(
                            "{} · {}",
                            phase_text(p.phase),
                            tf!("{d}/{t}", "{d}/{t}", d = p.done, t = p.total)
                        ))
                        .weak()
                        .small(),
                    );
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        let lines = self.action_log.snapshot();
                        let start = lines.len().saturating_sub(600);
                        for l in &lines[start..] {
                            let col = if l.level <= tracing::Level::WARN {
                                C_HIGH
                            } else {
                                Color32::from_rgb(210, 214, 220)
                            };
                            ui.label(
                                RichText::new(format!("{}  {}", l.ts, l.msg))
                                    .monospace()
                                    .size(12.5)
                                    .color(col),
                            );
                        }
                    });
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            if self.cjk_font_missing {
                ui.label(RichText::new(t!("未在系统 Fonts 目录找到中文字体（msyh/simhei 等），界面中文可能显示为方块；请安装中文字体或使用 netsafe-cli.exe --lang en。", "No Chinese font (msyh/simhei ...) was found in the Windows Fonts folder, so CJK text may render as boxes; install a CJK font or use netsafe-cli.exe --lang en.")).color(C_HIGH).strong());
                ui.separator();
            }
            if let Some((msg, ok)) = self.notice.clone() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(msg).color(if ok { C_OK } else { C_HIGH }).strong());
                    if ui.button(t!("知道了", "Dismiss")).clicked() {
                        self.notice = None;
                    }
                });
                ui.separator();
            }
            match self.tab {
                Tab::Scan => self.ui_scan(ui),
                Tab::Fix => self.ui_fix(ui),
                Tab::Undo => self.ui_undo(ui),
                Tab::History => self.ui_history(ui),
            }
        });

        self.modals(ctx);
        self.persist_settings();
    }
}
