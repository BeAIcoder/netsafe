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
            scan_roots: self.saved_settings.scan_roots.clone(),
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
                    Some(r.stored_score()),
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
}
