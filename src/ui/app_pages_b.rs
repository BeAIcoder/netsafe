impl App {
    // ------------------------------------------------------------------ UI: undo page

    fn ui_undo(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(t!("回滚中心", "Rollback"))
                        .size(24.0)
                        .strong()
                        .color(C_TEXT),
                );
                ui.label(
                    RichText::new(t!(
                        "按逆序还原一次修复运行中记录的全部修改",
                        "Replay a fix run's journal in reverse to restore every change"
                    ))
                    .size(12.2)
                    .color(C_MUTED),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if secondary_button(ui, t!("刷新列表", "Refresh")).clicked() {
                    self.refresh_undo_runs();
                }
            });
        });
        ui.add_space(12.0);

        card_show(ui, 14, |ui| {
            ui.label(
                RichText::new(t!(
                    "每次修复都会生成一份回滚记录（%ProgramData%\\NetSafe\\undo\\<编号>）。选择一条记录即可按逆序还原其中的全部修改：注册表值、服务启动类型、防火墙规则、文件权限、审计策略、事件日志容量等。",
                    "Every fix run leaves an undo journal (%ProgramData%\\NetSafe\\undo\\<id>). Pick a run to replay its changes in reverse: registry values, service start types, firewall rules, file ACLs, audit policy, log sizes and more."
                ))
                .size(11.6)
                .color(C_MUTED),
            );
        });
        ui.add_space(10.0);

        if let Some((msg, ok)) = self.undo_note.clone() {
            let (fg, bg) = if ok {
                (C_OK, Color32::from_rgb(18, 44, 38))
            } else {
                (C_HIGH, Color32::from_rgb(56, 30, 34))
            };
            Frame::default()
                .fill(bg)
                .stroke(Stroke::new(1.0_f32, fg))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.add(egui::Label::new(RichText::new(msg).size(12.2).color(C_TEXT)).wrap());
                });
            ui.add_space(8.0);
        }

        if self.undo_runs.is_empty() {
            card_show(ui, 20, |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new(t!(
                            "还没有回滚记录（尚未执行过修复）。",
                            "No undo journals yet (no fix run has been applied)."
                        ))
                        .size(12.0)
                        .color(C_MUTED),
                    );
                });
            });
            return;
        }
        let busy = self.busy;
        let mut pending: Option<String> = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .id_salt("undo_scroll")
            .show(ui, |ui| {
                for r in &self.undo_runs {
                    Frame::default()
                        .fill(C_CARD)
                        .stroke(Stroke::new(1.0_f32, C_BORDER))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("●").size(10.0).color(if r.undone {
                                    C_FAINT
                                } else {
                                    C_OK
                                }));
                                ui.vertical(|ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(&r.run_id)
                                                .monospace()
                                                .size(12.5)
                                                .strong()
                                                .color(C_TEXT),
                                        );
                                        if r.undone {
                                            pill(
                                                ui,
                                                t!("已回滚 / 无修改", "rolled back"),
                                                C_MUTED,
                                                C_CARD2,
                                            );
                                        } else {
                                            pill(
                                                ui,
                                                t!("可回滚", "can roll back"),
                                                C_OK,
                                                Color32::from_rgb(18, 46, 38),
                                            );
                                        }
                                        pill(
                                            ui,
                                            tf!("{n} 条记录", "{n} entries", n = r.entries),
                                            C_MUTED,
                                            C_CARD2,
                                        );
                                    });
                                    ui.horizontal_wrapped(|ui| {
                                        if !r.when.is_empty() {
                                            ui.label(
                                                RichText::new(&r.when).size(10.8).color(C_FAINT),
                                            );
                                        }
                                        if !r.based_on.is_empty() {
                                            ui.label(
                                                RichText::new(tf!(
                                                    "来自 {id}",
                                                    "from {id}",
                                                    id = r.based_on
                                                ))
                                                .monospace()
                                                .size(10.3)
                                                .color(C_FAINT),
                                            );
                                        }
                                    });
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if !r.undone
                                        && !busy
                                        && secondary_button(ui, t!("回滚此项…", "Roll back…"))
                                            .clicked()
                                    {
                                        pending = Some(r.run_id.clone());
                                    }
                                });
                            });
                        });
                    ui.add_space(8.0);
                }
            });
        if let Some(id) = pending {
            self.confirm_undo = Some(id);
        }
    }

    // ------------------------------------------------------------------ UI: history page

    fn ui_history(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(t!("历史报告", "Report History"))
                        .size(24.0)
                        .strong()
                        .color(C_TEXT),
                );
                ui.label(
                    RichText::new(t!(
                        "每次体检都会在 文档\\NetSafe\\reports\\<运行号> 留下报告",
                        "Every scan leaves a report under Documents\\NetSafe\\reports\\<run id>"
                    ))
                    .size(12.2)
                    .color(C_MUTED),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if secondary_button(ui, t!("刷新列表", "Refresh")).clicked() {
                    self.refresh_history();
                }
            });
        });
        ui.add_space(12.0);

        if self.history.is_empty() {
            card_show(ui, 20, |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new(t!("还没有历史报告。", "No reports yet."))
                            .size(12.0)
                            .color(C_MUTED),
                    );
                });
            });
            return;
        }
        let mut action: Option<HistoryAction> = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .id_salt("history_scroll")
            .show(ui, |ui| {
                for (i, h) in self.history.iter().enumerate() {
                    Frame::default()
                        .fill(C_CARD)
                        .stroke(Stroke::new(1.0_f32, C_BORDER))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let (rect, _) = ui.allocate_exact_size(
                                    egui::vec2(50.0, 50.0),
                                    egui::Sense::hover(),
                                );
                                let sc = h.score.map(score_color).unwrap_or(C_FAINT);
                                let p = ui.painter();
                                p.rect_filled(rect, CornerRadius::same(12), C_CARD2);
                                p.rect_stroke(
                                    rect,
                                    CornerRadius::same(12),
                                    Stroke::new(1.0_f32, C_BORDER_SOFT),
                                    StrokeKind::Inside,
                                );
                                if let Some(s) = h.score {
                                    p.text(
                                        rect.center(),
                                        Align2::CENTER_CENTER,
                                        s.to_string(),
                                        FontId::proportional(21.0),
                                        sc,
                                    );
                                }
                                ui.add_space(4.0);
                                ui.vertical(|ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(&h.run_id)
                                                .monospace()
                                                .size(12.5)
                                                .strong()
                                                .color(C_TEXT),
                                        );
                                        if let Some(n) = h.issues {
                                            pill(
                                                ui,
                                                tf!("风险 {n} 项", "{n} issues", n = n),
                                                C_MUTED,
                                                C_CARD2,
                                            );
                                        }
                                        if h.canceled {
                                            pill(
                                                ui,
                                                t!("已停止 / 部分", "stopped / partial"),
                                                C_MED,
                                                Color32::from_rgb(60, 48, 22),
                                            );
                                        }
                                    });
                                    if !h.when.is_empty() {
                                        ui.label(RichText::new(&h.when).size(10.8).color(C_FAINT));
                                    }
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if secondary_button(ui, t!("打开目录", "Open folder")).clicked()
                                    {
                                        action = Some(HistoryAction::OpenDir(i));
                                    }
                                    if h.has_html
                                        && secondary_button(ui, t!("打开 HTML", "Open HTML"))
                                            .clicked()
                                    {
                                        action = Some(HistoryAction::OpenHtml(i));
                                    }
                                    if small_accent_button(ui, t!("查看", "View"), C_ACCENT)
                                        .clicked()
                                    {
                                        action = Some(HistoryAction::Load(i));
                                    }
                                });
                            });
                        });
                    ui.add_space(8.0);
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
        if self.confirm_apply || self.confirm_undo.is_some() {
            let screen = ctx.screen_rect();
            egui::Area::new(egui::Id::new("modal_scrim"))
                .order(egui::Order::Middle)
                .fixed_pos(screen.min)
                .interactable(false)
                .show(ctx, |ui| {
                    ui.painter().rect_filled(
                        screen,
                        CornerRadius::same(0),
                        Color32::from_black_alpha(160),
                    );
                });
        }
        let modal_frame = || {
            Frame::default()
                .fill(C_CARD)
                .stroke(Stroke::new(1.0_f32, C_BORDER))
                .corner_radius(CornerRadius::same(16))
                .inner_margin(Margin::same(20))
                .shadow(egui::epaint::Shadow {
                    offset: [0, 12],
                    blur: 36,
                    spread: 0,
                    color: Color32::from_black_alpha(160),
                })
        };
        if self.confirm_apply {
            let selected: Vec<(String, String, bool)> = self
                .fix_items
                .iter()
                .filter(|i| i.checked)
                .map(|i| ((i.def.title)(), i.def.id.to_string(), i.def.one_way()))
                .collect();
            let one_way_n = selected.iter().filter(|s| s.2).count();
            let selected_n = selected.len();
            egui::Window::new(t!("确认执行修复", "Confirm applying fixes"))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .order(egui::Order::Foreground)
                .frame(modal_frame())
                .show(ctx, |ui| {
                    ui.set_width(520.0);
                    ui.label(
                        RichText::new(tf!(
                            "将执行以下 {n} 项修复。每一处修改都会在动手前写入回滚记录，事后可在“回滚中心”撤销。",
                            "The following {n} fixes will be applied. Every change is written to the undo journal before it is made and can be reversed on the Rollback page.",
                            n = selected_n
                        ))
                        .size(12.3)
                        .color(C_MUTED),
                    );
                    ui.add_space(8.0);
                    if one_way_n > 0 {
                        Frame::default()
                            .fill(Color32::from_rgb(52, 42, 22))
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(110, 86, 38)))
                            .corner_radius(CornerRadius::same(9))
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.label(
                                    RichText::new(tf!(
                                        "注意：已选 {n} 个单向操作（病毒库更新 / Windows 更新安装），执行后无法回滚。",
                                        "Note: {n} selected step(s) are one-way operations (signature update / Windows Update installation) and cannot be rolled back.",
                                        n = one_way_n
                                    ))
                                    .size(12.0)
                                    .color(C_MED)
                                    .strong(),
                                );
                            });
                        ui.add_space(8.0);
                    }
                    Frame::default()
                        .fill(C_CARD2)
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            egui::ScrollArea::vertical()
                                .max_height(250.0)
                                .id_salt("confirm_apply_scroll")
                                .show(ui, |ui| {
                                    for (title, id, one_way) in &selected {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                RichText::new("●")
                                                    .size(9.0)
                                                    .color(if *one_way { C_MED } else { C_ACCENT }),
                                            );
                                            ui.label(
                                                RichText::new(title)
                                                    .size(12.3)
                                                    .color(C_TEXT),
                                            );
                                            ui.label(
                                                RichText::new(id)
                                                    .monospace()
                                                    .size(10.3)
                                                    .color(C_FAINT),
                                            );
                                        });
                                        ui.add_space(3.0);
                                    }
                                });
                        });
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if primary_button(ui, t!("确认执行", "Apply"), true).clicked() {
                                self.confirm_apply = false;
                                self.start_fix(false);
                            }
                            if secondary_button(ui, t!("取消", "Cancel")).clicked() {
                                self.confirm_apply = false;
                            }
                        });
                    });
                });
        }
        if let Some(rid) = self.confirm_undo.clone() {
            egui::Window::new(t!("确认回滚", "Confirm rollback"))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .order(egui::Order::Foreground)
                .frame(modal_frame())
                .show(ctx, |ui| {
                    ui.set_width(460.0);
                    ui.label(
                        RichText::new(tf!(
                            "将按逆序还原修复运行 {id} 中记录的全部修改。",
                            "All changes recorded in fix run {id} will be replayed in reverse.",
                            id = rid
                        ))
                        .size(12.5)
                        .color(C_TEXT),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(t!(
                            "此操作会用回滚记录覆盖当前设置；已手动改动的项目可能被还原为修复前的值。",
                            "This replays the journal over the current settings; values you changed manually may be restored to their pre-fix state."
                        ))
                        .size(11.3)
                        .color(C_MUTED),
                    );
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if primary_button(ui, t!("确认回滚", "Roll back"), true).clicked() {
                                self.confirm_undo = None;
                                self.start_undo(rid.clone());
                            }
                            if secondary_button(ui, t!("取消", "Cancel")).clicked() {
                                self.confirm_undo = None;
                            }
                        });
                    });
                });
        }
    }
}
