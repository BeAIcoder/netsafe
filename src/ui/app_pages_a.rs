impl App {
    // ------------------------------------------------------------------ UI: sidebar / log

    fn ui_sidebar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(38.0, 38.0), egui::Sense::hover());
            let p = ui.painter();
            p.rect_filled(rect, CornerRadius::same(11), C_ACCENT);
            p.text(
                rect.center(),
                Align2::CENTER_CENTER,
                "N",
                FontId::proportional(23.0),
                C_BG,
            );
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.label(RichText::new("NetSafe").size(18.0).strong().color(C_TEXT));
                ui.label(RichText::new("SECURITY SUITE").size(9.0).color(C_FAINT));
            });
        });
        ui.add_space(18.0);
        ui.label(
            RichText::new(t!("控制台", "CONSOLE"))
                .size(10.0)
                .color(C_FAINT),
        );
        ui.add_space(4.0);
        let tabs: [(Tab, String, String); 4] = [
            (
                Tab::Scan,
                t!("安全体检", "Security scan"),
                t!("只读检查", "Read-only check"),
            ),
            (
                Tab::Fix,
                t!("修复加固", "Remediation"),
                t!("可回滚修复", "Reversible fixes"),
            ),
            (
                Tab::Undo,
                t!("回滚中心", "Rollback"),
                t!("还原修改", "Restore changes"),
            ),
            (
                Tab::History,
                t!("历史报告", "History"),
                t!("过往记录", "Past reports"),
            ),
        ];
        for (tab, title, sub) in tabs {
            if nav_item(ui, &title, &sub, self.tab == tab).clicked() {
                self.tab = tab;
                if tab == Tab::History {
                    self.refresh_history();
                }
            }
            ui.add_space(3.0);
        }
        ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
            ui.horizontal(|ui| {
                let zh = i18n::zh();
                if chip(ui, "中文", zh, C_ACCENT).clicked() && !zh {
                    i18n::set_lang(Lang::Zh);
                }
                if chip(ui, "EN", !zh, C_ACCENT).clicked() && zh {
                    i18n::set_lang(Lang::En);
                }
            });
            ui.add_space(8.0);
            soft_show(ui, C_PANEL, 10, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("●").size(9.0).color(if self.elevated {
                        C_OK
                    } else {
                        C_MED
                    }));
                    ui.label(
                        RichText::new(if self.elevated {
                            t!("管理员权限", "Elevated")
                        } else {
                            t!("未提权", "Not elevated")
                        })
                        .size(11.5)
                        .color(if self.elevated { C_TEXT } else { C_MED }),
                    );
                });
                ui.label(
                    RichText::new(format!(
                        "v{}  ·  {}",
                        env!("CARGO_PKG_VERSION"),
                        if self.elevated {
                            t!("本地离线", "local, offline")
                        } else {
                            t!("部分检查受限", "limited checks")
                        }
                    ))
                    .size(10.0)
                    .color(C_FAINT),
                );
            });
        });
    }

    fn ui_log(&mut self, ui: &mut egui::Ui) {
        let (phase, done, total) = {
            let p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
            (p.phase, p.done, p.total)
        };
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(t!("运行日志", "Activity log"))
                    .size(12.5)
                    .strong()
                    .color(C_TEXT),
            );
            pill(ui, phase_text(phase), C_ACCENT, C_ACCENT_SOFT);
            ui.label(
                RichText::new(tf!("{d}/{t}", "{d}/{t}", d = done, t = total))
                    .monospace()
                    .size(10.5)
                    .color(C_FAINT),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(t!("拖动上边缘调整高度", "Drag top edge to resize"))
                        .size(10.0)
                        .color(C_FAINT),
                );
            });
        });
        ui.add_space(4.0);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .id_salt("activity_log_scroll")
            .show(ui, |ui| {
                let lines = self.action_log.snapshot();
                if lines.is_empty() {
                    ui.label(
                        RichText::new(t!("等待操作…", "Waiting for activity…"))
                            .size(11.0)
                            .color(C_FAINT),
                    );
                }
                let start = lines.len().saturating_sub(600);
                for l in &lines[start..] {
                    let col = if l.level <= tracing::Level::WARN {
                        C_HIGH
                    } else {
                        Color32::from_rgb(188, 199, 214)
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.add(egui::Label::new(
                            RichText::new(&l.ts).monospace().size(10.3).color(C_FAINT),
                        ));
                        ui.add(
                            egui::Label::new(
                                RichText::new(&l.msg).monospace().size(11.3).color(col),
                            )
                            .wrap(),
                        );
                    });
                }
            });
    }

    // ------------------------------------------------------------------ UI: scan page

    fn ui_scan(&mut self, ui: &mut egui::Ui) {
        let zh = i18n::zh();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(t!("安全体检", "Security Scan"))
                        .size(24.0)
                        .strong()
                        .color(C_TEXT),
                );
                ui.label(
                    RichText::new(t!(
                        "只读检查系统配置、进程、共享、浏览器与安全策略，不改动系统",
                        "Read-only inspection of system settings, processes, shares, browsers and security policy"
                    ))
                    .size(12.2)
                    .color(C_MUTED),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(dir) = &self.report_dir {
                    if secondary_button(ui, t!("打开报告目录", "Open report folder")).clicked() {
                        open_in_explorer(dir);
                    }
                    if secondary_button(ui, t!("打开 HTML 报告", "Open HTML report")).clicked() {
                        open_in_explorer(&dir.join(crate::report::HTML_NAME));
                    }
                }
            });
        });
        ui.add_space(12.0);

        card_show(ui, 14, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(t!("体检选项", "Scan options"))
                        .size(11.5)
                        .color(C_MUTED)
                        .strong(),
                );
                ui.add_space(4.0);
                toggle_chip(ui, &mut self.fast, t!("快速模式", "Fast mode"));
                toggle_chip(ui, &mut self.deep, t!("深度文件扫描", "Deep file scan"));
                ui.label(
                    RichText::new(t!("事件回看", "Event window"))
                        .size(11.5)
                        .color(C_MUTED),
                );
                ui.add(
                    egui::DragValue::new(&mut self.days)
                        .range(1..=90)
                        .speed(0.2)
                        .suffix(t!(" 天", " days")),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.busy {
                        if danger_button(ui, t!("停止扫描", "Stop scan")).clicked() {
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
                    } else if primary_button(ui, t!("开始体检", "Start scan"), true).clicked() {
                        self.start_scan();
                    }
                });
            });
            ui.label(
                RichText::new(t!(
                    "快速模式跳过 4 项耗时/深度扫描（联机更新、共享文件、伪装文件、浏览器扩展）",
                    "Fast mode skips 4 slow/deep checks (online updates, shared files, masquerading files, browser extensions)"
                ))
                .size(10.8)
                .color(C_FAINT),
            );
            let (
                phase,
                frac,
                done,
                total,
                done_w,
                total_w,
                running,
                elapsed,
                eta,
                cancel_requested,
            ) = {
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
                progress_bar(ui, frac, C_ACCENT);
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(tf!(
                            "{done} / {total} 项检查完成（权重 {done_w}/{total_w}）",
                            "{done} / {total} checks done (weight {done_w}/{total_w})"
                        ))
                        .size(11.8)
                        .color(C_TEXT),
                    );
                    let eta_txt = match eta {
                        Some(s) => tf!(
                            "已用 {e} 秒 · 预计剩余约 {s} 秒",
                            "{e}s elapsed · about {s}s left",
                            e = elapsed,
                            s = s
                        ),
                        None => tf!("已用 {e} 秒", "{e}s elapsed", e = elapsed),
                    };
                    ui.label(RichText::new(eta_txt).size(11.0).color(C_MUTED));
                    if cancel_requested {
                        pill(
                            ui,
                            t!("正在停止…", "stopping…"),
                            C_MED,
                            Color32::from_rgb(60, 48, 22),
                        );
                    }
                });
                for r in running.iter().take(5) {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("▸  {}", r.title))
                                .size(11.0)
                                .color(C_MUTED),
                        );
                        ui.label(RichText::new(r.domain.name()).size(10.3).color(C_FAINT));
                    });
                }
            }
        });
        ui.add_space(12.0);

        let Some(rep) = &self.report else {
            if !self.busy {
                let pad = ((ui.available_height() - 250.0) * 0.35).max(8.0);
                ui.add_space(pad);
                card_show(ui, 22, |ui| {
                    ui.vertical_centered(|ui| {
                        let (rect, _) =
                            ui.allocate_exact_size(egui::vec2(76.0, 76.0), egui::Sense::hover());
                        let c = rect.center();
                        let p = ui.painter();
                        p.circle_filled(c, 36.0, C_ACCENT_SOFT);
                        p.circle_stroke(c, 36.0, Stroke::new(1.0_f32, C_ACCENT));
                        p.text(
                            c,
                            Align2::CENTER_CENTER,
                            "N",
                            FontId::proportional(30.0),
                            C_ACCENT,
                        );
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(t!("准备开始安全体检", "Ready to scan"))
                                .size(20.0)
                                .strong()
                                .color(C_TEXT),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(tf!(
                                "{d} 个安全域 · {n} 项检查点 · 预计数秒完成",
                                "{d} security domains · {n} checks · a few seconds",
                                d = crate::model::Domain::ALL.len(),
                                n = crate::checks::all().len()
                            ))
                            .size(12.3)
                            .color(C_MUTED),
                        );
                        ui.add_space(14.0);
                        ui.horizontal_wrapped(|ui| {
                            pill(ui, t!("只读检查", "Read-only"), C_ACCENT, C_ACCENT_SOFT);
                            pill(ui, t!("离线运行", "Offline"), C_ACCENT, C_ACCENT_SOFT);
                            pill(ui, t!("可回滚修复", "Reversible fixes"), C_ACCENT, C_ACCENT_SOFT);
                        });
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(t!(
                                "体检不会改动系统；需要管理员权限的项目在提权后自动生效",
                                "A scan never changes the system; items needing administrator rights work because the tool is elevated"
                            ))
                            .size(10.8)
                            .color(C_FAINT),
                        );
                    });
                });
            }
            return;
        };

        if rep.meta.canceled {
            soft_show(ui, Color32::from_rgb(52, 42, 22), 10, |ui| {
                ui.label(
                    RichText::new(t!(
                        "本次体检已停止：结果只包含已完成的检查项。",
                        "This scan was stopped: the result only contains the checks that had finished."
                    ))
                    .size(12.0)
                    .color(C_MED),
                );
            });
            ui.add_space(8.0);
        }

        let mut filter = self.filter;
        let mut show_ok = self.show_ok;
        let mut search = std::mem::take(&mut self.search);
        let mut goto_fix: Option<String> = None;
        let score = rep.stored_score();
        let breakdown = rep.score_breakdown();
        let sc = score_color(score);
        card_show(ui, 16, |ui| {
            ui.horizontal(|ui| {
                score_ring(ui, score, sc, 146.0);
                ui.add_space(12.0);
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(grade_text(score))
                                .size(21.0)
                                .strong()
                                .color(sc),
                        );
                        ui.label(
                            RichText::new(tf!(
                                "发现 {n} 项风险",
                                "{n} issues found",
                                n = rep.issue_count()
                            ))
                            .size(16.0)
                            .strong()
                            .color(C_TEXT),
                        );
                        if rep.meta.canceled {
                            pill(
                                ui,
                                t!("部分结果", "partial"),
                                C_MED,
                                Color32::from_rgb(60, 48, 22),
                            );
                        }
                    });
                    ui.label(
                        RichText::new(tf!(
                            "{d} 个域 · {n} 项检查 · 用时 {s:.1} 秒 · {id}",
                            "{d} domains · {n} checks · {s:.1}s · {id}",
                            d = crate::model::Domain::ALL.len(),
                            n = rep.results.len(),
                            s = rep.meta.elapsed_ms as f64 / 1000.0,
                            id = rep.meta.run_id
                        ))
                        .size(11.2)
                        .color(C_MUTED),
                    );
                    if breakdown.review_count > 0 {
                        ui.label(
                            RichText::new(tf!(
                                "确认项口径：{c} 分 · 需确认 {n} 项（主评分按半分计）",
                                "Confirmed-only score: {c} · {n} review items (main score counts them at half weight)",
                                c = breakdown.confirmed_score,
                                n = breakdown.review_count
                            ))
                            .size(11.2)
                            .color(C_MUTED),
                        );
                    }
                    ui.add_space(10.0);
                    let mut clicked: Option<Severity> = None;
                    let tile_w = ((ui.available_width() - 4.0 * 8.0) / 5.0).max(74.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        for sev in [
                            Severity::Critical,
                            Severity::High,
                            Severity::Medium,
                            Severity::Low,
                            Severity::Info,
                        ] {
                            if stat_tile(
                                ui,
                                &sev.name(),
                                rep.count(sev),
                                sev_color(sev),
                                filter == Some(sev),
                                tile_w,
                            )
                            .clicked()
                            {
                                clicked = Some(sev);
                            }
                        }
                    });
                    if let Some(sev) = clicked {
                        filter = if filter == Some(sev) { None } else { Some(sev) };
                    }
                    let review_n = rep
                        .findings()
                        .filter(|f| f.tier == Tier::Review && f.severity.is_issue())
                        .count();
                    if review_n > 0 {
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new(tf!(
                                "其中 {n} 条为“需确认”启发式发现（按半分计入评分）",
                                "{n} heuristic findings are marked needs review (half weight)",
                                n = review_n
                            ))
                            .size(10.6)
                            .color(C_FAINT),
                        );
                    }
                });
            });
        });
        ui.add_space(10.0);

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
            let all_n = rep.findings().filter(|f| f.severity.is_issue()).count();
            if chip(
                ui,
                tf!("全部 {n}", "All {n}", n = all_n),
                filter.is_none(),
                C_ACCENT,
            )
            .clicked()
            {
                filter = None;
            }
            for sev in [
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Info,
            ] {
                let active = filter == Some(sev);
                if chip(
                    ui,
                    format!("{} {}", sev.name(), rep.count(sev)),
                    active,
                    sev_color(sev),
                )
                .clicked()
                {
                    filter = if active { None } else { Some(sev) };
                }
            }
            let show_label = if show_ok {
                t!("● 显示通过/跳过", "● Show passed/skipped")
            } else {
                t!("○ 显示通过/跳过", "○ Show passed/skipped")
            };
            if chip(ui, show_label, show_ok, C_LOW).clicked() {
                show_ok = !show_ok;
            }
            ui.add(
                egui::TextEdit::singleline(&mut search)
                    .hint_text(t!(
                        "搜索标题、说明、证据…",
                        "Search title, detail, evidence…"
                    ))
                    .desired_width(190.0),
            );
        });
        ui.add_space(6.0);

        let needle = search.trim().to_lowercase();
        let mut list: Vec<&crate::model::Finding> = rep
            .findings()
            .filter(|f| {
                if let Some(flt) = filter {
                    if f.severity != flt {
                        return false;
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
                    return false;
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
                        return false;
                    }
                }
                true
            })
            .collect();
        list.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| a.domain.cmp(&b.domain))
                .then_with(|| a.title.cmp(&b.title))
        });
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(t!("发现列表", "Findings"))
                    .size(13.0)
                    .strong()
                    .color(C_TEXT),
            );
            ui.label(
                RichText::new(tf!("{n} 项", "{n} items", n = list.len()))
                    .size(11.0)
                    .color(C_FAINT),
            );
        });
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .id_salt("findings_scroll")
            .show(ui, |ui| {
                if list.is_empty() {
                    soft_show(ui, C_CARD, 20, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new(t!(
                                    "没有符合筛选条件的条目。",
                                    "No findings match the filter."
                                ))
                                .size(12.0)
                                .color(C_MUTED),
                            );
                        });
                    });
                }
                for f in &list {
                    Frame::default()
                        .fill(C_CARD)
                        .stroke(Stroke::new(1.0_f32, C_BORDER))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            let job = finding_header_job(f, zh, ui.available_width() - 42.0);
                            egui::CollapsingHeader::new(job)
                                .id_salt(&f.id)
                                .default_open(matches!(
                                    f.severity,
                                    Severity::Critical | Severity::High
                                ))
                                .show(ui, |ui| {
                                    if !f.detail.trim().is_empty() {
                                        ui.add_space(4.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&f.detail).size(12.5).color(C_MUTED),
                                            )
                                            .wrap(),
                                        );
                                        ui.add_space(6.0);
                                    }
                                    if !f.evidence.is_empty() {
                                        Frame::default()
                                            .fill(C_INPUT)
                                            .stroke(Stroke::new(1.0_f32, C_BORDER_SOFT))
                                            .corner_radius(CornerRadius::same(9))
                                            .inner_margin(Margin::same(10))
                                            .show(ui, |ui| {
                                                ui.set_min_width(ui.available_width());
                                                for (i, e) in f.evidence.iter().enumerate() {
                                                    if i > 0 {
                                                        ui.add_space(2.0);
                                                    }
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(e)
                                                                .monospace()
                                                                .size(11.2)
                                                                .color(Color32::from_rgb(
                                                                    190, 205, 220,
                                                                )),
                                                        )
                                                        .wrap(),
                                                    );
                                                }
                                            });
                                        ui.add_space(6.0);
                                    }
                                    if !f.advice.trim().is_empty() {
                                        Frame::default()
                                            .fill(C_ACCENT_SOFT)
                                            .corner_radius(CornerRadius::same(9))
                                            .inner_margin(Margin::symmetric(12, 8))
                                            .show(ui, |ui| {
                                                ui.set_min_width(ui.available_width());
                                                ui.label(
                                                    RichText::new(t!("处置建议", "Advice"))
                                                        .size(10.5)
                                                        .color(C_ACCENT)
                                                        .strong(),
                                                );
                                                ui.add_space(2.0);
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&f.advice)
                                                            .size(12.2)
                                                            .color(C_TEXT),
                                                    )
                                                    .wrap(),
                                                );
                                            });
                                        ui.add_space(6.0);
                                    }
                                    for (i, m) in f.manual.iter().enumerate() {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                RichText::new(format!("{}.", i + 1))
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(C_ACCENT),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(m).size(12.2).color(C_TEXT),
                                                )
                                                .wrap(),
                                            );
                                        });
                                    }
                                    if let Some(fx) = &f.fix {
                                        ui.add_space(4.0);
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                RichText::new(tf!(
                                                    "修复编号  {id}",
                                                    "Fix id  {id}",
                                                    id = fx
                                                ))
                                                .monospace()
                                                .size(10.8)
                                                .color(C_MUTED),
                                            );
                                            if small_accent_button(
                                                ui,
                                                t!("在修复页勾选", "Select on Fix tab"),
                                                C_ACCENT,
                                            )
                                            .clicked()
                                            {
                                                goto_fix = Some(fx.clone());
                                            }
                                        });
                                    }
                                });
                        });
                    ui.add_space(6.0);
                }
            });

        self.filter = filter;
        self.show_ok = show_ok;
        self.search = search;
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
        let busy = self.busy;
        let any_checked = self.fix_items.iter().any(|i| i.checked);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(t!("修复与加固", "Remediation"))
                        .size(24.0)
                        .strong()
                        .color(C_TEXT),
                );
                ui.label(
                    RichText::new(t!(
                        "先演练再执行；每处修改先写回滚记录，改完回读复验",
                        "Dry-run first; every change is journaled before it is made and verified by reading it back"
                    ))
                    .size(12.2)
                    .color(C_MUTED),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if busy {
                    if danger_button(ui, t!("停止修复", "Stop fixing")).clicked() {
                        self.cancel.store(true, Ordering::Relaxed);
                        self.notice = Some((
                            t!(
                                "正在停止：当前修复步骤完成后停止，剩余步骤跳过；已做的修改仍可回滚。",
                                "Stopping: the current step will finish, remaining steps are skipped; changes already made can still be rolled back."
                            )
                            .to_string(),
                            true,
                        ));
                    }
                } else {
                    if primary_button(
                        ui,
                        t!("执行所选修复…", "Apply selected fixes…"),
                        any_checked,
                    )
                    .clicked()
                    {
                        self.confirm_apply = true;
                    }
                    if secondary_button_enabled(ui, t!("演练", "Dry run"), any_checked).clicked() {
                        self.start_fix(true);
                    }
                }
            });
        });
        ui.add_space(12.0);

        card_show(ui, 14, |ui| {
            ui.horizontal_wrapped(|ui| match &self.report_dir {
                Some(d) => {
                    pill(
                        ui,
                        t!("依据本次体检报告", "Based on this scan"),
                        C_ACCENT,
                        C_ACCENT_SOFT,
                    );
                    ui.label(
                        RichText::new(d.display().to_string())
                            .monospace()
                            .size(10.5)
                            .color(C_FAINT),
                    );
                }
                None => {
                    pill(
                        ui,
                        t!("尚无体检报告", "No scan report yet"),
                        C_MED,
                        Color32::from_rgb(60, 48, 22),
                    );
                    ui.label(
                        RichText::new(t!(
                            "可直接勾选下方项目，或先到“安全体检”页体检",
                            "Tick items below or run a scan first"
                        ))
                        .size(11.0)
                        .color(C_MUTED),
                    );
                }
            });
            ui.label(
                RichText::new(t!(
                    "“推荐”组默认勾选；“需确认”组会改变局域网共享、登录方式或需要重启，默认不勾选。每处修改都先写入回滚记录，可在“回滚中心”撤销。",
                    "The Recommended group is pre-selected; the Confirm group changes LAN sharing / logon behaviour or needs a reboot and is off by default. Every change is journaled first and can be rolled back on the Rollback page."
                ))
                .size(11.5)
                .color(C_MUTED),
            );
            if busy {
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
                    ui.add_space(6.0);
                    progress_bar(ui, frac, C_ACCENT);
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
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
                        ui.label(RichText::new(eta_txt).size(11.2).color(C_TEXT));
                        if self.cancel.load(Ordering::Relaxed) {
                            pill(
                                ui,
                                t!("正在停止…", "stopping…"),
                                C_MED,
                                Color32::from_rgb(60, 48, 22),
                            );
                        }
                        for r in running.iter().take(2) {
                            ui.label(
                                RichText::new(format!(
                                    "{} — {}",
                                    t!("当前步骤", "current step"),
                                    r.title
                                ))
                                .size(11.0)
                                .color(C_LOW),
                            );
                        }
                    });
                }
            }
        });
        ui.add_space(10.0);

        let mut change: Option<(usize, bool)> = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .id_salt("fix_scroll")
            .show(ui, |ui| {
                if let Some(res) = &self.fix_result {
                    card_show(ui, 14, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(if self.fix_is_dry {
                                    t!("演练结果", "Dry-run result")
                                } else {
                                    t!("修复结果", "Fix result")
                                })
                                .size(15.0)
                                .strong()
                                .color(C_TEXT),
                            );
                            if !self.fix_is_dry {
                                if res.undoable {
                                    pill(
                                        ui,
                                        tf!(
                                            "回滚编号 {id}",
                                            "Undo id {id}",
                                            id = res.run_id
                                        ),
                                        C_ACCENT,
                                        C_ACCENT_SOFT,
                                    );
                                } else {
                                    pill(
                                        ui,
                                        t!(
                                            "单向操作 · 无回滚记录",
                                            "one-way · nothing to undo"
                                        ),
                                        C_MUTED,
                                        C_CARD2,
                                    );
                                }
                                if res.reboot_required {
                                    pill(
                                        ui,
                                        t!("需重启后生效", "reboot required"),
                                        C_MED,
                                        Color32::from_rgb(60, 48, 22),
                                    );
                                }
                            }
                            if res.canceled {
                                pill(
                                    ui,
                                    t!("已请求停止", "stopped on request"),
                                    C_MED,
                                    Color32::from_rgb(60, 48, 22),
                                );
                            }
                        });
                        ui.add_space(8.0);
                        for s in &res.steps {
                            Frame::default()
                                .fill(C_CARD2)
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::symmetric(12, 7))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    let job = step_header_job(s, ui.available_width() - 42.0);
                                    egui::CollapsingHeader::new(job)
                                        .id_salt(&s.id)
                                        .default_open(s.status == StepStatus::Failed)
                                        .show(ui, |ui| {
                                            if s.detail.is_empty() {
                                                ui.label(
                                                    RichText::new(t!(
                                                        "（没有细节）",
                                                        "(no details)"
                                                    ))
                                                    .size(11.5)
                                                    .color(C_MUTED),
                                                );
                                            }
                                            for l in &s.detail {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(l)
                                                            .monospace()
                                                            .size(11.2)
                                                            .color(C_MUTED),
                                                    )
                                                    .wrap(),
                                                );
                                            }
                                        });
                                });
                            ui.add_space(4.0);
                        }
                    });
                    ui.add_space(10.0);
                }

                for group in [Group::Recommended, Group::Confirm] {
                    let total_g = self
                        .fix_items
                        .iter()
                        .filter(|i| i.def.group == group)
                        .count();
                    let sel_g = self
                        .fix_items
                        .iter()
                        .filter(|i| i.def.group == group && i.checked)
                        .count();
                    card_show(ui, 14, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(group.name())
                                    .size(14.5)
                                    .strong()
                                    .color(C_TEXT),
                            );
                            pill(
                                ui,
                                tf!(
                                    "已选 {s} / {t}",
                                    "{s} / {t} selected",
                                    s = sel_g,
                                    t = total_g
                                ),
                                C_ACCENT,
                                C_ACCENT_SOFT,
                            );
                            ui.label(
                                RichText::new(match group {
                                    Group::Recommended => t!(
                                        "默认用于大多数个人电脑，修复明确降低防护的配置（含 2 个单向操作）",
                                        "Safe defaults for most PCs; includes 2 one-way operations"
                                    ),
                                    Group::Confirm => t!(
                                        "会改变局域网共享、登录方式或需要重启，请逐项确认",
                                        "Changes LAN sharing / logon behaviour or needs a reboot; confirm each item"
                                    ),
                                })
                                .size(11.0)
                                .color(C_MUTED),
                            );
                        });
                        ui.add_space(4.0);
                        for (idx, it) in self.fix_items.iter_mut().enumerate() {
                            if it.def.group != group {
                                continue;
                            }
                            let mut checked = it.checked;
                            let mut toggled = false;
                            Frame::default()
                                .fill(if checked {
                                    C_CARD2
                                } else {
                                    Color32::TRANSPARENT
                                })
                                .corner_radius(CornerRadius::same(9))
                                .inner_margin(Margin::symmetric(8, 6))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        let before = checked;
                                        check_toggle(ui, &mut checked, !busy);
                                        if checked != before {
                                            toggled = true;
                                        }
                                        ui.add_space(2.0);
                                        ui.vertical(|ui| {
                                            ui.horizontal_wrapped(|ui| {
                                                ui.label(
                                                    RichText::new((it.def.title)())
                                                        .size(13.0)
                                                        .strong()
                                                        .color(C_TEXT),
                                                );
                                                if it.def.one_way() {
                                                    pill(
                                                        ui,
                                                        t!("单向", "one-way"),
                                                        C_MED,
                                                        Color32::from_rgb(60, 48, 22),
                                                    );
                                                }
                                                if it.in_report {
                                                    pill(
                                                        ui,
                                                        t!("报告涉及", "in report"),
                                                        C_ACCENT,
                                                        C_ACCENT_SOFT,
                                                    );
                                                }
                                            });
                                            ui.horizontal_wrapped(|ui| {
                                                ui.label(
                                                    RichText::new(it.def.id)
                                                        .monospace()
                                                        .size(10.5)
                                                        .color(C_FAINT),
                                                );
                                                if let Some(l) = &it.live {
                                                    ui.label(
                                                        RichText::new(l)
                                                            .size(11.0)
                                                            .color(C_LOW),
                                                    );
                                                }
                                            });
                                        });
                                    });
                                });
                            if toggled {
                                change = Some((idx, checked));
                            }
                            ui.add_space(2.0);
                        }
                    });
                    ui.add_space(10.0);
                }
            });
        if let Some((idx, v)) = change {
            if let Some(it) = self.fix_items.get_mut(idx) {
                it.checked = v;
            }
        }
    }
}
