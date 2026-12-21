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

        egui::SidePanel::left("nav")
            .resizable(false)
            .exact_width(212.0)
            .frame(
                Frame::default()
                    .fill(C_SIDEBAR)
                    .inner_margin(Margin::symmetric(12, 16)),
            )
            .show(ctx, |ui| {
                self.ui_sidebar(ui);
            });

        egui::TopBottomPanel::bottom("log")
            .resizable(true)
            .default_height(150.0)
            .min_height(64.0)
            .max_height(320.0)
            .frame(
                Frame::default()
                    .fill(C_PANEL)
                    .stroke(Stroke::new(1.0_f32, C_BORDER_SOFT))
                    .inner_margin(Margin {
                        left: 16,
                        right: 16,
                        top: 6,
                        bottom: 8,
                    }),
            )
            .show(ctx, |ui| {
                self.ui_log(ui);
            });

        egui::CentralPanel::default()
            .frame(
                Frame::default()
                    .fill(C_BG)
                    .inner_margin(Margin {
                        left: 22,
                        right: 22,
                        top: 14,
                        bottom: 12,
                    }),
            )
            .show(ctx, |ui| {
                if self.cjk_font_missing {
                    Frame::default()
                        .fill(Color32::from_rgb(52, 42, 22))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(110, 86, 38)))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(
                                RichText::new(t!(
                                    "未在系统 Fonts 目录找到中文字体（msyh/simhei 等），界面中文可能显示为方块；请安装中文字体或使用 netsafe-cli.exe --lang en。",
                                    "No Chinese font (msyh/simhei ...) was found in the Windows Fonts folder, so CJK text may render as boxes; install a CJK font or use netsafe-cli.exe --lang en."
                                ))
                                .size(12.0)
                                .color(C_MED)
                                .strong(),
                            );
                        });
                    ui.add_space(8.0);
                }
                if let Some((msg, ok)) = self.notice.clone() {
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
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(if ok { "●" } else { "▲" })
                                        .size(10.5)
                                        .color(fg),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(msg).size(12.2).color(C_TEXT),
                                    )
                                    .wrap(),
                                );
                                if small_button(ui, t!("知道了", "Dismiss"), C_MUTED).clicked() {
                                    self.notice = None;
                                }
                            });
                        });
                    ui.add_space(8.0);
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
