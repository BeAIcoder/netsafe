// egui application: modern dark console with a left navigation sidebar, card-based pages
// (Scan / Fix / Undo / History), a painted score ring, severity tiles, expandable finding cards,
// live activity log and confirmation modals.
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use eframe::egui::text::{LayoutJob, TextFormat};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Frame, Layout, Margin, RichText, Stroke,
    StrokeKind,
};

use crate::engine::{self, Event, Progress, ScanOptions, SharedProgress};
use crate::fix::steps::{FixDef, Group};
use crate::fix::{self, FixOptions, FixRunReport, StepStatus, UndoSummary};
use crate::i18n::{self, Lang};
use crate::logging::{self, LogBuffer, Logger, ACTION};
use crate::model::{ScanReport, Severity, Tier};
use crate::paths;
use crate::settings::Settings;
use crate::{t, tf};

// ---------------------------------------------------------------------------------------------
// Palette: deep navy surfaces, teal accent, warm severity colours
// ---------------------------------------------------------------------------------------------

const C_BG: Color32 = Color32::from_rgb(10, 14, 21);
const C_SIDEBAR: Color32 = Color32::from_rgb(13, 18, 27);
const C_PANEL: Color32 = Color32::from_rgb(16, 22, 32);
const C_CARD: Color32 = Color32::from_rgb(20, 28, 41);
const C_CARD2: Color32 = Color32::from_rgb(26, 36, 53);
const C_CARD_HOVER: Color32 = Color32::from_rgb(32, 44, 64);
const C_INPUT: Color32 = Color32::from_rgb(11, 16, 25);
const C_BORDER: Color32 = Color32::from_rgb(40, 54, 75);
const C_BORDER_SOFT: Color32 = Color32::from_rgb(30, 41, 59);
const C_TEXT: Color32 = Color32::from_rgb(231, 237, 246);
const C_MUTED: Color32 = Color32::from_rgb(142, 156, 176);
const C_FAINT: Color32 = Color32::from_rgb(98, 113, 134);
const C_ACCENT: Color32 = Color32::from_rgb(62, 196, 181);
const C_ACCENT_SOFT: Color32 = Color32::from_rgb(22, 58, 62);

const C_CRIT: Color32 = Color32::from_rgb(255, 99, 125);
const C_HIGH: Color32 = Color32::from_rgb(255, 141, 106);
const C_MED: Color32 = Color32::from_rgb(255, 196, 99);
const C_LOW: Color32 = Color32::from_rgb(112, 170, 255);
const C_INFO: Color32 = Color32::from_rgb(150, 164, 184);
const C_OK: Color32 = Color32::from_rgb(78, 207, 148);
const C_ERR: Color32 = Color32::from_rgb(204, 143, 226);

fn sev_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => C_CRIT,
        Severity::High => C_HIGH,
        Severity::Medium => C_MED,
        Severity::Low => C_LOW,
        Severity::Info => C_INFO,
        Severity::Ok => C_OK,
        Severity::Skipped => C_FAINT,
        Severity::Error => C_ERR,
    }
}

fn score_color(score: i32) -> Color32 {
    if score >= 90 {
        C_OK
    } else if score >= 75 {
        C_LOW
    } else if score >= 60 {
        C_MED
    } else {
        C_CRIT
    }
}

fn grade_text(score: i32) -> String {
    if score >= 90 {
        t!("良好", "Good")
    } else if score >= 75 {
        t!("尚可", "Fair")
    } else if score >= 60 {
        t!("需改进", "Needs work")
    } else {
        t!("风险较高", "At risk")
    }
}

fn status_color(s: StepStatus) -> Color32 {
    match s {
        StepStatus::Applied | StepStatus::NeedsReboot => C_OK,
        StepStatus::AlreadyOk => C_MUTED,
        StepStatus::Planned => C_LOW,
        StepStatus::Failed => C_HIGH,
        StepStatus::Skipped => C_FAINT,
    }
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

fn open_in_explorer(p: &std::path::Path) {
    let _ = std::process::Command::new("explorer").arg(p).spawn();
}

// ---------------------------------------------------------------------------------------------
// Window setup: locked dark theme, typography, spacing
// ---------------------------------------------------------------------------------------------

pub fn run() -> anyhow::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 820.0])
            .with_min_inner_size([980.0, 660.0])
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
            setup_theme(&cc.egui_ctx);
            Ok(Box::new(App::new(cjk_font_missing)))
        }),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

fn setup_theme(ctx: &egui::Context) {
    ctx.set_theme(egui::ThemePreference::Dark);

    let mut v = egui::Visuals::dark();
    v.dark_mode = true;
    v.override_text_color = Some(C_TEXT);
    v.panel_fill = C_BG;
    v.window_fill = C_CARD;
    v.window_stroke = Stroke::new(1.0_f32, C_BORDER);
    v.window_corner_radius = CornerRadius::same(14);
    v.window_shadow = egui::epaint::Shadow {
        offset: [0, 10],
        blur: 28,
        spread: 0,
        color: Color32::from_black_alpha(130),
    };
    v.popup_shadow = v.window_shadow;
    v.menu_corner_radius = CornerRadius::same(9);
    v.extreme_bg_color = C_INPUT;
    v.faint_bg_color = C_CARD2;
    v.code_bg_color = C_INPUT;
    v.hyperlink_color = C_ACCENT;
    v.warn_fg_color = C_MED;
    v.error_fg_color = C_HIGH;
    v.selection.bg_fill = C_ACCENT_SOFT;
    v.selection.stroke = Stroke::new(1.0_f32, C_ACCENT);
    v.collapsing_header_frame = false;
    v.indent_has_left_vline = false;
    v.striped = false;
    v.interact_cursor = Some(egui::CursorIcon::PointingHand);
    v.window_highlight_topmost = false;

    let radius = CornerRadius::same(8);
    v.widgets.noninteractive.bg_fill = C_CARD;
    v.widgets.noninteractive.weak_bg_fill = C_CARD;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, C_BORDER_SOFT);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, C_TEXT);
    v.widgets.noninteractive.corner_radius = radius;

    v.widgets.inactive.bg_fill = C_CARD2;
    v.widgets.inactive.weak_bg_fill = C_CARD2;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, C_BORDER);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, C_TEXT);
    v.widgets.inactive.corner_radius = radius;

    v.widgets.hovered.bg_fill = C_CARD_HOVER;
    v.widgets.hovered.weak_bg_fill = C_CARD_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, C_ACCENT);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, C_TEXT);
    v.widgets.hovered.corner_radius = radius;

    v.widgets.active.bg_fill = C_ACCENT_SOFT;
    v.widgets.active.weak_bg_fill = C_ACCENT_SOFT;
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, C_ACCENT);
    v.widgets.active.fg_stroke = Stroke::new(1.0_f32, C_TEXT);
    v.widgets.active.corner_radius = radius;

    v.widgets.open = v.widgets.active;

    let mut style = (*ctx.style()).clone();
    style.visuals = v;
    style
        .text_styles
        .insert(egui::TextStyle::Small, FontId::proportional(11.5));
    style
        .text_styles
        .insert(egui::TextStyle::Body, FontId::proportional(13.5));
    style
        .text_styles
        .insert(egui::TextStyle::Button, FontId::proportional(13.5));
    style
        .text_styles
        .insert(egui::TextStyle::Heading, FontId::proportional(22.0));
    style
        .text_styles
        .insert(egui::TextStyle::Monospace, FontId::monospace(12.0));
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(11.0, 6.0);
    style.spacing.interact_size = egui::vec2(36.0, 28.0);
    style.spacing.icon_width = 16.0;
    style.spacing.icon_width_inner = 9.0;
    style.spacing.icon_spacing = 8.0;
    style.spacing.window_margin = Margin::same(16);
    style.spacing.menu_margin = Margin::same(8);
    style.spacing.indent = 16.0;
    ctx.set_style(style);
}

fn load_font_file(fonts: &mut egui::FontDefinitions, key: &str, path: &std::path::Path) -> bool {
    if let Ok(data) = std::fs::read(path) {
        let mut fd = egui::FontData::from_owned(data);
        fd.index = 0;
        fonts.font_data.insert(key.to_string(), Arc::new(fd));
        true
    } else {
        false
    }
}

/// Loads Segoe UI (Latin sans), Microsoft YaHei (CJK fallback) and Consolas (mono) from the
/// Windows Fonts folder. Returns false when no CJK font could be found (the UI shows a warning).
fn load_system_fonts(fonts: &mut egui::FontDefinitions) -> bool {
    let fonts_dir =
        std::path::PathBuf::from(format!(r"{}\Fonts", crate::sys::sysinfo::windows_dir()));
    let mut cjk_key: Option<&'static str> = None;
    for name in [
        "msyh.ttc",
        "msyh.ttf",
        "simhei.ttf",
        "simsun.ttc",
        "Deng.ttf",
    ] {
        if load_font_file(fonts, "ui_cjk", &fonts_dir.join(name)) {
            cjk_key = Some("ui_cjk");
            break;
        }
    }
    let mut prop: Vec<String> = Vec::new();
    if load_font_file(fonts, "ui_sans", &fonts_dir.join("segoeui.ttf")) {
        prop.push("ui_sans".to_string());
    }
    if let Some(c) = cjk_key {
        prop.push(c.to_string());
    }
    if let Some(existing) = fonts.families.get(&egui::FontFamily::Proportional) {
        prop.extend(existing.iter().cloned());
    }
    fonts.families.insert(egui::FontFamily::Proportional, prop);

    let mut mono: Vec<String> = Vec::new();
    if load_font_file(fonts, "ui_mono", &fonts_dir.join("consola.ttf")) {
        mono.push("ui_mono".to_string());
    }
    if let Some(c) = cjk_key {
        mono.push(c.to_string());
    }
    if let Some(existing) = fonts.families.get(&egui::FontFamily::Monospace) {
        mono.extend(existing.iter().cloned());
    }
    fonts.families.insert(egui::FontFamily::Monospace, mono);
    cjk_key.is_some()
}

// ---------------------------------------------------------------------------------------------
// Reusable visuals
// ---------------------------------------------------------------------------------------------

fn card_frame(margin: i8) -> Frame {
    Frame::default()
        .fill(C_CARD)
        .stroke(Stroke::new(1.0_f32, C_BORDER))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(margin))
}

fn soft_frame(fill: Color32, margin: i8) -> Frame {
    Frame::default()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, C_BORDER_SOFT))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(margin))
}

/// Full-width card: `Frame::show` only allocates the width of its content, so force the inner
/// ui to fill the available width before adding content.
fn card_show<R>(
    ui: &mut egui::Ui,
    margin: i8,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    card_frame(margin).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        add(ui)
    })
}

fn soft_show<R>(
    ui: &mut egui::Ui,
    fill: Color32,
    margin: i8,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    soft_frame(fill, margin).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        add(ui)
    })
}

fn pill(ui: &mut egui::Ui, text: impl Into<String>, fg: Color32, bg: Color32) {
    Frame::default()
        .fill(bg)
        .corner_radius(CornerRadius::same(99))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.add(egui::Label::new(
                RichText::new(text).size(10.5).color(fg).strong(),
            ));
        });
}

fn chip(
    ui: &mut egui::Ui,
    label: impl Into<String>,
    active: bool,
    color: Color32,
) -> egui::Response {
    let text = RichText::new(label)
        .size(12.0)
        .color(if active { C_BG } else { C_TEXT });
    ui.add(
        egui::Button::new(text)
            .fill(if active { color } else { C_CARD2 })
            .stroke(Stroke::new(1.0_f32, if active { color } else { C_BORDER }))
            .corner_radius(16)
            .min_size(egui::vec2(0.0, 26.0)),
    )
}

fn toggle_chip(ui: &mut egui::Ui, on: &mut bool, label: impl Into<String>) -> egui::Response {
    let mark = if *on { "●" } else { "○" };
    let r = chip(ui, format!("{mark}  {}", label.into()), *on, C_ACCENT);
    if r.clicked() {
        *on = !*on;
    }
    r
}

fn primary_button(ui: &mut egui::Ui, text: impl Into<String>, enabled: bool) -> egui::Response {
    let text = RichText::new(text.into()).size(13.5).color(C_BG).strong();
    ui.add_enabled(
        enabled,
        egui::Button::new(text)
            .fill(C_ACCENT)
            .stroke(Stroke::NONE)
            .corner_radius(10)
            .min_size(egui::vec2(0.0, 34.0)),
    )
}

fn secondary_button(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    let text = RichText::new(text.into()).size(12.5).color(C_TEXT);
    ui.add(
        egui::Button::new(text)
            .fill(C_CARD2)
            .stroke(Stroke::new(1.0_f32, C_BORDER))
            .corner_radius(9)
            .min_size(egui::vec2(0.0, 32.0)),
    )
}

fn secondary_button_enabled(
    ui: &mut egui::Ui,
    text: impl Into<String>,
    enabled: bool,
) -> egui::Response {
    let text = RichText::new(text.into()).size(12.5).color(C_TEXT);
    ui.add_enabled(
        enabled,
        egui::Button::new(text)
            .fill(C_CARD2)
            .stroke(Stroke::new(1.0_f32, C_BORDER))
            .corner_radius(9)
            .min_size(egui::vec2(0.0, 32.0)),
    )
}

fn danger_button(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    let text = RichText::new(text.into()).size(12.5).color(C_HIGH).strong();
    ui.add(
        egui::Button::new(text)
            .fill(Color32::from_rgb(56, 32, 38))
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(120, 62, 68)))
            .corner_radius(9)
            .min_size(egui::vec2(0.0, 32.0)),
    )
}

fn small_button(ui: &mut egui::Ui, text: impl Into<String>, tint: Color32) -> egui::Response {
    ui.scope(|ui| {
        ui.spacing_mut().button_padding = egui::vec2(8.0, 3.0);
        ui.add(
            egui::Button::new(RichText::new(text.into()).size(11.5).color(tint))
                .fill(C_CARD2)
                .stroke(Stroke::new(1.0_f32, C_BORDER))
                .corner_radius(8)
                .min_size(egui::vec2(0.0, 24.0)),
        )
    })
    .inner
}

fn small_accent_button(
    ui: &mut egui::Ui,
    text: impl Into<String>,
    tint: Color32,
) -> egui::Response {
    ui.scope(|ui| {
        ui.spacing_mut().button_padding = egui::vec2(8.0, 3.0);
        ui.add(
            egui::Button::new(RichText::new(text.into()).size(11.5).color(tint).strong())
                .fill(C_ACCENT_SOFT)
                .stroke(Stroke::new(1.0_f32, C_ACCENT))
                .corner_radius(8)
                .min_size(egui::vec2(0.0, 24.0)),
        )
    })
    .inner
}

fn check_toggle(ui: &mut egui::Ui, checked: &mut bool, enabled: bool) {
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), sense);
    let hovered = enabled && resp.hovered();
    let fill = if *checked {
        C_ACCENT
    } else if hovered {
        C_CARD_HOVER
    } else {
        C_CARD2
    };
    let stroke = if *checked || hovered {
        Stroke::new(1.2_f32, C_ACCENT)
    } else {
        Stroke::new(1.2_f32, C_MUTED)
    };
    let p = ui.painter();
    p.rect(
        rect,
        CornerRadius::same(5),
        fill,
        stroke,
        StrokeKind::Inside,
    );
    if *checked {
        let c = rect.center();
        let pts = vec![
            c + egui::vec2(-4.2, 0.2),
            c + egui::vec2(-1.2, 3.0),
            c + egui::vec2(4.4, -3.2),
        ];
        p.add(egui::Shape::line(pts, Stroke::new(2.2_f32, C_BG)));
    }
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if enabled && resp.clicked() {
        *checked = !*checked;
    }
}

fn progress_bar(ui: &mut egui::Ui, frac: f32, color: Color32) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 8.0), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(4), C_BORDER_SOFT);
    let frac = frac.clamp(0.0, 1.0);
    if frac > 0.0 {
        let mut fill = rect;
        fill.set_width((rect.width() * frac).max(4.0));
        p.rect_filled(fill, CornerRadius::same(4), color);
    }
}

fn score_ring(ui: &mut egui::Ui, score: i32, color: Color32, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let c = rect.center();
    let r = size * 0.40;
    let p = ui.painter();
    p.circle_stroke(c, r, Stroke::new(11.0_f32, C_BORDER));
    let frac = (score.clamp(0, 100) as f32) / 100.0;
    if frac > 0.001 {
        let steps = 80usize;
        let mut pts = Vec::with_capacity(steps + 1);
        for i in 0..=steps {
            let a = -std::f32::consts::FRAC_PI_2
                + std::f32::consts::TAU * frac * (i as f32 / steps as f32);
            pts.push(c + egui::vec2(a.cos() * r, a.sin() * r));
        }
        if let (Some(first), Some(last)) = (pts.first().copied(), pts.last().copied()) {
            p.circle_filled(first, 5.5, color);
            p.circle_filled(last, 5.5, color);
        }
        p.add(egui::Shape::line(pts, Stroke::new(11.0_f32, color)));
    }
    p.text(
        c + egui::vec2(0.0, -5.0),
        Align2::CENTER_CENTER,
        score.to_string(),
        FontId::proportional(size * 0.27),
        C_TEXT,
    );
    p.text(
        c + egui::vec2(0.0, size * 0.12),
        Align2::CENTER_CENTER,
        "/ 100",
        FontId::proportional(10.5),
        C_MUTED,
    );
}

fn stat_tile(
    ui: &mut egui::Ui,
    label: &str,
    count: usize,
    color: Color32,
    selected: bool,
    width: f32,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, 54.0), egui::Sense::click());
    let fill = if selected {
        Color32::from_rgb(30, 44, 59)
    } else if resp.hovered() {
        C_CARD_HOVER
    } else {
        C_CARD2
    };
    let stroke = if selected {
        Stroke::new(1.2_f32, color)
    } else {
        Stroke::new(1.0_f32, C_BORDER_SOFT)
    };
    let p = ui.painter();
    p.rect(
        rect,
        CornerRadius::same(10),
        fill,
        stroke,
        StrokeKind::Inside,
    );
    p.circle_filled(rect.left_top() + egui::vec2(13.0, 14.0), 3.0, color);
    p.text(
        rect.left_top() + egui::vec2(21.0, 7.0),
        Align2::LEFT_TOP,
        count.to_string(),
        FontId::proportional(18.0),
        C_TEXT,
    );
    p.text(
        rect.left_top() + egui::vec2(13.0, 33.0),
        Align2::LEFT_TOP,
        label,
        FontId::proportional(10.5),
        C_MUTED,
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn finding_header_job(f: &crate::model::Finding, zh: bool, max_width: f32) -> LayoutJob {
    let mut job = LayoutJob::default();
    job.wrap.max_width = max_width.max(180.0);
    let col = sev_color(f.severity);
    let fmt = |size: f32, color: Color32| TextFormat {
        font_id: FontId::proportional(size),
        color,
        ..Default::default()
    };
    job.append("● ", 0.0, fmt(10.5, col));
    job.append(&f.severity.name(), 0.0, fmt(12.0, col));
    job.append("    ", 0.0, fmt(12.0, C_MUTED));
    job.append(&f.title, 0.0, fmt(14.0, C_TEXT));
    job.append(
        &format!("   ·  {}", f.domain.name()),
        0.0,
        fmt(11.0, C_MUTED),
    );
    if f.tier == Tier::Review {
        job.append(
            if zh {
                "   ·  需确认"
            } else {
                "   ·  needs review"
            },
            0.0,
            fmt(11.0, C_MED),
        );
    }
    if f.fix.is_some() {
        job.append(
            if zh {
                "   ·  可自动修复"
            } else {
                "   ·  auto-fix"
            },
            0.0,
            fmt(11.0, C_ACCENT),
        );
    }
    job
}

fn step_header_job(s: &crate::fix::StepResult, max_width: f32) -> LayoutJob {
    let mut job = LayoutJob::default();
    job.wrap.max_width = max_width.max(180.0);
    let col = status_color(s.status);
    let fmt = |size: f32, color: Color32| TextFormat {
        font_id: FontId::proportional(size),
        color,
        ..Default::default()
    };
    job.append("● ", 0.0, fmt(10.5, col));
    job.append(&s.status.name(), 0.0, fmt(12.0, col));
    job.append("    ", 0.0, fmt(12.0, C_MUTED));
    job.append(&s.title, 0.0, fmt(13.5, C_TEXT));
    job.append(&format!("  —  {}", s.summary), 0.0, fmt(11.0, C_MUTED));
    job
}

fn nav_item(ui: &mut egui::Ui, title: &str, sub: &str, active: bool) -> egui::Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 48.0), egui::Sense::click());
    let fill = if active {
        C_CARD2
    } else if resp.hovered() {
        C_PANEL
    } else {
        Color32::TRANSPARENT
    };
    let p = ui.painter();
    p.rect(
        rect,
        CornerRadius::same(10),
        fill,
        if active {
            Stroke::new(1.0_f32, C_BORDER)
        } else {
            Stroke::NONE
        },
        StrokeKind::Inside,
    );
    if active {
        let bar = egui::Rect::from_min_size(
            rect.left_top() + egui::vec2(1.0, 12.0),
            egui::vec2(3.0, rect.height() - 24.0),
        );
        p.rect_filled(bar, CornerRadius::same(2), C_ACCENT);
    }
    p.text(
        rect.left_top() + egui::vec2(16.0, 8.0),
        Align2::LEFT_TOP,
        title,
        FontId::proportional(14.0),
        if active { C_TEXT } else { C_MUTED },
    );
    p.text(
        rect.left_top() + egui::vec2(16.0, 27.0),
        Align2::LEFT_TOP,
        sub,
        FontId::proportional(10.0),
        C_FAINT,
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}
