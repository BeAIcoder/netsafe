//! Report files: `report.json` (complete data, machine readable) and `report.html`
//! (self-contained graphical report, no external resources).

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

use crate::model::ScanReport;

pub mod html;

pub const JSON_NAME: &str = "report.json";
pub const HTML_NAME: &str = "report.html";

/// Writes `report.json` (UTF-8, indented).
pub fn write_json(dir: &Path, report: &ScanReport) -> Result<PathBuf> {
    let path = dir.join(JSON_NAME);
    let text = serde_json::to_string_pretty(report).context("serialise report")?;
    std::fs::write(&path, text.as_bytes()).with_context(|| format!("write {}", path.display()))?;
    Ok(path)
}

pub fn read_json(path: &Path) -> Result<ScanReport> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))
}

/// Writes `report.html` next to the JSON.
pub fn write_html(dir: &Path, report: &ScanReport) -> Result<PathBuf> {
    let path = dir.join(HTML_NAME);
    let html = html::render(report);
    std::fs::write(&path, html.as_bytes()).with_context(|| format!("write {}", path.display()))?;
    Ok(path)
}

/// Writes every report file and returns their paths.
pub fn write_all(dir: &Path, report: &ScanReport) -> Result<Vec<PathBuf>> {
    let mut out = vec![write_json(dir, report)?];
    match write_html(dir, report) {
        Ok(p) => out.push(p),
        Err(e) => tracing::warn!("html report failed: {e:#}"),
    }
    Ok(out)
}
