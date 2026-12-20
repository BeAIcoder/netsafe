//! Domain "persistence": file integrity baseline comparison (FIM) for hosts-style files,
//! Startup folders and scheduled task files. The baseline is created explicitly with
//! `NetSafe.exe baseline`; a scan only reads it.
use anyhow::Result;

use crate::engine::{add, CheckDef, Ctx};
use crate::fim;
use crate::model::{Domain, Finding, Severity};
use crate::{t, tf};

pub fn register(v: &mut Vec<CheckDef>) {
    add(
        v,
        "fim_changes",
        Domain::Persistence,
        2,
        false,
        || {
            t!(
                "文件完整性基线（hosts/启动目录/计划任务）",
                "File integrity baseline (hosts, startup folders, scheduled tasks)"
            )
        },
        fim_changes,
    );
}

fn short(hash: &str) -> &str {
    hash.get(..8).unwrap_or(hash)
}

fn fim_changes(ctx: &mut Ctx) -> Result<Vec<Finding>> {
    let bpath = fim::baseline_path();
    let watched = fim::watched_files().len();
    let Some(base) = fim::load_baseline() else {
        let mut f = ctx.finding(
            Severity::Info,
            t!(
                "尚未建立文件完整性基线",
                "No file integrity baseline has been created yet"
            ),
        );
        f.detail = t!(
            "文件完整性监视 (FIM) 会对 hosts 等网络配置文件、所有用户的启动文件夹、计划任务目录计算 SHA-256 并保存为基线；之后每次体检对比新增/修改/删除，帮助发现被篡改的自启动项。建立基线本身需要你显式执行一次命令（体检只读）。",
            "File integrity monitoring (FIM) hashes hosts-style files, every user's Startup folder and the scheduled task files with SHA-256 into a baseline; later scans compare added/modified/removed files to expose tampered autostarts. Creating the baseline is explicit (a scan is read-only)."
        );
        f.evidence = vec![format!(
            "baseline: {} (not found) | watched files now: {watched}",
            bpath.display()
        )];
        f.advice = t!(
            "在确认系统干净时运行 NetSafe.exe baseline 建立基线；之后每次体检会在 fim_changes 中显示变化。",
            "Run NetSafe.exe baseline while you believe the system is clean; later scans will report changes in fim_changes."
        );
        return Ok(vec![f]);
    };
    let cur = fim::collect();
    let d = fim::diff(&base.files, &cur);
    if d.is_empty() {
        let mut f = ctx.ok(tf!(
            "文件完整性基线一致（{n} 个文件未变化）",
            "File integrity baseline matches ({n} file(s) unchanged)",
            n = cur.len()
        ));
        f.evidence = vec![format!(
            "baseline: {} (created {}) | files hashed: {}",
            bpath.display(),
            base.created,
            cur.len()
        )];
        return Ok(vec![f]);
    }
    let sev = if d.modified.is_empty() && d.added.is_empty() {
        Severity::Low
    } else {
        Severity::Medium
    };
    let mut f = ctx.finding(
        sev,
        tf!(
            "文件完整性基线发生变化（修改 {m} / 新增 {a} / 删除 {r}）",
            "File integrity baseline changed ({m} modified / {a} added / {r} removed)",
            m = d.modified.len(),
            a = d.added.len(),
            r = d.removed.len()
        ),
    );
    f.detail = t!(
        "以下 hosts 等配置文件、启动文件夹或计划任务文件与基线不一致。Windows 更新、软件安装/卸载都可能改动计划任务或启动项；请逐条确认是否为你本人或可信软件所致。若不认识某个新增/修改的计划任务或启动项，建议立即运行 Defender 完整/离线扫描并检查对应文件与计划任务。",
        "The hosts-style files, Startup folders or scheduled task files below differ from the baseline. Windows updates and software installs/uninstalls can change tasks or startup items; confirm each change is yours or from trusted software. If an added/modified task or startup item is unfamiliar, run a Defender full/offline scan and inspect the file and task."
    );
    let mut ev = vec![format!(
        "baseline: {} (created {}) | current files: {} | watched files: {watched}",
        bpath.display(),
        base.created,
        cur.len()
    )];
    for (o, n) in d.modified.iter().take(20) {
        ev.push(format!(
            "MODIFIED {} | {}… → {}… ({} → {} bytes)",
            n.path,
            short(&o.sha256),
            short(&n.sha256),
            o.size,
            n.size
        ));
    }
    for a in d.added.iter().take(20) {
        if ev.len() < 44 {
            ev.push(format!("ADDED {} ({} bytes)", a.path, a.size));
        }
    }
    for r in d.removed.iter().take(20) {
        if ev.len() < 64 {
            ev.push(format!("REMOVED {} (was {} bytes)", r.path, r.size));
        }
    }
    f.evidence = ev;
    f.advice = t!(
        "确认变化都可信后运行 NetSafe.exe baseline 更新基线；如发现可疑文件或计划任务，请保留样本并用 Windows Defender 完整/离线扫描。",
        "Once every change is confirmed as trusted, run NetSafe.exe baseline to refresh it. For suspicious files or tasks keep a sample and run a Windows Defender full/offline scan."
    );
    Ok(vec![f])
}
