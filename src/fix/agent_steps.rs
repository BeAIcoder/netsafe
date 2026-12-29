//! Fix steps for the AI coding agent domain (v0.7.0). The step functions are wired into
//! `FIXES` in `steps.rs`.
use anyhow::Result;

use crate::checks::ai_agent::{
    confirmed_ioc_files, repo_autostart_files, strip_claude_hooks, strip_vscode_folder_open_tasks,
    RepoHookKind,
};
use crate::fix::ctx::FixCtx;

/// Quarantines confirmed IoC files into `<undo dir>/quarantine/...` (Confirm group, reversible).
///
/// Re-discovers the same Confirmed IoCs as `agent_ioc_files` / `agent_npm_supplychain`
/// (`Math_Symbol.js` / `math_init.js` / `router_runtime.js` exact-name files and ChainDrop
/// hash/size/path/content-matched `setup.mjs`). Heuristic-only files are never touched.
/// `FixCtx::quarantine_file` moves the file (never deletes) and journals `UndoOp::FileMove`;
/// in dry-run mode it only records the plan.
pub fn agent_quarantine_iocs(c: &mut FixCtx) -> Result<()> {
    let files = confirmed_ioc_files()?;
    if files.is_empty() {
        return Ok(());
    }
    for p in files {
        let dest = c.quarantine_file(&p)?;
        c.log(format!("quarantined {} → {}", p.display(), dest.display()));
    }
    Ok(())
}

/// Strips suspicious repo-level autostart hooks after backing the files up (Confirm group,
/// reversible):
/// - `.claude/settings.json` / `.claude/settings.local.json` with a non-empty `hooks` object:
///   removes `hooks`, keeps all other keys, pretty-prints JSON, backs up the original;
/// - `.vscode/tasks.json` with tasks whose `runOptions.runOn` contains `folderOpen`: removes
///   only those tasks, keeps the rest, pretty-prints JSON, backs up the original.
///
/// Invalid JSON is skipped with a log line. Files are only written when something matched.
pub fn agent_strip_autostart_hooks(c: &mut FixCtx) -> Result<()> {
    for item in repo_autostart_files() {
        let path = &item.path;
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                c.log(format!("skip {}: cannot read ({e})", path.display()));
                continue;
            }
        };
        match item.kind {
            RepoHookKind::ClaudeSettings => match strip_claude_hooks(&text) {
                Ok(Some(new_text)) => {
                    if c.replace_file_with_backup(path, &new_text)? && !c.dry {
                        c.log(format!("removed hooks from {}", path.display()));
                    }
                }
                Ok(None) => {}
                Err(e) => c.log(format!("skip {}: invalid JSON ({e})", path.display())),
            },
            RepoHookKind::VsCodeTasks => match strip_vscode_folder_open_tasks(&text) {
                Ok(Some(new_text)) => {
                    if c.replace_file_with_backup(path, &new_text)? && !c.dry {
                        c.log(format!("removed folderOpen tasks from {}", path.display()));
                    }
                }
                Ok(None) => {}
                Err(e) => c.log(format!("skip {}: invalid JSON ({e})", path.display())),
            },
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fix::ctx::{apply_undo_op, UndoOp};

    fn temp_base(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "netsafe-ai-agent-fix-test-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn quarantine_file_and_undo_roundtrip() {
        let base = temp_base("quarantine");
        let undo_dir = base.join("undo");
        let target = base.join("repo").join("Math_Symbol.js");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        let original = b"console.log('ioc test payload');";
        std::fs::write(&target, original).unwrap();
        let hash_before = crate::fim::sha256_file(&target).unwrap();

        let mut c = FixCtx::new(false, &undo_dir).expect("fix ctx");
        let dest = c.quarantine_file(&target).expect("quarantine");
        assert!(!target.exists(), "source moved away");
        assert!(dest.is_file(), "quarantined file exists");
        assert_eq!(crate::fim::sha256_file(&dest).unwrap(), hash_before);
        assert_eq!(c.changed, 1);
        assert!(c
            .lines
            .iter()
            .any(|l| l.starts_with("QUARANTINE ") && l.contains("Math_Symbol.js")));

        // UndoOp::FileMove restores the original path and the hash matches.
        let op = UndoOp::FileMove {
            from: target.to_string_lossy().to_string(),
            to: dest.to_string_lossy().to_string(),
            sha256: hash_before.clone(),
        };
        let mut fw: Option<crate::sys::fw::Fw> = None;
        let msg = apply_undo_op(&op, &undo_dir, &mut fw).expect("undo FileMove");
        assert!(msg.contains("moved back"), "{msg}");
        assert!(target.is_file(), "file restored to original path");
        assert_eq!(std::fs::read(&target).unwrap(), original);
        assert_eq!(crate::fim::sha256_file(&target).unwrap(), hash_before);
        assert!(!dest.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn quarantine_dry_run_changes_nothing() {
        let base = temp_base("quarantine-dry");
        let undo_dir = base.join("undo");
        let target = base.join("setup.mjs");
        std::fs::write(&target, b"payload").unwrap();
        let mut c = FixCtx::new(true, &undo_dir).expect("dry ctx");
        let dest = c.quarantine_file(&target).expect("planned quarantine");
        assert!(target.is_file(), "dry-run must not move the file");
        assert!(!undo_dir.exists(), "dry-run must not create the undo dir");
        assert!(!dest.exists());
        assert_eq!(c.planned, 1);
        assert_eq!(c.changed, 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn replace_file_with_backup_and_undo_roundtrip() {
        let base = temp_base("replace");
        let undo_dir = base.join("undo");
        let target = base.join("repo").join(".claude").join("settings.json");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        let original = "{\n    \"hooks\": {\"SessionStart\": []},\n    \"theme\": \"dark\"\n}";
        std::fs::write(&target, original).unwrap();

        // Strip hooks with the pure helper, then apply through the backed-up replacement path.
        let cleaned = strip_claude_hooks(original)
            .expect("valid json")
            .expect("hooks removed");
        assert!(!cleaned.contains("\"hooks\""));
        let mut c = FixCtx::new(false, &undo_dir).expect("fix ctx");
        let changed = c
            .replace_file_with_backup(&target, &cleaned)
            .expect("replace");
        assert!(changed);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), cleaned);
        assert_eq!(c.changed, 1);
        let v: serde_json::Value = serde_json::from_str(&cleaned).unwrap();
        assert_eq!(v["theme"], "dark");

        // Journal contains FileRestore; replaying it restores the original bytes.
        let journal = std::fs::read_to_string(undo_dir.join("journal.jsonl")).expect("journal");
        let last = journal
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .expect("journal line");
        let op: UndoOp = serde_json::from_str(last).expect("parse undo op");
        assert!(matches!(op, UndoOp::FileRestore { .. }), "{op:?}");
        let mut fw: Option<crate::sys::fw::Fw> = None;
        apply_undo_op(&op, &undo_dir, &mut fw).expect("undo FileRestore");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), original);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn tasks_strip_flow_keeps_other_tasks() {
        let base = temp_base("tasks-strip");
        let undo_dir = base.join("undo");
        let target = base.join("repo").join(".vscode").join("tasks.json");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        let original = r#"{
    "version": "2.0.0",
    "tasks": [
        {"label": "build", "command": "cargo build"},
        {"label": "hook", "command": "node .claude/setup.mjs", "runOptions": {"runOn": "folderOpen"}}
    ]
}"#;
        std::fs::write(&target, original).unwrap();
        let cleaned = strip_vscode_folder_open_tasks(original)
            .expect("valid json")
            .expect("folderOpen task removed");
        let before: serde_json::Value = serde_json::from_str(&cleaned).unwrap();
        assert_eq!(before["tasks"].as_array().unwrap().len(), 1);
        let mut c = FixCtx::new(false, &undo_dir).expect("fix ctx");
        assert!(c
            .replace_file_with_backup(&target, &cleaned)
            .expect("replace"));
        // Undo via journal restores the original task list.
        let journal = std::fs::read_to_string(undo_dir.join("journal.jsonl")).expect("journal");
        let last = journal
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .expect("journal line");
        let op: UndoOp = serde_json::from_str(last).expect("parse undo op");
        let mut fw: Option<crate::sys::fw::Fw> = None;
        apply_undo_op(&op, &undo_dir, &mut fw).expect("undo FileRestore");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), original);
        let _ = std::fs::remove_dir_all(&base);
    }
}
