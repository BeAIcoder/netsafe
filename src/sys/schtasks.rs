//! Scheduled tasks read straight from `Windows\System32\Tasks`: one XML file per task, in folders
//! that mirror the task path. Much faster than `schtasks /query` per task and gives the actions,
//! triggers and principal of every task.
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::evtlog::element_text;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TaskAction {
    pub command: String,
    pub args: String,
    pub workdir: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TaskInfo {
    /// `\Microsoft\Windows\...\Name`
    pub path: String,
    pub author: String,
    pub date: String,
    pub description: String,
    pub hidden: bool,
    /// `HighestAvailable` or `LeastPrivilege`
    pub run_level: String,
    pub user: String,
    /// `Password`, `S4U`, `InteractiveToken`, `ServiceAccount`, `InteractiveTokenOrPassword`, ...
    pub logon_type: String,
    pub actions: Vec<TaskAction>,
    /// Local names of the trigger elements, e.g. `LogonTrigger`, `BootTrigger`, `TimeTrigger`.
    pub triggers: Vec<String>,
}

fn decode_file(b: &[u8]) -> String {
    if b.len() >= 2 && b[0] == 0xFF && b[1] == 0xFE {
        let units: Vec<u16> = b[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    match std::str::from_utf8(b) {
        Ok(s) => s.trim_start_matches('\u{feff}').to_string(),
        Err(_) => String::from_utf8_lossy(b).to_string(),
    }
}

/// Inner text of every `<local>...</local>` block (prefix insensitive on the open tag).
fn blocks<'a>(xml: &'a str, local: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(rel) = xml[i..].find('<') {
        let lt = i + rel;
        if xml[lt..].starts_with("<!--") {
            match xml[lt..].find("-->") {
                Some(e) => {
                    i = lt + e + 3;
                    continue;
                }
                None => break,
            }
        }
        let Some(gt_rel) = xml[lt..].find('>') else {
            break;
        };
        let gt = lt + gt_rel;
        let tag = &xml[lt + 1..gt];
        if !tag.starts_with(['/', '!', '?']) {
            let qname = tag.split_whitespace().next().unwrap_or("");
            let lname = qname.rsplit(':').next().unwrap_or(qname);
            if lname == local && !tag.ends_with('/') {
                let close = format!("</{qname}>");
                if let Some(end_rel) = xml[gt + 1..].find(&close) {
                    let end = gt + 1 + end_rel;
                    out.push(&xml[gt + 1..end]);
                    i = end + close.len();
                    continue;
                }
            }
        }
        i = gt + 1;
    }
    out
}

fn parse_task(xml: &str, path: String) -> TaskInfo {
    let mut t = TaskInfo {
        path,
        ..Default::default()
    };
    // registration info (new format) or plain <Author>/<Date> (1.1/1.2)
    t.author = element_text(xml, "Author").unwrap_or_default();
    t.date = element_text(xml, "Date").unwrap_or_default();
    if t.author.is_empty() {
        if let Some(ri) = blocks(xml, "RegistrationInfo").first() {
            t.author = element_text(ri, "Author").unwrap_or_default();
            t.date = element_text(ri, "Date").unwrap_or_default();
            t.description = element_text(ri, "Description").unwrap_or_default();
        }
    } else {
        t.description = element_text(xml, "Description").unwrap_or_default();
    }
    // principal
    let principal = blocks(xml, "Principal").into_iter().next().unwrap_or("");
    if !principal.is_empty() {
        t.user = element_text(principal, "UserId").unwrap_or_default();
        t.run_level = element_text(principal, "RunLevel").unwrap_or_default();
        t.logon_type = element_text(principal, "LogonType").unwrap_or_default();
    } else {
        t.user = element_text(xml, "UserId").unwrap_or_default();
    }
    // settings
    let settings = blocks(xml, "Settings").into_iter().next().unwrap_or("");
    t.hidden = element_text(settings, "Hidden")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    // actions
    for ex in blocks(xml, "Exec") {
        t.actions.push(TaskAction {
            command: element_text(ex, "Command").unwrap_or_default(),
            args: element_text(ex, "Arguments").unwrap_or_default(),
            workdir: element_text(ex, "WorkingDirectory").unwrap_or_default(),
        });
    }
    for ch in blocks(xml, "ComHandler") {
        let clsid = element_text(ch, "ClassId").unwrap_or_default();
        t.actions.push(TaskAction {
            command: format!("COM handler {clsid}"),
            args: element_text(ch, "Data").unwrap_or_default(),
            workdir: String::new(),
        });
    }
    // triggers: direct children of <Triggers> whose name ends with "Trigger"
    if let Some(tr) = blocks(xml, "Triggers").into_iter().next() {
        let mut i = 0;
        while let Some(rel) = tr[i..].find('<') {
            let lt = i + rel;
            let Some(gt_rel) = tr[lt..].find('>') else {
                break;
            };
            let gt = lt + gt_rel;
            let tag = &tr[lt + 1..gt];
            if !tag.starts_with(['/', '!', '?']) {
                let qname = tag.split_whitespace().next().unwrap_or("");
                let lname = qname.rsplit(':').next().unwrap_or(qname);
                if lname.ends_with("Trigger") && !t.triggers.iter().any(|x| x == lname) {
                    t.triggers.push(lname.to_string());
                }
            }
            i = gt + 1;
        }
    }
    t
}

/// Every task file under the Tasks directory. Returns the tasks and the number of files that could
/// not be read (some tasks are only readable by SYSTEM).
pub fn all() -> (Vec<TaskInfo>, usize) {
    let root = format!(r"{}\System32\Tasks", super::sysinfo::windows_dir());
    let mut tasks = Vec::new();
    let mut failed = 0usize;
    walk(
        Path::new(&root),
        Path::new(&root),
        0,
        &mut tasks,
        &mut failed,
    );
    tasks.sort_by(|a, b| a.path.cmp(&b.path));
    (tasks, failed)
}

fn walk(dir: &Path, root: &Path, depth: usize, tasks: &mut Vec<TaskInfo>, failed: &mut usize) {
    if depth > 12 {
        return;
    }
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => {
            *failed += 1;
            return;
        }
    };
    for e in rd.flatten() {
        let p = e.path();
        let ft = match e.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if ft.is_dir() {
            // skip junctions/reparse points to be safe
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if e.metadata()
                    .map(|m| m.file_attributes() & 0x400 != 0)
                    .unwrap_or(false)
                {
                    continue;
                }
            }
            walk(&p, root, depth + 1, tasks, failed);
        } else if ft.is_file() {
            let rel = match p.strip_prefix(root) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let text = std::fs::read(&p).map(|b| decode_file(&b));
            match text {
                Ok(xml) => {
                    let relstr = rel.to_string_lossy().replace('/', "\\");
                    let task_path = format!("\\{relstr}");
                    tasks.push(parse_task(&xml, task_path));
                }
                Err(_) => *failed += 1,
            }
        }
    }
}

/// `Windows\System32\Tasks`, where one XML file per task lives.
pub fn tasks_dir() -> String {
    format!(r"{}\System32\Tasks", super::sysinfo::windows_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_task() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>PC\user</Author><Date>2024-01-02T03:04:05</Date><Description>test</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>PC\user</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>PC\user</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><Hidden>true</Hidden></Settings>
  <Actions Context="Author"><Exec><Command>C:\tools\x.exe</Command><Arguments>/a "b c"</Arguments><WorkingDirectory>C:\tools</WorkingDirectory></Exec><Exec><Command>C:\tools\y.exe</Command></Exec></Actions>
</Task>"#;
        let t = parse_task(xml, "\\Test\\T".into());
        assert_eq!(t.author, "PC\\user");
        assert_eq!(t.date, "2024-01-02T03:04:05");
        assert_eq!(t.user, "PC\\user");
        assert_eq!(t.logon_type, "InteractiveToken");
        assert_eq!(t.run_level, "LeastPrivilege");
        assert!(t.hidden);
        assert_eq!(t.triggers, vec!["LogonTrigger".to_string()]);
        assert_eq!(t.actions.len(), 2);
        assert_eq!(t.actions[0].command, "C:\\tools\\x.exe");
        assert_eq!(t.actions[0].args, "/a \"b c\"");
        assert_eq!(t.actions[0].workdir, "C:\\tools");
    }

    #[test]
    fn reads_the_live_task_folder() {
        let (tasks, failed) = all();
        assert!(
            tasks.len() > 30,
            "{} tasks, {failed} unreadable",
            tasks.len()
        );
        assert!(tasks
            .iter()
            .any(|t| t.path.to_ascii_lowercase().contains("microsoft\\windows")));
        assert!(tasks.iter().all(|t| t.path.starts_with('\\')));
    }
}
