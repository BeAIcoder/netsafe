//! Context passed to every fix step. It owns the undo journal: each mutation reads the current
//! state first, records it (when applying), performs the change and reads the value back.
//! In dry-run mode nothing is written and every planned change is only logged.
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::sys::cmds::Tool;
use crate::sys::fw::{change_rule as change_rule_obj, describe_change, Fw, RuleChange};
use crate::sys::reg::{self, RegSnapshot, Root};
use crate::sys::{audit, cmds, netapi, scm, security};

/// Every mutation a fix step makes is journaled as one of these, appended to `journal.jsonl`
/// immediately BEFORE the change is made, so an interrupted run can still be rolled back.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum UndoOp {
    Reg {
        snap: RegSnapshot,
    },
    ServiceStart {
        name: String,
        old: u32,
    },
    FirewallRule {
        change: RuleChange,
    },
    /// A firewall rule created by NetSafe (block rule); undo removes it by display name.
    FwRuleRemove {
        name: String,
    },
    FwProfile {
        profile: i32,
        old_enabled: bool,
        old_blocked: bool,
        what: String,
    },
    FileAcl {
        path: String,
        old_sddl: String,
        protected: bool,
    },
    /// A file moved by a fix (quarantine). Undo moves `to` back to `from` and checks `sha256`.
    FileMove {
        from: String,
        to: String,
        #[serde(default)]
        sha256: String,
    },
    /// A file replaced by a fix after a backup was written. Undo copies `backup` over `path`.
    FileRestore {
        path: String,
        backup: String,
    },
    Audit {
        old: Vec<(String, u32)>,
    },
    LogSize {
        channel: String,
        old_bytes: u32,
    },
    /// one entry per profile: (FirewallPolicy sub key, dropped log enabled, size in KB)
    FwLog {
        old: Vec<(String, bool, u32)>,
    },
    SecPolBackup {
        file: String,
    },
    DismFeature {
        name: String,
    },
    UserFlags {
        name: String,
        old_flags: u32,
    },
    /// Something that cannot be restored automatically (e.g. a deleted plain-text password).
    Note {
        text: String,
    },
}

pub struct FixCtx {
    pub dry: bool,
    pub undo_dir: PathBuf,
    journal: Option<File>,
    pub lines: Vec<String>,
    pub planned: usize,
    pub changed: usize,
    pub reboot: bool,
    fw: Option<Fw>,
}

impl FixCtx {
    pub fn new(dry: bool, undo_dir: &Path) -> Result<FixCtx> {
        if !dry {
            if cfg!(test) {
                std::fs::create_dir_all(undo_dir)
                    .with_context(|| format!("create {}", undo_dir.display()))?;
            } else {
                crate::sys::security::ensure_private_dir(undo_dir)
                    .with_context(|| format!("create {}", undo_dir.display()))?;
            }
        }
        let mut ctx = FixCtx {
            dry,
            undo_dir: undo_dir.to_path_buf(),
            journal: None,
            lines: Vec::new(),
            planned: 0,
            changed: 0,
            reboot: false,
            fw: None,
        };
        if !dry {
            let path = undo_dir.join("journal.jsonl");
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .with_context(|| format!("open {}", path.display()))?;
            ctx.journal = Some(f);
        }
        Ok(ctx)
    }

    pub fn log(&mut self, s: impl Into<String>) {
        self.lines.push(s.into());
    }

    pub(crate) fn plan(&mut self, msg: String) {
        if self.dry {
            self.planned += 1;
            self.log(format!("[{}] {msg}", crate::t!("演练", "dry-run")));
        } else {
            self.log(msg);
        }
    }

    fn record(&mut self, op: UndoOp) -> Result<()> {
        if self.dry {
            return Ok(());
        }
        let line = serde_json::to_string(&op)?;
        if let Some(f) = self.journal.as_mut() {
            writeln!(f, "{line}").context("write undo journal")?;
            f.flush().context("flush undo journal")?;
        }
        Ok(())
    }

    /// Temporary file inside the undo directory (only when applying).
    pub fn undo_file(&self, name: &str) -> PathBuf {
        self.undo_dir.join(name)
    }

    pub fn fw(&mut self) -> Result<&Fw> {
        if self.fw.is_none() {
            crate::sys::com::init_thread();
            self.fw = Some(Fw::open()?);
        }
        Ok(self.fw.as_ref().unwrap())
    }

    // ---------------------------------------------------------------- registry

    pub fn set_u32(&mut self, root: Root, path: &str, name: &str, want: u32) -> Result<bool> {
        let cur = reg::get_u32_opt(root, path, name)
            .or_else(|| reg::get_string_opt(root, path, name).and_then(|s| s.trim().parse().ok()));
        if cur == Some(want) {
            return Ok(false);
        }
        self.plan(format!(
            "SET {}\\{path}\\{name} = {want} (was {cur:?})",
            root.display()
        ));
        if self.dry {
            return Ok(true);
        }
        let snap = reg::snapshot(root, path, name);
        self.record(UndoOp::Reg { snap })?;
        reg::set_u32(root, path, name, want)
            .with_context(|| format!("write {}\\{path}\\{name}", root.display()))?;
        let back = reg::get_u32_opt(root, path, name);
        if back != Some(want) {
            bail!("read-back of {path}\\{name} returned {back:?} after writing {want}");
        }
        self.changed += 1;
        Ok(true)
    }

    pub fn set_string(&mut self, root: Root, path: &str, name: &str, want: &str) -> Result<bool> {
        if reg::get_string_opt(root, path, name).as_deref() == Some(want) {
            return Ok(false);
        }
        self.plan(format!("SET {}\\{path}\\{name} = {want:?}", root.display()));
        if self.dry {
            return Ok(true);
        }
        let snap = reg::snapshot(root, path, name);
        self.record(UndoOp::Reg { snap })?;
        reg::set_string(root, path, name, want)
            .with_context(|| format!("write {}\\{path}\\{name}", root.display()))?;
        if reg::get_string_opt(root, path, name).as_deref() != Some(want) {
            bail!("read-back of {path}\\{name} does not match after writing");
        }
        self.changed += 1;
        Ok(true)
    }

    pub fn set_expand(&mut self, root: Root, path: &str, name: &str, want: &str) -> Result<bool> {
        if reg::get_string_opt(root, path, name).as_deref() == Some(want) {
            return Ok(false);
        }
        self.plan(format!(
            "SET(EXPAND_SZ) {}\\{path}\\{name} = {want:?}",
            root.display()
        ));
        if self.dry {
            return Ok(true);
        }
        let snap = reg::snapshot(root, path, name);
        self.record(UndoOp::Reg { snap })?;
        reg::set_expand(root, path, name, want)
            .with_context(|| format!("write {}\\{path}\\{name}", root.display()))?;
        if reg::get_string_opt(root, path, name).as_deref() != Some(want) {
            bail!("read-back of {path}\\{name} does not match after writing");
        }
        self.changed += 1;
        Ok(true)
    }

    pub fn delete_value(&mut self, root: Root, path: &str, name: &str) -> Result<bool> {
        if !reg::value_exists(root, path, name) {
            return Ok(false);
        }
        self.plan(format!("DELETE value {}\\{path}\\{name}", root.display()));
        if self.dry {
            return Ok(true);
        }
        let snap = reg::snapshot(root, path, name);
        self.record(UndoOp::Reg { snap })?;
        reg::delete_value(root, path, name)
            .with_context(|| format!("delete {}\\{path}\\{name}", root.display()))?;
        if reg::value_exists(root, path, name) {
            bail!("value {path}\\{name} still exists after deletion");
        }
        self.changed += 1;
        Ok(true)
    }

    /// Deletes a value that holds a secret (e.g. `DefaultPassword`): the undo journal records only
    /// a note, never the value itself.
    pub fn delete_value_without_backup(
        &mut self,
        root: Root,
        path: &str,
        name: &str,
    ) -> Result<bool> {
        if !reg::value_exists(root, path, name) {
            return Ok(false);
        }
        self.plan(format!("DELETE value {}\\{path}\\{name} (the old value is NOT saved to the undo journal: it is a secret)", root.display()));
        if self.dry {
            return Ok(true);
        }
        self.record(UndoOp::Note { text: format!("{}\\{path}\\{name} was deleted; its secret value is not kept and cannot be restored by undo", root.display()) })?;
        reg::delete_value(root, path, name)
            .with_context(|| format!("delete {}\\{path}\\{name}", root.display()))?;
        if reg::value_exists(root, path, name) {
            bail!("value {path}\\{name} still exists after deletion");
        }
        self.changed += 1;
        Ok(true)
    }

    // ---------------------------------------------------------------- services

    pub fn set_service_start(&mut self, name: &str, want: u32) -> Result<bool> {
        let cur = match scm::query(name) {
            Ok(s) => s.start,
            Err(_) => {
                self.log(format!("service {name}: not installed, skipped"));
                return Ok(false);
            }
        };
        if cur == want {
            return Ok(false);
        }
        self.plan(format!(
            "service {name}: start {} -> {}",
            scm::start_name(cur),
            scm::start_name(want)
        ));
        if self.dry {
            return Ok(true);
        }
        if cur != u32::MAX {
            self.record(UndoOp::ServiceStart {
                name: name.to_string(),
                old: cur,
            })?;
        } else {
            self.record(UndoOp::Note {
                text: format!("service {name}: previous start type was unreadable"),
            })?;
        }
        if let Err(e) = scm::set_start(name, want) {
            // fallback: write the Start value directly
            let key = format!(r"SYSTEM\CurrentControlSet\Services\{name}");
            if reg::set_u32(Root::Lm, &key, "Start", want).is_ok() {
                self.log(format!("service {name}: ChangeServiceConfig failed ({e}), wrote registry Start = {want} instead"));
            } else {
                return Err(anyhow!("service {name}: cannot change start type (ChangeServiceConfig: {e:#}). Defender services are protected while tamper protection is on."));
            }
        }
        let after = scm::query(name).map(|s| s.start).unwrap_or(u32::MAX);
        if after != want {
            bail!(
                "service {name}: start type is {} after change, expected {}",
                scm::start_name(after),
                scm::start_name(want)
            );
        }
        self.changed += 1;
        Ok(true)
    }

    pub fn stop_service_if_running(&mut self, name: &str) {
        let running = scm::query(name).map(|s| s.running()).unwrap_or(false);
        if !running {
            return;
        }
        if self.dry {
            self.planned += 1;
            self.log(format!(
                "[{}] service {name}: stop",
                crate::t!("演练", "dry-run")
            ));
            return;
        }
        self.log(format!("service {name}: stopping"));
        if let Err(e) = scm::stop_service(name) {
            self.log(format!("service {name}: stop failed: {e:#}"));
        }
    }

    pub fn start_service_best_effort(&mut self, name: &str) {
        let running = scm::query(name).map(|s| s.running()).unwrap_or(false);
        if running {
            return;
        }
        if self.dry {
            self.planned += 1;
            self.log(format!(
                "[{}] service {name}: start",
                crate::t!("演练", "dry-run")
            ));
            return;
        }
        self.log(format!("service {name}: starting"));
        if let Err(e) = scm::start_service(name) {
            tracing::debug!("start {name}: {e:#}");
        }
    }

    // ---------------------------------------------------------------- audit policy

    /// `want`: (subcategory GUID text, mode). Only subcategories whose current mode differs are
    /// changed; the old modes of exactly those go into the journal.
    pub fn audit_modes(&mut self, want: &[(String, u32)]) -> Result<bool> {
        let cur = audit::query()?;
        let mut changed: Vec<(String, u32, u32)> = Vec::new(); // (guid, old, new)
        for (g, w) in want {
            if let Some(r) = cur.iter().find(|r| r.guid.eq_ignore_ascii_case(g)) {
                if r.mode != *w {
                    changed.push((r.guid.clone(), r.mode, *w));
                }
            }
        }
        if changed.is_empty() {
            return Ok(false);
        }
        self.plan(format!(
            "audit policy: {} subcategories to update",
            changed.len()
        ));
        if self.dry {
            return Ok(true);
        }
        let old: Vec<(String, u32)> = changed.iter().map(|(g, o, _)| (g.clone(), *o)).collect();
        self.record(UndoOp::Audit { old })?;
        let pairs: Vec<(String, u32)> = changed.iter().map(|(g, _, w)| (g.clone(), *w)).collect();
        audit::set(&pairs)?;
        std::thread::sleep(Duration::from_millis(300));
        for (g, oldm, w) in &changed {
            let now = audit::mode_of(g);
            if now != Some(*w) {
                bail!("audit subcategory {g}: mode is {now:?} after change, expected {w} (was {oldm})");
            }
        }
        self.changed += 1;
        Ok(true)
    }

    // ---------------------------------------------------------------- firewall

    /// Changes selected fields of one enumerated firewall rule object; `None` leaves a field
    /// untouched. The journal entry keeps the rule's identity plus the state that was set so undo
    /// can find exactly this rule among same-named ones.
    pub fn fw_rule_obj(
        &mut self,
        r: &crate::sys::fw::FwRule,
        obj: &windows::Win32::NetworkManagement::WindowsFirewall::INetFwRule,
        enabled: Option<bool>,
        profiles: Option<i32>,
        remote: Option<&str>,
    ) -> Result<bool> {
        // would anything change?
        let changes = (enabled.map(|e| e != r.enabled).unwrap_or(false))
            || (profiles.map(|p| p != r.profiles).unwrap_or(false))
            || (remote.map(|s| s != r.remote_addresses).unwrap_or(false));
        if !changes {
            return Ok(false);
        }
        self.plan(describe_change(r, enabled, profiles, remote));
        if self.dry {
            return Ok(true);
        }
        let change = change_rule_obj(r, obj, enabled, profiles, remote)?;
        let Some(change) = change else {
            return Ok(false);
        };
        self.record(UndoOp::FirewallRule { change })?;
        self.changed += 1;
        Ok(true)
    }

    /// Ensures an inbound block rule owned by NetSafe exists. The undo entry (remove by name) is
    /// journaled before the rule is added so a failed or interrupted run can still be rolled back.
    pub fn fw_block_rule(
        &mut self,
        name: &str,
        description: &str,
        protocol: i32,
        local_ports: &str,
        profiles: i32,
    ) -> Result<bool> {
        let group = crate::catalog::ports::RULE_GROUP;
        {
            let fw = self.fw()?;
            let existing = fw.find_named(name)?;
            if !existing.is_empty() {
                let r = &existing[0];
                let same = existing.len() == 1
                    && r.group == group
                    && r.protocol == protocol
                    && r.local_ports == local_ports
                    && r.profiles == profiles
                    && r.inbound
                    && r.enabled
                    && !r.allow
                    && r.app.is_empty()
                    && r.remote_is_any();
                if same {
                    return Ok(false);
                }
                bail!(
                    "firewall rule {name:?} already exists with different settings (group={:?}, proto={}, ports={:?}, profiles={}, enabled={}, allow={}); remove or rename it first",
                    r.group, r.protocol, r.local_ports, r.profiles, r.enabled, r.allow
                );
            }
        }
        let proto_txt = match protocol {
            6 => "TCP",
            17 => "UDP",
            _ => "?",
        };
        let mut prof_txt = Vec::new();
        if profiles & crate::sys::fw::PROFILE_DOMAIN != 0 {
            prof_txt.push("Domain");
        }
        if profiles & crate::sys::fw::PROFILE_PRIVATE != 0 {
            prof_txt.push("Private");
        }
        if profiles & crate::sys::fw::PROFILE_PUBLIC != 0 {
            prof_txt.push("Public");
        }
        self.plan(format!(
            "firewall BLOCK rule {name:?}: inbound {proto_txt} local ports {local_ports} on profiles {} (group {group})",
            prof_txt.join(",")
        ));
        if self.dry {
            return Ok(true);
        }
        self.record(UndoOp::FwRuleRemove {
            name: name.to_string(),
        })?;
        let added = {
            let fw = self.fw()?;
            fw.ensure_block_rule(name, description, group, protocol, local_ports, profiles)?
        };
        if !added {
            return Ok(false);
        }
        self.changed += 1;
        Ok(true)
    }

    /// Ensures a firewall profile is enabled and blocks inbound by default.
    pub fn fw_profile(&mut self, p: i32, label: &str) -> Result<bool> {
        let enabled = self.fw()?.firewall_enabled(p)?;
        let blocked = self.fw()?.default_inbound_blocked(p)?;
        if enabled && blocked {
            return Ok(false);
        }
        self.plan(format!(
            "firewall profile {label}: enabled={} , default inbound block={}",
            !enabled, !blocked
        ));
        if self.dry {
            return Ok(true);
        }
        self.record(UndoOp::FwProfile {
            profile: p,
            old_enabled: enabled,
            old_blocked: blocked,
            what: label.to_string(),
        })?;
        {
            let fw = self.fw()?;
            if !enabled {
                fw.set_profile_enabled(p, true)?;
            }
            if !blocked {
                fw.set_default_inbound_block(p, true)?;
            }
        }
        let e2 = self.fw()?.firewall_enabled(p)?;
        let b2 = self.fw()?.default_inbound_blocked(p)?;
        if !e2 || !b2 {
            bail!("firewall profile {label}: enabled={e2} block={b2} after change");
        }
        self.changed += 1;
        Ok(true)
    }

    // ---------------------------------------------------------------- file ACLs

    /// Restricts a file or directory to SYSTEM + Administrators only (protected DACL).
    pub fn acl_admins_only(&mut self, path: &str, is_dir: bool) -> Result<bool> {
        let cur = security::file_sddl(path)?;
        let admin_sids: Vec<String> = netapi::local_group_members("Administrators")
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.sid)
            .collect();
        let mut cache = std::collections::HashMap::new();
        let dacl = security::parse(&cur);
        let acc = security::evaluate(&dacl, &admin_sids, &mut cache);
        if !dacl.null && acc.read.is_empty() && acc.write.is_empty() {
            return Ok(false); // only admins / SYSTEM (or no one) can access it
        }
        let new_sddl = if is_dir {
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        } else {
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
        };
        self.plan(format!(
            "ACL {path}: restrict to SYSTEM + Administrators (was: read by {:?})",
            acc.read
        ));
        if self.dry {
            return Ok(true);
        }
        let protected = sddl_dacl_protected(&cur);
        self.record(UndoOp::FileAcl {
            path: path.to_string(),
            old_sddl: cur,
            protected,
        })?;
        security::apply_sddl(path, new_sddl, true)
            .with_context(|| format!("apply ACL on {path}"))?;
        let after = security::file_dacl(path)?;
        let acc2 = security::evaluate(&after, &admin_sids, &mut cache);
        if !after.null && (!acc2.read.is_empty() || !acc2.write.is_empty()) {
            bail!(
                "ACL on {path}: still accessible by {:?} after change",
                acc2.read
            );
        }
        self.changed += 1;
        Ok(true)
    }

    // ---------------------------------------------------------------- event log sizes

    pub fn log_size(&mut self, channel: &str, reg_key: &str, bytes: u32) -> Result<bool> {
        let cur = reg::get_u32_opt(Root::Lm, reg_key, "MaxSize");
        if cur == Some(bytes) {
            return Ok(false);
        }
        self.plan(format!(
            "event log {channel}: MaxSize {} -> {} MB",
            cur.map(|v| format!("{} MB", v / 1048576))
                .unwrap_or_else(|| "default".into()),
            bytes / 1048576
        ));
        if self.dry {
            return Ok(true);
        }
        self.record(UndoOp::LogSize {
            channel: channel.to_string(),
            old_bytes: cur.unwrap_or(0),
        })?;
        let out = cmds::run(Tool::Wevtutil, &["sl", channel, &format!("/ms:{bytes}")])?;
        if !out.ok() {
            bail!(
                "wevtutil sl {channel} /ms:{bytes} failed (exit {}): {}",
                out.code,
                out.text()
            );
        }
        // the channel configuration lands in the registry; give the service a moment to write it
        let mut back = None;
        for _ in 0..10 {
            back = reg::get_u32_opt(Root::Lm, reg_key, "MaxSize");
            if back == Some(bytes) {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        if back != Some(bytes) {
            bail!("event log {channel}: MaxSize reads {back:?} after wevtutil, expected {bytes}");
        }
        self.changed += 1;
        Ok(true)
    }

    // ---------------------------------------------------------------- firewall logging

    pub fn fw_logging(&mut self) -> Result<bool> {
        let mut old: Vec<(String, bool, u32)> = Vec::new();
        for key in ["DomainProfile", "StandardProfile", "PublicProfile"] {
            let path = format!(
                r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{key}\Logging"
            );
            let dropped = reg::get_u32_opt(Root::Lm, &path, "LogDroppedPackets").unwrap_or(0) != 0;
            let size = reg::get_u32_opt(Root::Lm, &path, "LogFileSize").unwrap_or(0);
            old.push((key.to_string(), dropped, size));
        }
        if old.iter().all(|(_, d, _)| *d) {
            return Ok(false);
        }
        self.plan(
            "firewall logging: enable dropped-connection logging for all profiles (max 16384 KB)"
                .into(),
        );
        if self.dry {
            return Ok(true);
        }
        self.record(UndoOp::FwLog { old })?;
        for (args, what) in [
            (
                vec![
                    "advfirewall",
                    "set",
                    "allprofiles",
                    "logging",
                    "droppedconnections",
                    "enable",
                ],
                "droppedconnections enable",
            ),
            (
                vec![
                    "advfirewall",
                    "set",
                    "allprofiles",
                    "logging",
                    "maxfilesize",
                    "16384",
                ],
                "maxfilesize 16384",
            ),
            (
                vec![
                    "advfirewall",
                    "set",
                    "allprofiles",
                    "logging",
                    "filename",
                    r"%systemroot%\system32\LogFiles\Firewall\pfirewall.log",
                ],
                "filename",
            ),
        ] {
            let out = cmds::run(Tool::Netsh, &args)?;
            if !out.ok() {
                bail!("netsh {what} failed (exit {}): {}", out.code, out.text());
            }
        }
        let mut all_on = true;
        for key in ["DomainProfile", "StandardProfile", "PublicProfile"] {
            let path = format!(
                r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{key}\Logging"
            );
            all_on &= reg::get_u32_opt(Root::Lm, &path, "LogDroppedPackets") == Some(1);
        }
        if !all_on {
            bail!("firewall logging still off according to the registry after netsh");
        }
        self.changed += 1;
        Ok(true)
    }

    // ---------------------------------------------------------------- accounts

    /// Sets and/or clears account flag bits on a local user (`UF_ACCOUNTDISABLE` etc.).
    pub fn net_user_flags(&mut self, name: &str, set_bits: u32, clear_bits: u32) -> Result<bool> {
        let cur = match netapi::user_flags(name)? {
            Some(f) => f,
            None => {
                self.log(format!("local user {name}: not found, skipped"));
                return Ok(false);
            }
        };
        let want = (cur | set_bits) & !clear_bits;
        if want == cur {
            return Ok(false);
        }
        self.plan(format!("local user {name}: flags 0x{cur:X} -> 0x{want:X}"));
        if self.dry {
            return Ok(true);
        }
        self.record(UndoOp::UserFlags {
            name: name.to_string(),
            old_flags: cur,
        })?;
        netapi::set_user_flags(name, want).with_context(|| format!("set flags on {name}"))?;
        if netapi::user_flags(name)? != Some(want) {
            bail!("local user {name}: flags were not updated");
        }
        self.changed += 1;
        Ok(true)
    }

    // ---------------------------------------------------------------- secedit / dism helpers

    /// Exports the current security policy to `undo_dir/secpol_before.inf` for `undo`.
    pub fn backup_secpol(&mut self) -> Result<bool> {
        let target = self.undo_file("secpol_before.inf");
        let ts = target.to_string_lossy().to_string();
        let out = cmds::run(
            Tool::Secedit,
            &["/export", "/cfg", &ts, "/areas", "SECURITYPOLICY", "/quiet"],
        )?;
        if !out.ok() || !target.is_file() {
            bail!(
                "secedit export failed before applying the password policy (exit {}): {}",
                out.code,
                out.text()
            );
        }
        self.record(UndoOp::SecPolBackup {
            file: "secpol_before.inf".into(),
        })?;
        Ok(true)
    }

    pub fn dism_disable_feature(&mut self, name: &str) -> Result<bool> {
        let state = dism_state(name);
        match state.as_deref() {
            Some("Disabled") | Some("DisabledWithPayloadRemoved") => return Ok(false),
            _ => {}
        }
        self.plan(format!(
            "DISM: disable feature {name} (current state {state:?})"
        ));
        if self.dry {
            return Ok(true);
        }
        self.record(UndoOp::DismFeature {
            name: name.to_string(),
        })?;
        let out = cmds::run_timeout(
            Tool::Dism,
            &[
                "/online",
                "/disable-feature",
                &format!("/featurename:{name}"),
                "/norestart",
            ],
            Duration::from_secs(600),
        )?;
        if !(out.code == 0 || out.code == 3010) {
            bail!(
                "dism disable-feature {name} failed (exit {}): {}",
                out.code,
                tail_text(&out.text(), 300)
            );
        }
        let after = dism_state(name);
        match after.as_deref() {
            Some("Disabled")
            | Some("DisabledWithPayloadRemoved")
            | Some("DisablePending")
            | Some("DisabledWithPayloadRemovedPending") => {}
            other => bail!("feature {name}: state is {other:?} after dism"),
        }
        if out.code == 3010
            || after
                .as_deref()
                .map(|s| s.contains("Pending"))
                .unwrap_or(false)
        {
            self.reboot = true;
        }
        self.changed += 1;
        Ok(true)
    }

    /// Moves a file into the quarantine folder inside the undo directory, journaled so undo can
    /// move it back. Returns the destination path. Never deletes anything; dry-run only plans.
    pub fn quarantine_file(&mut self, path: &Path) -> Result<PathBuf> {
        use std::hash::{Hash, Hasher};
        let sha = crate::fim::sha256_file(path)?;
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".into());
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        path.to_string_lossy().to_ascii_lowercase().hash(&mut hash);
        let bucket = format!("{:016x}", hash.finish());
        let mut dest = self.undo_dir.join("quarantine").join(&bucket).join(&name);
        let mut n = 1u32;
        while dest.exists() {
            dest = self
                .undo_dir
                .join("quarantine")
                .join(&bucket)
                .join(format!("{n}-{name}"));
            n += 1;
        }
        self.plan(format!(
            "QUARANTINE {} → {} (sha256 {})",
            path.display(),
            dest.display(),
            sha
        ));
        if self.dry {
            return Ok(dest);
        }
        self.record(UndoOp::FileMove {
            from: path.to_string_lossy().to_string(),
            to: dest.to_string_lossy().to_string(),
            sha256: sha,
        })?;
        move_file_verified(path, &dest)?;
        self.changed += 1;
        Ok(dest)
    }

    /// Replaces the content of a text file after backing the old bytes up inside the undo
    /// directory, journaled so undo restores the backup. Returns false when nothing changed.
    pub fn replace_file_with_backup(&mut self, path: &Path, new_content: &str) -> Result<bool> {
        use std::hash::{Hash, Hasher};
        let old = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        if old == new_content.as_bytes() {
            return Ok(false);
        }
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        path.to_string_lossy().to_ascii_lowercase().hash(&mut hash);
        let backup = self
            .undo_dir
            .join("backups")
            .join(format!("{:016x}.bak", hash.finish()));
        self.plan(format!(
            "REPLACE {} (backup → {})",
            path.display(),
            backup.display()
        ));
        if self.dry {
            return Ok(true);
        }
        if let Some(p) = backup.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(&backup, &old).with_context(|| format!("write {}", backup.display()))?;
        self.record(UndoOp::FileRestore {
            path: path.to_string_lossy().to_string(),
            backup: backup.to_string_lossy().to_string(),
        })?;
        std::fs::write(path, new_content.as_bytes())
            .with_context(|| format!("write {}", path.display()))?;
        let back = std::fs::read(path)?;
        if back != new_content.as_bytes() {
            bail!(
                "read-back of {} does not match after writing",
                path.display()
            );
        }
        self.changed += 1;
        Ok(true)
    }
}

/// Moves `from` to `to` (creating parents). Falls back to copy + SHA-256 verify + delete when
/// `rename` fails (for example across volumes).
fn move_file_verified(from: &Path, to: &Path) -> Result<()> {
    if let Some(p) = to.parent() {
        std::fs::create_dir_all(p).with_context(|| format!("create {}", p.display()))?;
    }
    if std::fs::rename(from, to).is_ok() {
        return Ok(());
    }
    std::fs::copy(from, to)
        .with_context(|| format!("copy {} → {}", from.display(), to.display()))?;
    let a = crate::fim::sha256_file(from)?;
    let b = crate::fim::sha256_file(to)?;
    if a != b {
        let _ = std::fs::remove_file(to);
        bail!(
            "hash mismatch after copying {} → {}",
            from.display(),
            to.display()
        );
    }
    std::fs::remove_file(from).with_context(|| format!("remove {}", from.display()))?;
    Ok(())
}

/// `State` line of `dism /online /get-featureinfo /featurename:<name> /English`.
pub fn dism_state(name: &str) -> Option<String> {
    let out = cmds::run_timeout(
        Tool::Dism,
        &[
            "/online",
            "/get-featureinfo",
            &format!("/featurename:{name}"),
            "/English",
        ],
        Duration::from_secs(180),
    )
    .ok()?;
    out.out.lines().find_map(|l| {
        let t = l.trim();
        t.strip_prefix("State")
            .map(|r| r.trim_start_matches([' ', ':', '\t']).trim().to_string())
    })
}

pub fn sddl_dacl_protected(sddl: &str) -> bool {
    if let Some(pos) = sddl.find("D:") {
        let after = &sddl[pos + 2..];
        let flags = after.split('(').next().unwrap_or("");
        flags.contains('P')
    } else {
        false
    }
}

pub fn tail_text(s: &str, max: usize) -> String {
    let cleaned: String = s.chars().filter(|c| *c != '\r').collect();
    let count = cleaned.chars().count();
    if count <= max {
        return cleaned;
    }
    cleaned.chars().skip(count - max).collect::<String>()
}

/// Opens (once) the firewall policy COM object used while replaying the journal.
fn get_fw(fw: &mut Option<Fw>) -> Result<&Fw> {
    if fw.is_none() {
        crate::sys::com::init_thread();
        *fw = Some(Fw::open()?);
    }
    Ok(fw.as_ref().unwrap())
}

/// Applies one journal entry in reverse during undo. Returns a human readable line.
pub fn apply_undo_op(op: &UndoOp, undo_dir: &Path, fw: &mut Option<Fw>) -> Result<String> {
    match op {
        UndoOp::Reg { snap } => {
            reg::restore(snap)?;
            Ok(format!("registry restored: {}", snap.describe()))
        }
        UndoOp::ServiceStart { name, old } => {
            scm::set_start(name, *old).with_context(|| format!("restore start type of {name}"))?;
            Ok(format!(
                "service {name}: start type back to {}",
                scm::start_name(*old)
            ))
        }
        UndoOp::FirewallRule { change } => get_fw(fw)?.restore_change(change),
        UndoOp::FwRuleRemove { name } => {
            let f = get_fw(fw)?;
            let n = f.remove_rule_named(name)?;
            Ok(if n == 0 {
                format!("firewall rule {name:?}: already absent")
            } else {
                format!("firewall rule {name:?}: removed ({n})")
            })
        }
        UndoOp::FwProfile {
            profile,
            old_enabled,
            old_blocked,
            what,
        } => {
            let f = get_fw(fw)?;
            f.set_profile_enabled(*profile, *old_enabled)?;
            f.set_default_inbound_block(*profile, *old_blocked)?;
            Ok(format!(
                "firewall profile {what}: enabled={old_enabled}, default block={old_blocked}"
            ))
        }
        UndoOp::FileAcl {
            path,
            old_sddl,
            protected,
        } => {
            security::apply_sddl(path, old_sddl, *protected)
                .with_context(|| format!("restore ACL on {path}"))?;
            Ok(format!("ACL restored: {path}"))
        }
        UndoOp::Audit { old } => {
            audit::set(old)?;
            Ok(format!(
                "audit policy restored ({} subcategories)",
                old.len()
            ))
        }
        UndoOp::LogSize { channel, old_bytes } => {
            if *old_bytes == 0 {
                return Ok(format!(
                    "event log {channel}: size was not recorded, left as is"
                ));
            }
            let out = cmds::run(
                Tool::Wevtutil,
                &["sl", channel, &format!("/ms:{old_bytes}")],
            )?;
            if !out.ok() {
                bail!(
                    "wevtutil sl {channel} /ms:{old_bytes} failed: {}",
                    out.text()
                );
            }
            Ok(format!(
                "event log {channel}: MaxSize back to {} MB",
                old_bytes / 1048576
            ))
        }
        UndoOp::FwLog { old } => {
            let mut lines = Vec::new();
            for (key, dropped, size) in old {
                let profile = match key.as_str() {
                    "DomainProfile" => "domainprofile",
                    "StandardProfile" => "privateprofile",
                    _ => "publicprofile",
                };
                let state = if *dropped { "enable" } else { "disable" };
                let out = cmds::run(
                    Tool::Netsh,
                    &[
                        "advfirewall",
                        "set",
                        profile,
                        "logging",
                        "droppedconnections",
                        state,
                    ],
                )?;
                if !out.ok() {
                    lines.push(format!(
                        "netsh {profile} logging {state}: failed ({})",
                        out.code
                    ));
                }
                if *size > 0 {
                    let _ = cmds::run(
                        Tool::Netsh,
                        &[
                            "advfirewall",
                            "set",
                            profile,
                            "logging",
                            "maxfilesize",
                            &size.to_string(),
                        ],
                    );
                }
            }
            Ok(format!(
                "firewall logging restored ({})",
                if lines.is_empty() {
                    "ok".into()
                } else {
                    lines.join("; ")
                }
            ))
        }
        UndoOp::SecPolBackup { file } => {
            let cfg = undo_dir.join(file);
            if !cfg.is_file() {
                bail!("security policy backup {} is missing", cfg.display());
            }
            let db = undo_dir
                .join("undo_secpol.sdb")
                .to_string_lossy()
                .to_string();
            let cfg_s = cfg.to_string_lossy().to_string();
            let out = cmds::run(
                Tool::Secedit,
                &[
                    "/configure",
                    "/db",
                    &db,
                    "/cfg",
                    &cfg_s,
                    "/areas",
                    "SECURITYPOLICY",
                ],
            )?;
            if !out.ok() {
                bail!("secedit restore failed: {}", tail_text(&out.text(), 200));
            }
            Ok("security policy restored from secpol_before.inf".into())
        }
        UndoOp::DismFeature { name } => {
            let out = cmds::run_timeout(
                Tool::Dism,
                &[
                    "/online",
                    "/enable-feature",
                    &format!("/featurename:{name}"),
                    "/all",
                    "/norestart",
                ],
                Duration::from_secs(600),
            )?;
            if !(out.code == 0 || out.code == 3010) {
                bail!(
                    "dism enable-feature {name} failed (exit {}): {}",
                    out.code,
                    tail_text(&out.text(), 200)
                );
            }
            Ok(format!(
                "feature {name} enabled again (a reboot may be required)"
            ))
        }
        UndoOp::UserFlags { name, old_flags } => {
            netapi::set_user_flags(name, *old_flags)?;
            Ok(format!("local user {name}: flags back to 0x{old_flags:X}"))
        }
        UndoOp::FileMove { from, to, sha256 } => {
            let (f, t) = (Path::new(from), Path::new(to));
            if !t.exists() {
                if f.exists() {
                    return Ok(format!("file already back: {from}"));
                }
                bail!("quarantined file not found: {to}");
            }
            move_file_verified(t, f)?;
            if !sha256.is_empty() {
                let back = crate::fim::sha256_file(f)?;
                if &back != sha256 {
                    bail!("restored file hash mismatch: {from}");
                }
            }
            Ok(format!("file moved back: {from}"))
        }
        UndoOp::FileRestore { path, backup } => {
            let (p, b) = (Path::new(path), Path::new(backup));
            if !b.is_file() {
                bail!("backup file not found: {backup}");
            }
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::copy(b, p).with_context(|| format!("restore {path} from {backup}"))?;
            Ok(format!("file restored from backup: {path}"))
        }
        UndoOp::Note { text } => Ok(format!("note: {text}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RuleGuard(String);
    impl Drop for RuleGuard {
        fn drop(&mut self) {
            crate::sys::com::init_thread();
            if let Ok(fw) = Fw::open() {
                let _ = fw.remove_rule_named(&self.0);
            }
        }
    }

    /// Creates a harmless block rule on TCP 65000 (Public profile) through the same FixCtx path
    /// the real fixes use, checks read-back and idempotence, then replays the journal to undo it.
    /// Uses a test-only rule name and a high port, so real traffic / real ports are untouched.
    #[test]
    fn fw_block_rule_journal_roundtrip() {
        if !crate::sys::sysinfo::is_elevated() {
            eprintln!("skipped: needs elevation to change firewall rules");
            return;
        }
        crate::sys::com::init_thread();
        let name = format!("NetSafe Test Block Rule (unit test {})", std::process::id());
        let _guard = RuleGuard(name.clone());
        let fw = Fw::open().expect("firewall policy");
        let _ = fw.remove_rule_named(&name);

        // dry-run must not create anything
        let dry_dir = std::env::temp_dir().join(format!("netsafe-test-dry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dry_dir);
        {
            let mut c = FixCtx::new(true, &dry_dir).expect("dry ctx");
            assert!(c
                .fw_block_rule(
                    &name,
                    "unit test rule",
                    6,
                    "65000",
                    crate::sys::fw::PROFILE_PUBLIC
                )
                .expect("dry plan"));
            assert!(
                fw.find_named(&name).expect("rules").is_empty(),
                "dry-run must not add a rule"
            );
        }

        let dir = std::env::temp_dir().join(format!("netsafe-test-undo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let mut c = FixCtx::new(false, &dir).expect("ctx");
            assert!(c
                .fw_block_rule(
                    &name,
                    "unit test rule",
                    6,
                    "65000",
                    crate::sys::fw::PROFILE_PUBLIC
                )
                .expect("add rule"));
            assert_eq!(c.changed, 1);
            let found = fw.find_named(&name).expect("rules");
            assert_eq!(found.len(), 1, "rule should exist after add");
            assert!(found[0].inbound && found[0].enabled && !found[0].allow);
            assert_eq!(found[0].protocol, 6);
            assert_eq!(found[0].local_ports, "65000");
            assert_eq!(found[0].profiles, crate::sys::fw::PROFILE_PUBLIC);
            assert_eq!(found[0].group, crate::catalog::ports::RULE_GROUP);
            // the created rule must count as global (port-wide) protection for its port
            assert!(crate::checks::ports::block_rule_protects(
                &found[0], "TCP", 65000
            ));
            assert!(!crate::checks::ports::block_rule_protects(
                &found[0], "UDP", 65000
            ));
            // second call on the same state: idempotent, nothing new
            assert!(!c
                .fw_block_rule(
                    &name,
                    "unit test rule",
                    6,
                    "65000",
                    crate::sys::fw::PROFILE_PUBLIC
                )
                .expect("idempotent"));
            assert_eq!(c.changed, 1);
        }

        // replay the journal in reverse (what `undo` does)
        let text = std::fs::read_to_string(dir.join("journal.jsonl")).expect("journal");
        let ops: Vec<UndoOp> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<UndoOp>(l).expect("parse undo op"))
            .collect();
        assert_eq!(ops.len(), 1);
        let mut fw_opt = Some(Fw::open().expect("policy"));
        for op in ops.iter().rev() {
            let msg = apply_undo_op(op, &dir, &mut fw_opt).expect("undo op");
            assert!(msg.contains(&name), "{msg}");
        }
        assert!(
            fw.find_named(&name).expect("rules").is_empty(),
            "rule should be gone after undo"
        );
        // undo again: already absent -> still Ok (idempotent)
        let msg = apply_undo_op(&ops[0], &dir, &mut fw_opt).expect("undo again");
        assert!(msg.contains("already absent"), "{msg}");

        let _ = std::fs::remove_dir_all(&dry_dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fix_ctx_new_creates_journal_in_temp_dir() {
        let dir = std::env::temp_dir().join(format!("netsafe-test-ctx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let mut c = FixCtx::new(false, &dir).expect("FixCtx::new");
            assert!(dir.join("journal.jsonl").is_file());
            c.plan("test entry".into());
            assert_eq!(c.lines.len(), 1);
        }
        if crate::sys::sysinfo::is_elevated() {
            // Unit tests use the plain `create_dir_all` branch in `FixCtx::new`; the production
            // path hardens the directory, so verify that hardening directly here.
            crate::sys::security::ensure_private_dir(&dir).expect("harden temp dir");
            assert!(crate::sys::security::dir_is_trusted(&dir));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
