//! Fix steps for the ERP domain (v0.7.0); wired into `FIXES` in `steps.rs`.
//!
//! `erp_block_public_web` creates one inbound block rule covering the ERP web ports that the
//! `erp_public_exposure` check found exposed on the Public firewall profile. It touches only the
//! Public profile (LAN access on Private/Domain networks stays unchanged), goes through
//! `FixCtx::fw_block_rule` so dry-run only plans and the undo journal records the rule name for
//! removal, and is idempotent (no exposed ports -> nothing to do; existing identical rule ->
//! no change).
use anyhow::Result;

use crate::fix::ctx::FixCtx;
use crate::sys::fw::PROFILE_PUBLIC;
use crate::t;

/// Display name of the inbound block rule created for exposed ERP web ports.
pub const RULE_NAME: &str = "NetSafe Block ERP Web Ports Public";

/// Comma-separated, sorted, deduplicated TCP port list for the firewall rule.
pub(crate) fn ports_csv(ports: &[u16]) -> String {
    let mut sorted: Vec<u16> = ports.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Blocks the detected ERP web ports on the Public firewall profile (Confirm group, journaled).
pub fn erp_block_public_web(c: &mut FixCtx) -> Result<()> {
    let ports = crate::checks::erp::exposed_erp_ports()?;
    if ports.is_empty() {
        return Ok(());
    }
    let csv = ports_csv(&ports);
    let desc = t!(
        "由 NetSafe 创建：在公用网络配置文件中阻止业务系统（用友 / 金蝶）Web 端口的入站连接",
        "Created by NetSafe: block inbound connections to ERP (Yonyou / Kingdee) web ports on the Public firewall profile"
    );
    c.fw_block_rule(RULE_NAME, &desc, 6, &csv, PROFILE_PUBLIC)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_csv_sorts_and_dedups() {
        assert_eq!(ports_csv(&[8080, 80, 8080, 443]), "80,443,8080");
        assert_eq!(ports_csv(&[]), "");
        assert_eq!(ports_csv(&[8090]), "8090");
    }

    #[test]
    fn no_exposed_ports_is_already_ok_and_dry_run_safe() {
        // On a host without an exposed ERP web endpoint the step does nothing and writes nothing.
        let dir = std::env::temp_dir().join(format!(
            "netsafe-erp-fix-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let exposed = crate::checks::erp::exposed_erp_ports().unwrap_or_default();
        let mut c = FixCtx::new(true, &dir).expect("dry FixCtx");
        erp_block_public_web(&mut c).expect("step runs without error");
        if exposed.is_empty() {
            assert_eq!(c.planned, 0, "no plan lines expected: {:?}", c.lines);
            assert!(c.lines.is_empty());
        } else {
            // If this host happens to be exposed: dry-run must only plan, never change.
            assert_eq!(c.changed, 0);
            assert!(c.lines.iter().any(|l| l.contains("firewall BLOCK rule")));
        }
        assert!(!dir.exists(), "dry-run must not create the undo dir");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
