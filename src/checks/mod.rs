//! One module per domain. Every module adds its checks to the fixed list in `all()`;
//! the order of the list is the order the progress bar walks through the domains.
pub mod accounts;
pub mod ai_agent;
pub mod audit;
pub mod defender;
pub mod erp;
pub mod events;
pub mod fim;
pub mod firewall;
pub mod masquerade;
pub mod patches;
pub mod persistence;
pub mod ports;
pub mod processes;
pub mod remote;
pub mod smb;
pub mod software;
pub mod system_security;

use crate::engine::CheckDef;

pub fn all() -> Vec<CheckDef> {
    let mut v = Vec::new();
    defender::register(&mut v);
    patches::register(&mut v);
    firewall::register(&mut v);
    ports::register(&mut v);
    smb::register(&mut v);
    remote::register(&mut v);
    accounts::register(&mut v);
    persistence::register(&mut v);
    fim::register(&mut v);
    masquerade::register(&mut v);
    processes::register(&mut v);
    events::register(&mut v);
    audit::register(&mut v);
    system_security::register(&mut v);
    software::register(&mut v);
    erp::register(&mut v);
    ai_agent::register(&mut v);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_mode_skips_the_slow_file_walks_and_online_update() {
        let all = all();
        let slow: Vec<&str> = all.iter().filter(|c| c.slow).map(|c| c.id).collect();
        assert_eq!(
            slow,
            vec![
                "missing_updates",
                "shares",
                "masquerade_files",
                "browser_extensions",
                "agent_autostart_hooks",
                "agent_skill_audit",
                "agent_npm_supplychain"
            ]
        );
        assert!(
            all.len() > slow.len() + 1,
            "the fast mode must still run the regular checks"
        );
    }
}
