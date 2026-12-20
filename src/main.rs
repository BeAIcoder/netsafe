//! NetSafe - Windows 10/11 network security check and hardening tool (window-subsystem binary).
//!
//! Double-click: graphical interface. With arguments: `scan`, `fix`, `undo`, `report`, `baseline`
//! for scripts. For cmd/PowerShell scripts prefer `netsafe-cli.exe` (console subsystem).
#![cfg_attr(all(windows, feature = "gui"), windows_subsystem = "windows")]

fn main() {
    std::process::exit(netsafe::main_entry(true));
}
