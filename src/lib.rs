//! NetSafe - Windows 10/11 network security check and hardening tool.
//!
//! The library holds every module; the two binaries are thin front ends:
//! * `NetSafe.exe` - window-subsystem executable (double-click starts the GUI, arguments run the CLI)
//! * `netsafe-cli.exe` - console-subsystem executable for cmd / PowerShell / scripts (the shell waits
//!   for it and output is attached to the current console)

#[cfg(feature = "gui")]
pub mod ui;

pub mod catalog;
pub mod checks;
pub mod cli;
pub mod engine;
pub mod fim;
pub mod fix;
pub mod i18n;
pub mod logging;
pub mod model;
pub mod paths;
pub mod report;
pub mod settings;
pub mod sys;

/// Shared entry point of both binaries.
///
/// `attach_console` is true for the window-subsystem binary: when it is started with arguments it
/// attaches to the parent shell's console so CLI output is visible. The console-subsystem binary
/// already has its own console.
pub fn main_entry(attach_console: bool) -> i32 {
    // Panics in worker threads are caught by the engine; this hook makes sure the reason is in debug.log.
    std::panic::set_hook(Box::new(|info| {
        let msg = format!("{info}");
        tracing::error!(target: "panic", "{msg}");
        eprintln!("panic: {msg}");
    }));
    if attach_console && std::env::args_os().count() > 1 {
        sys::sysinfo::attach_console_for_cli();
    }
    cli::run()
}
