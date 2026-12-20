//! NetSafe - Windows 10/11 network security check and hardening tool.
//!
//! Double-click: graphical interface. With arguments: `scan`, `fix`, `undo`, `report` for scripts.
#![cfg_attr(all(windows, feature = "gui"), windows_subsystem = "windows")]
// The Windows API wrappers and catalogues carry helpers that not every front end (CLI, GUI, tests)
// uses; keeping them complete is intentional.
#![allow(dead_code)]

#[cfg(feature = "gui")]
mod ui;

mod catalog;
mod checks;
mod cli;
mod engine;
mod fim;
mod fix;
mod i18n;
mod logging;
mod model;
mod paths;
mod report;
mod sys;

fn main() {
    // Panics in worker threads are caught by the engine; this hook makes sure the reason is in debug.log.
    std::panic::set_hook(Box::new(|info| {
        let msg = format!("{info}");
        tracing::error!(target: "panic", "{msg}");
        eprintln!("panic: {msg}");
    }));
    // A windowless program needs to attach to the console of the shell it was started from.
    if std::env::args_os().count() > 1 {
        sys::sysinfo::attach_console_for_cli();
    }
    let code = cli::run();
    std::process::exit(code);
}
