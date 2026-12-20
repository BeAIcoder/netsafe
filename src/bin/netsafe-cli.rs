//! NetSafe console-subsystem binary for scripts and terminals.
//!
//! The shell waits for it, the exit code reaches `$LASTEXITCODE` / `%ERRORLEVEL%`, and output is
//! attached to the current console without `Start-Process -Wait` or a pipe.

fn main() {
    std::process::exit(netsafe::main_entry(false));
}
