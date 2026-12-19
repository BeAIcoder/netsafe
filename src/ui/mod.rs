//! Graphical interface.
#[cfg(feature = "gui")]
pub mod app;

#[cfg(feature = "gui")]
pub fn run() -> anyhow::Result<()> {
    app::run()
}

#[cfg(not(feature = "gui"))]
pub fn run() -> anyhow::Result<()> {
    anyhow::bail!("this build has no graphical interface; use the subcommands (scan / fix / undo)")
}
