//! Two log files plus in-memory buffers.
//!
//! * `action.log` - what the tool is doing, for the person watching: every check verdict, every fix step.
//!   Written with `tracing::info!(target: "action", ...)`.
//! * `debug.log` - everything at DEBUG and below from every module: raw values, API results, timings.
//!
//! The files can be redirected at run time (`redirect_to`): the GUI starts without files and opens
//! `action.log` / `debug.log` in each run's report directory as soon as the run starts.
//!
//! Nothing that looks like a secret (passwords, keys, tokens) is ever passed to the logger by the callers;
//! the layer additionally refuses to record fields whose name looks secret-like as a second line of defence.
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;

pub const ACTION: &str = "action";

#[derive(Clone, Debug)]
pub struct LogLine {
    /// Local time `HH:MM:SS.mmm`
    pub ts: String,
    pub level: Level,
    pub target: String,
    pub msg: String,
}

#[derive(Clone, Default)]
pub struct LogBuffer(Arc<Mutex<Vec<LogLine>>>);

impl LogBuffer {
    fn push(&self, line: LogLine) {
        let mut v = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if v.len() >= 6000 {
            v.drain(0..2000);
        }
        v.push(line);
    }

    pub fn snapshot(&self) -> Vec<LogLine> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub struct Logger {
    pub action_buffer: LogBuffer,
    pub debug_buffer: LogBuffer,
    _keep: Arc<Sinks>,
}

struct Sinks {
    action: Mutex<Option<File>>,
    debug: Mutex<Option<File>>,
    console: bool,
    verbose_console: bool,
    action_buffer: LogBuffer,
    debug_buffer: LogBuffer,
}

static GLOBAL: OnceLock<Arc<Sinks>> = OnceLock::new();

struct NetSafeLayer(Arc<Sinks>);

struct MsgVisitor {
    message: String,
    fields: Vec<String>,
    /// Real target of events that arrive through the `log` crate bridge (`wmi` logs there).
    log_target: Option<String>,
}

impl MsgVisitor {
    fn looks_secret(name: &str) -> bool {
        let n = name.to_ascii_lowercase();
        [
            "pass",
            "pwd",
            "secret",
            "token",
            "key",
            "credential",
            "cookie",
            "auth",
        ]
        .iter()
        .any(|k| n.contains(k))
    }

    fn finish(self) -> String {
        if self.fields.is_empty() {
            self.message
        } else if self.message.is_empty() {
            self.fields.join(" ")
        } else {
            format!("{} ({})", self.message, self.fields.join(" "))
        }
    }
}

impl Visit for MsgVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        // The bridge repeats the log crate's metadata as fields; only the target is kept.
        if let Some(t) = field.name().strip_prefix("log.") {
            if t == "target" {
                self.log_target = Some(format!("{value:?}").trim_matches('"').to_string());
            }
            return;
        }
        if Self::looks_secret(field.name()) {
            self.fields.push(format!("{}=<hidden>", field.name()));
        } else if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if let Some(t) = field.name().strip_prefix("log.") {
            if t == "target" {
                self.log_target = Some(value.to_string());
            }
            return;
        }
        if Self::looks_secret(field.name()) {
            self.fields.push(format!("{}=<hidden>", field.name()));
        } else if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }
}

impl<S: Subscriber> Layer<S> for NetSafeLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        let level = *meta.level();
        let mut v = MsgVisitor {
            message: String::new(),
            fields: vec![],
            log_target: None,
        };
        event.record(&mut v);
        let log_target = std::mem::take(&mut v.log_target);
        let msg = v.finish();
        let target: &str = match log_target.as_deref() {
            Some(t) if meta.target() == "log" => t,
            _ => meta.target(),
        };
        let is_action = target == ACTION;
        let ts = chrono::Local::now().format("%H:%M:%S%.3f").to_string();
        let text = if is_action {
            format!("[{ts}] {msg}\n")
        } else {
            format!("[{ts}] {:<5} [{target}] {msg}\n", level.to_string())
        };

        if is_action && level <= Level::INFO {
            if let Ok(mut g) = self.0.action.lock() {
                if let Some(f) = g.as_mut() {
                    let _ = f.write_all(text.as_bytes());
                    let _ = f.flush();
                }
            }
        }
        if level <= Level::DEBUG {
            if let Ok(mut g) = self.0.debug.lock() {
                if let Some(f) = g.as_mut() {
                    let _ = f.write_all(text.as_bytes());
                    let _ = f.flush();
                }
            }
            self.0.debug_buffer.push(LogLine {
                ts: ts.clone(),
                level,
                target: target.to_string(),
                msg: msg.clone(),
            });
        }
        if (is_action && level <= Level::INFO) || level <= Level::WARN {
            self.0.action_buffer.push(LogLine {
                ts: ts.clone(),
                level,
                target: target.to_string(),
                msg: msg.clone(),
            });
        }

        let show_on_console = self.0.console
            && ((is_action && level <= Level::INFO)
                || level <= Level::WARN
                || (self.0.verbose_console && level <= Level::DEBUG));
        if show_on_console {
            let mut out = io::stdout().lock();
            let _ = out.write_all(text.replace('\n', "\r\n").as_bytes());
            let _ = out.flush();
        }
    }
}

fn open_log(dir: &Path, name: &str) -> Option<File> {
    let f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(name))
        .ok()?;
    // start each run on a new line of an existing file
    if f.metadata().map(|m| m.len() > 0).unwrap_or(false) {
        let mut f = f;
        let _ = f.write_all(b"\r\n");
        return Some(f);
    }
    Some(f)
}

impl Sinks {
    fn swap_files(&self, dir: &Path) {
        let _ = std::fs::create_dir_all(dir);
        let a = open_log(dir, "action.log");
        let d = open_log(dir, "debug.log");
        if let Ok(mut g) = self.action.lock() {
            *g = a;
        }
        if let Ok(mut g) = self.debug.lock() {
            *g = d;
        }
    }
}

/// Points the log files at `dir` (used by the GUI at the start of every run).
pub fn redirect_to(dir: &Path) {
    if let Some(s) = GLOBAL.get() {
        s.swap_files(dir);
    }
}

/// Initialise logging. `run_dir` holds the two log files; when it cannot be used, logging continues to
/// the console and the buffers only. Subsequent calls only return a fresh handle on the same sinks.
pub fn init(run_dir: Option<&Path>, console: bool, verbose_console: bool) -> Logger {
    let sinks = if let Some(existing) = GLOBAL.get() {
        existing.clone()
    } else {
        let s = Arc::new(Sinks {
            action: Mutex::new(None),
            debug: Mutex::new(None),
            console,
            verbose_console,
            action_buffer: LogBuffer::default(),
            debug_buffer: LogBuffer::default(),
        });
        let _ = GLOBAL.set(s.clone());
        let _ = tracing_subscriber::registry()
            .with(NetSafeLayer(s.clone()))
            .try_init();
        s
    };
    if let Some(dir) = run_dir {
        sinks.swap_files(dir);
    }
    let _ = console;
    Logger {
        action_buffer: sinks.action_buffer.clone(),
        debug_buffer: sinks.debug_buffer.clone(),
        _keep: sinks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_like_fields_are_hidden() {
        assert!(MsgVisitor::looks_secret("password"));
        assert!(MsgVisitor::looks_secret("share_user_password"));
        assert!(MsgVisitor::looks_secret("api_token"));
        assert!(!MsgVisitor::looks_secret("port"));
        assert!(!MsgVisitor::looks_secret("path"));
    }

    #[test]
    fn buffers_keep_last_lines() {
        let b = LogBuffer::default();
        for i in 0..7000 {
            b.push(LogLine {
                ts: String::new(),
                level: Level::INFO,
                target: String::new(),
                msg: i.to_string(),
            });
        }
        let s = b.snapshot();
        assert!(s.len() <= 6000 && s.len() >= 5000);
        assert_eq!(s.last().unwrap().msg, "6999");
    }
}
