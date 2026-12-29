//! Thin wrappers over the Windows APIs and built-in tools used by the checks and the fixes.
pub mod audit;
pub mod cmdline;
pub mod cmds;
pub mod com;
pub mod evtlog;
pub mod fw;
pub mod iis;
pub mod netapi;
pub mod ports;
pub mod process;
pub mod reg;
pub mod schtasks;
pub mod scm;
pub mod security;
pub mod sysinfo;
pub mod wmi;
pub mod wua;

/// A Win32 error code as a `windows_core::Error` (so that `.message()` gives the system text).
pub fn win_error(rc: u32) -> windows::core::Error {
    windows::core::Error::from(windows::core::HRESULT::from_win32(rc))
}

#[cfg(test)]
mod probe {
    use super::*;

    /// Diagnostic helper: run with `cargo test probe -- --nocapture` when a sys test fails.
    #[test]
    fn probe_values() {
        let cp = unsafe { windows::Win32::Globalization::GetOEMCP() };
        let gbk = [0xD6u8, 0xD0, 0xCE, 0xC4];
        eprintln!("OEMCP={cp} decode={:?}", cmds::decode(&gbk));
        match cmds::run(cmds::Tool::Wevtutil, &["el", "Security"]) {
            Ok(o) => eprintln!(
                "wevtutil ok={} code={} timed_out={} out={:?} err={:?}",
                o.ok(),
                o.code,
                o.timed_out,
                o.out.chars().take(160).collect::<String>(),
                o.err.chars().take(200).collect::<String>()
            ),
            Err(e) => eprintln!("wevtutil error: {e:#}"),
        }
        let notepad = format!(r"{}\notepad.exe", sysinfo::system32_dir());
        let s = process::verify(&notepad, true);
        eprintln!(
            "notepad sig={:?} code=0x{:08X} signer={:?} company={:?} version={:?}",
            s.sig, s.code as u32, s.signer, s.company, s.file_version
        );
        match netapi::users() {
            Ok(u) => {
                for x in &u {
                    eprintln!(
                        "user name={} sid={} flags=0x{:X} priv={} logon={}",
                        x.name, x.sid, x.flags, x.priv_level, x.last_logon
                    );
                }
            }
            Err(e) => eprintln!("users error: {e:#}"),
        }
        match netapi::local_group_members("Administrators") {
            Ok(m) => {
                for x in &m {
                    eprintln!("admin member name={} sid={}", x.name, x.sid);
                }
            }
            Err(e) => eprintln!("members error: {e:#}"),
        }
        let sys32 = format!(r"{}\System32", sysinfo::windows_dir());
        match security::file_sddl(&sys32) {
            Ok(s) => {
                eprintln!("sys32 sddl={s}");
                let d = security::parse(&s);
                let mut cache = std::collections::HashMap::new();
                let acc = security::evaluate(&d, &[], &mut cache);
                eprintln!("sys32 write={:?} read={:?}", acc.write, acc.read);
            }
            Err(e) => eprintln!("sddl error: {e:#}"),
        }
    }
}
