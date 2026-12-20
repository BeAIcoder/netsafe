//! Listening ports and connections with the owning process (`GetExtendedTcpTable` / `GetExtendedUdpTable`).
use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{anyhow, Result};
use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
};

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;

#[derive(Clone, Debug)]
pub struct PortRow {
    pub proto: &'static str,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    /// `LISTEN`, `ESTABLISHED`, `TIME_WAIT`, ... (UDP: empty)
    pub state: &'static str,
    pub pid: u32,
}

impl PortRow {
    /// Bound to every interface (`0.0.0.0`, `::` or `*`).
    pub fn all_interfaces(&self) -> bool {
        self.local_addr == "0.0.0.0"
            || self.local_addr == "::"
            || self.local_addr == "0.0.0.0:0"
            || self.local_addr == "*"
    }

    /// Bound to loopback only.
    pub fn loopback_only(&self) -> bool {
        self.local_addr == "127.0.0.1"
            || self.local_addr == "::1"
            || self.local_addr.starts_with("127.")
    }
}

fn port(v: u32) -> u16 {
    u16::from_be((v & 0xFFFF) as u16)
}

fn tcp_state(s: u32) -> &'static str {
    match s {
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RECEIVED",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "OTHER",
    }
}

/// Calls a table function twice: once for the size, once for the data.
fn table<F>(mut fill: F) -> Result<Vec<u8>>
where
    F: FnMut(Option<&mut [u8]>, &mut u32) -> u32,
{
    let mut size = 0u32;
    let rc = fill(None, &mut size);
    if rc != ERROR_INSUFFICIENT_BUFFER.0 && rc != 0 {
        return Err(anyhow!("table size query failed: {rc}"));
    }
    if size == 0 {
        return Ok(vec![]);
    }
    // The table can grow between the two calls; ask for some head room.
    let mut buf = vec![0u8; size as usize * 2 + 4096];
    loop {
        size = buf.len() as u32;
        let rc = fill(Some(&mut buf), &mut size);
        if rc == 0 {
            return Ok(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER.0 {
            return Err(anyhow!("table query failed: {rc}"));
        }
        buf = vec![0u8; size as usize * 2 + 4096];
    }
}

fn v4(b: u32) -> Ipv4Addr {
    Ipv4Addr::from(b.to_ne_bytes())
}

fn v6(b: &[u8; 16]) -> Ipv6Addr {
    Ipv6Addr::from(*b)
}

/// TCP and UDP endpoints. `listeners` restricts the result to listening sockets.
pub fn endpoints(listeners_only: bool) -> Result<Vec<PortRow>> {
    let mut out = Vec::new();
    unsafe {
        // TCP v4
        let class = if listeners_only {
            TCP_TABLE_OWNER_PID_LISTENER
        } else {
            TCP_TABLE_OWNER_PID_ALL
        };
        let buf = table(|b, s| {
            GetExtendedTcpTable(
                b.map(|x| x.as_mut_ptr() as *mut _),
                s,
                false,
                AF_INET,
                class,
                0,
            )
        })?;
        if !buf.is_empty() {
            let t = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let rows = t.table.as_ptr();
            for i in 0..t.dwNumEntries as usize {
                let r = &*rows.add(i);
                out.push(PortRow {
                    proto: "TCP",
                    local_addr: v4(r.dwLocalAddr).to_string(),
                    local_port: port(r.dwLocalPort),
                    remote_addr: v4(r.dwRemoteAddr).to_string(),
                    remote_port: port(r.dwRemotePort),
                    state: tcp_state(r.dwState),
                    pid: r.dwOwningPid,
                });
            }
        }
        // TCP v6
        let buf = table(|b, s| {
            GetExtendedTcpTable(
                b.map(|x| x.as_mut_ptr() as *mut _),
                s,
                false,
                AF_INET6,
                class,
                0,
            )
        })?;
        if !buf.is_empty() {
            let t = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
            let rows = t.table.as_ptr();
            for i in 0..t.dwNumEntries as usize {
                let r = &*rows.add(i);
                out.push(PortRow {
                    proto: "TCP",
                    local_addr: v6(&r.ucLocalAddr).to_string(),
                    local_port: port(r.dwLocalPort),
                    remote_addr: v6(&r.ucRemoteAddr).to_string(),
                    remote_port: port(r.dwRemotePort),
                    state: tcp_state(r.dwState),
                    pid: r.dwOwningPid,
                });
            }
        }
        // UDP v4
        let buf = table(|b, s| {
            GetExtendedUdpTable(
                b.map(|x| x.as_mut_ptr() as *mut _),
                s,
                false,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            )
        })?;
        if !buf.is_empty() {
            let t = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
            let rows = t.table.as_ptr();
            for i in 0..t.dwNumEntries as usize {
                let r = &*rows.add(i);
                out.push(PortRow {
                    proto: "UDP",
                    local_addr: v4(r.dwLocalAddr).to_string(),
                    local_port: port(r.dwLocalPort),
                    remote_addr: String::new(),
                    remote_port: 0,
                    state: "",
                    pid: r.dwOwningPid,
                });
            }
        }
        // UDP v6
        let buf = table(|b, s| {
            GetExtendedUdpTable(
                b.map(|x| x.as_mut_ptr() as *mut _),
                s,
                false,
                AF_INET6,
                UDP_TABLE_OWNER_PID,
                0,
            )
        })?;
        if !buf.is_empty() {
            let t = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
            let rows = t.table.as_ptr();
            for i in 0..t.dwNumEntries as usize {
                let r = &*rows.add(i);
                out.push(PortRow {
                    proto: "UDP",
                    local_addr: v6(&r.ucLocalAddr).to_string(),
                    local_port: port(r.dwLocalPort),
                    remote_addr: String::new(),
                    remote_port: 0,
                    state: "",
                    pid: r.dwOwningPid,
                });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_listeners() {
        let l = endpoints(true).expect("listeners");
        assert!(!l.is_empty());
        assert!(l
            .iter()
            .filter(|r| r.proto == "TCP")
            .all(|r| r.state == "LISTEN"));
        assert!(l.iter().any(|r| r.proto == "UDP"));
        // port 135 (RPC) always listens on every Windows
        assert!(l.iter().any(|r| r.local_port == 135), "{l:?}");
        let all = endpoints(false).expect("all");
        assert!(all.len() >= l.len());
    }
}
