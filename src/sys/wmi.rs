//! WMI queries (CIM / Defender / Security Center / BitLocker / DeviceGuard ...).
//!
//! Every value is converted into the plain `Val` enum right after the query, because the crate's COM
//! values cannot leave the thread they were read on.
use std::collections::BTreeMap;

use anyhow::{anyhow, Context as _, Result};
use chrono::{NaiveDate, NaiveDateTime};
use wmi::{Variant, WMIConnection};

pub const CIMV2: &str = "ROOT\\CIMV2";
pub const DEFENDER: &str = "ROOT\\Microsoft\\Windows\\Defender";
pub const SECURITY_CENTER: &str = "ROOT\\SecurityCenter2";
pub const DEVGUARD: &str = "ROOT\\Microsoft\\Windows\\DeviceGuard";
pub const BITLOCKER: &str = "ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption";
pub const TPM: &str = "ROOT\\CIMV2\\Security\\MicrosoftTpm";
pub const SUBSCRIPTION: &str = "ROOT\\subscription";

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Null,
    S(String),
    I(i64),
    U(u64),
    F(f64),
    B(bool),
    A(Vec<Val>),
}

impl Val {
    pub fn s(&self) -> Option<String> {
        match self {
            Val::S(s) => Some(s.clone()),
            Val::I(i) => Some(i.to_string()),
            Val::U(u) => Some(u.to_string()),
            Val::F(f) => Some(fmt_f(*f)),
            Val::B(b) => Some(b.to_string()),
            _ => None,
        }
    }

    pub fn i(&self) -> Option<i64> {
        match self {
            Val::I(i) => Some(*i),
            Val::U(u) => i64::try_from(*u).ok(),
            Val::S(s) => s.trim().parse().ok(),
            Val::F(f) => Some(*f as i64),
            _ => None,
        }
    }

    pub fn u(&self) -> Option<u64> {
        match self {
            Val::U(u) => Some(*u),
            Val::I(i) => u64::try_from(*i).ok(),
            Val::S(s) => s.trim().parse().ok(),
            Val::F(f) => Some(*f as u64),
            _ => None,
        }
    }

    pub fn b(&self) -> Option<bool> {
        match self {
            Val::B(b) => Some(*b),
            Val::I(i) => Some(*i != 0),
            Val::U(u) => Some(*u != 0),
            Val::S(s) => match s.to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn f(&self) -> Option<f64> {
        match self {
            Val::F(f) => Some(*f),
            Val::I(i) => Some(*i as f64),
            Val::U(u) => Some(*u as f64),
            Val::S(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn arr(&self) -> Vec<Val> {
        match self {
            Val::A(a) => a.clone(),
            Val::Null => vec![],
            other => vec![other.clone()],
        }
    }

    pub fn arr_str(&self) -> Vec<String> {
        self.arr().iter().filter_map(|v| v.s()).collect()
    }

    pub fn display(&self) -> String {
        match self {
            Val::Null => String::new(),
            Val::S(s) => s.clone(),
            Val::I(i) => i.to_string(),
            Val::U(u) => u.to_string(),
            Val::F(f) => fmt_f(*f),
            Val::B(b) => b.to_string(),
            Val::A(a) => a.iter().map(|v| v.display()).collect::<Vec<_>>().join(", "),
        }
    }

    /// WMI DMTF date-time `20261211095228.500000+480` -> naive local date-time.
    pub fn dt(&self) -> Option<NaiveDateTime> {
        let s = match self {
            Val::S(s) => s.clone(),
            _ => return None,
        };
        if s.len() < 14 || !s[..14].bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n = |a: usize, b: usize| s[a..b].parse::<i32>().ok();
        let date = NaiveDate::from_ymd_opt(n(0, 4)?, (n(4, 6)?) as u32, (n(6, 8)?) as u32)?;
        let time = chrono::NaiveTime::from_hms_micro_opt(
            (n(8, 10)?) as u32,
            (n(10, 12)?) as u32,
            (n(12, 14)?) as u32,
            0,
        )?;
        Some(NaiveDateTime::new(date, time))
    }
}

fn fmt_f(f: f64) -> String {
    if (f - f.round()).abs() < 1e-9 {
        format!("{}", f.round() as i64)
    } else {
        format!("{f:.3}")
    }
}

pub type Row = BTreeMap<String, Val>;

pub trait RowExt {
    fn get_val(&self, key: &str) -> Option<&Val>;
    fn s(&self, key: &str) -> Option<String>;
    fn i(&self, key: &str) -> Option<i64>;
    fn u(&self, key: &str) -> Option<u64>;
    fn b(&self, key: &str) -> Option<bool>;
    fn f(&self, key: &str) -> Option<f64>;
    fn arr_str(&self, key: &str) -> Vec<String>;
}

impl RowExt for Row {
    fn get_val(&self, key: &str) -> Option<&Val> {
        // WMI property names are case-insensitive
        self.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    }
    fn s(&self, key: &str) -> Option<String> {
        self.get_val(key).and_then(|v| v.s())
    }
    fn i(&self, key: &str) -> Option<i64> {
        self.get_val(key).and_then(|v| v.i())
    }
    fn u(&self, key: &str) -> Option<u64> {
        self.get_val(key).and_then(|v| v.u())
    }
    fn b(&self, key: &str) -> Option<bool> {
        self.get_val(key).and_then(|v| v.b())
    }
    fn f(&self, key: &str) -> Option<f64> {
        self.get_val(key).and_then(|v| v.f())
    }
    fn arr_str(&self, key: &str) -> Vec<String> {
        self.get_val(key).map(|v| v.arr_str()).unwrap_or_default()
    }
}

pub struct Wmi {
    con: WMIConnection,
}

fn cv(v: Variant) -> Val {
    match v {
        Variant::Empty | Variant::Null => Val::Null,
        Variant::String(s) => Val::S(s),
        Variant::I1(x) => Val::I(x as i64),
        Variant::I2(x) => Val::I(x as i64),
        Variant::I4(x) => Val::I(x as i64),
        Variant::I8(x) => Val::I(x),
        Variant::UI1(x) => Val::U(x as u64),
        Variant::UI2(x) => Val::U(x as u64),
        Variant::UI4(x) => Val::U(x as u64),
        Variant::UI8(x) => Val::U(x),
        Variant::R4(x) => Val::F(x as f64),
        Variant::R8(x) => Val::F(x),
        Variant::Bool(b) => Val::B(b),
        Variant::Array(a) => Val::A(a.into_iter().map(cv).collect()),
        Variant::Unknown(_) | Variant::Object(_) => Val::Null,
    }
}

impl Wmi {
    pub fn cimv2() -> Result<Wmi> {
        Wmi::ns(CIMV2)
    }

    /// Opens the namespace; also initialises COM for the calling thread (first use per thread).
    pub fn ns(namespace: &str) -> Result<Wmi> {
        let con = WMIConnection::with_namespace_path(namespace)
            .map_err(|e| anyhow!("WMI {namespace}: {e}"))?;
        Ok(Wmi { con })
    }

    /// Runs a WQL query. The error carries the query for the debug log.
    pub fn query(&self, wql: &str) -> Result<Vec<Row>> {
        let t0 = std::time::Instant::now();
        let rows: Vec<std::collections::HashMap<String, Variant>> = self
            .con
            .raw_query(wql)
            .map_err(|e| anyhow!("WQL failed ({wql}): {e}"))?;
        tracing::debug!(
            ms = t0.elapsed().as_millis() as u64,
            rows = rows.len(),
            "wql ok: {wql}"
        );
        Ok(rows
            .into_iter()
            .map(|r| r.into_iter().map(|(k, v)| (k, cv(v))).collect())
            .collect())
    }

    /// First row of a query, if any.
    pub fn first(&self, wql: &str) -> Result<Option<Row>> {
        Ok(self.query(wql)?.into_iter().next())
    }

    /// Query that must not fail: an error is logged and treated as "no data" (older Windows, missing namespace).
    pub fn query_lossy(&self, wql: &str) -> Vec<Row> {
        match self.query(wql) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("{e:#}");
                vec![]
            }
        }
    }
}

/// One-off query against another namespace (connection opened and closed inside).
pub fn query_ns(namespace: &str, wql: &str) -> Result<Vec<Row>> {
    let w = Wmi::ns(namespace).with_context(|| format!("namespace {namespace}"))?;
    w.query(wql)
}

/// UNIX seconds -> local date-time string.
pub fn unix_to_local(secs: u64) -> String {
    chrono::DateTime::from_timestamp(secs as i64, 0)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmtf_datetime() {
        let v = Val::S("20261211095228.500000+480".into());
        assert_eq!(
            v.dt().unwrap().format("%Y-%m-%d %H:%M:%S").to_string(),
            "2026-12-11 09:52:28"
        );
        assert!(Val::S("20261211".into()).dt().is_none());
    }

    #[test]
    fn value_conversions() {
        assert_eq!(Val::S("12".into()).i(), Some(12));
        assert_eq!(Val::U(3).s().as_deref(), Some("3"));
        assert_eq!(Val::S("TRUE".into()).b(), Some(true));
        assert_eq!(Val::F(2.5).s().as_deref(), Some("2.500"));
        assert_eq!(Val::F(8.0).s().as_deref(), Some("8"));
    }
}
