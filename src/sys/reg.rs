//! Registry access. Values are read and written through raw bytes so that undo can restore the exact
//! previous kind and data.
use std::io;

use serde::{Deserialize, Serialize};
use winreg::enums::*;
use winreg::{RegKey, RegValue};
type RegType = winreg::enums::RegType;

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;
pub const REG_QWORD: u32 = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Root {
    /// HKEY_LOCAL_MACHINE
    Lm,
    /// HKEY_CURRENT_USER (the account the tool runs as)
    Cu,
    /// HKEY_USERS - used with `<SID>\...` paths to reach every loaded user hive
    U,
}

impl Root {
    fn base(self) -> RegKey {
        match self {
            Root::Lm => RegKey::predef(HKEY_LOCAL_MACHINE),
            Root::Cu => RegKey::predef(HKEY_CURRENT_USER),
            Root::U => RegKey::predef(HKEY_USERS),
        }
    }

    pub fn display(self) -> &'static str {
        match self {
            Root::Lm => "HKLM",
            Root::Cu => "HKCU",
            Root::U => "HKU",
        }
    }
}

fn decode_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16_lossy(&units);
    s.trim_end_matches('\0').to_string()
}

/// REG_MULTI_SZ: NUL separated strings with a final empty string. Nothing after the first empty
/// string is part of the value.
fn decode_multi(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16_lossy(&units);
    let mut out: Vec<String> = vec![];
    for part in s.split('\0') {
        if part.is_empty() {
            break;
        }
        out.push(part.to_string());
    }
    out
}

fn encode_multi(items: &[String]) -> Vec<u8> {
    let mut b = Vec::new();
    for s in items {
        for u in s.encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        b.extend_from_slice(&0u16.to_le_bytes());
    }
    b.extend_from_slice(&0u16.to_le_bytes());
    b
}

pub fn open(root: Root, path: &str) -> io::Result<RegKey> {
    root.base().open_subkey(path)
}

pub fn open_or_create(root: Root, path: &str) -> io::Result<RegKey> {
    root.base().create_subkey(path).map(|(k, _)| k)
}

pub fn key_exists(root: Root, path: &str) -> bool {
    open(root, path).is_ok()
}

pub fn get_raw(root: Root, path: &str, name: &str) -> io::Result<RegValue> {
    open(root, path)?.get_raw_value(name)
}

pub fn kind(v: &RegValue) -> u32 {
    regtype_num(&v.vtype)
}

fn regtype_num(t: &RegType) -> u32 {
    match t {
        RegType::REG_NONE => 0,
        RegType::REG_SZ => REG_SZ,
        RegType::REG_EXPAND_SZ => REG_EXPAND_SZ,
        RegType::REG_BINARY => REG_BINARY,
        RegType::REG_DWORD => REG_DWORD,
        RegType::REG_DWORD_BIG_ENDIAN => 5,
        RegType::REG_LINK => 6,
        RegType::REG_MULTI_SZ => REG_MULTI_SZ,
        RegType::REG_RESOURCE_LIST => 8,
        RegType::REG_FULL_RESOURCE_DESCRIPTOR => 9,
        RegType::REG_RESOURCE_REQUIREMENTS_LIST => 10,
        RegType::REG_QWORD => REG_QWORD,
    }
}

pub fn get_u32(root: Root, path: &str, name: &str) -> io::Result<u32> {
    let v = get_raw(root, path, name)?;
    match kind(&v) {
        REG_DWORD if v.bytes.len() >= 4 => Ok(u32::from_le_bytes([
            v.bytes[0], v.bytes[1], v.bytes[2], v.bytes[3],
        ])),
        REG_QWORD if v.bytes.len() >= 8 => {
            Ok(u64::from_le_bytes(v.bytes[..8].try_into().unwrap()) as u32)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not an integer value",
        )),
    }
}

pub fn get_u64(root: Root, path: &str, name: &str) -> io::Result<u64> {
    let v = get_raw(root, path, name)?;
    match kind(&v) {
        REG_QWORD if v.bytes.len() >= 8 => Ok(u64::from_le_bytes(v.bytes[..8].try_into().unwrap())),
        REG_DWORD if v.bytes.len() >= 4 => {
            Ok(u32::from_le_bytes(v.bytes[..4].try_into().unwrap()) as u64)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not an integer value",
        )),
    }
}

/// REG_SZ / REG_EXPAND_SZ, unexpanded (`%SystemRoot%` stays as written).
pub fn get_string(root: Root, path: &str, name: &str) -> io::Result<String> {
    let v = get_raw(root, path, name)?;
    match kind(&v) {
        REG_SZ | REG_EXPAND_SZ => Ok(decode_string(&v.bytes)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a string value",
        )),
    }
}

pub fn get_multi_sz(root: Root, path: &str, name: &str) -> io::Result<Vec<String>> {
    let v = get_raw(root, path, name)?;
    match kind(&v) {
        REG_MULTI_SZ | REG_SZ => Ok(decode_multi(&v.bytes)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a multi-string value",
        )),
    }
}

pub fn value_exists(root: Root, path: &str, name: &str) -> bool {
    get_raw(root, path, name).is_ok()
}

/// Text data of a REG_SZ / REG_EXPAND_SZ value (unexpanded).
pub fn value_string(v: &RegValue) -> Option<String> {
    match kind(v) {
        REG_SZ | REG_EXPAND_SZ => Some(decode_string(&v.bytes)),
        _ => None,
    }
}

pub fn get_u32_opt(root: Root, path: &str, name: &str) -> Option<u32> {
    get_u32(root, path, name).ok()
}

pub fn get_string_opt(root: Root, path: &str, name: &str) -> Option<String> {
    get_string(root, path, name).ok()
}

pub fn get_multi_sz_opt(root: Root, path: &str, name: &str) -> Option<Vec<String>> {
    get_multi_sz(root, path, name).ok()
}

pub fn enum_values(root: Root, path: &str) -> Vec<(String, RegValue)> {
    match open(root, path) {
        Ok(k) => k.enum_values().filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }
}

pub fn enum_keys(root: Root, path: &str) -> Vec<String> {
    match open(root, path) {
        Ok(k) => k.enum_keys().filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }
}

fn write_raw(root: Root, path: &str, name: &str, kind: u32, data: Vec<u8>) -> io::Result<()> {
    let key = open_or_create(root, path)?;
    let rv = RegValue {
        bytes: data,
        vtype: match kind {
            REG_SZ => RegType::REG_SZ,
            REG_EXPAND_SZ => RegType::REG_EXPAND_SZ,
            REG_BINARY => RegType::REG_BINARY,
            REG_DWORD => RegType::REG_DWORD,
            REG_MULTI_SZ => RegType::REG_MULTI_SZ,
            REG_QWORD => RegType::REG_QWORD,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported registry type",
                ))
            }
        },
    };
    key.set_raw_value(name, &rv)
}

pub fn set_u32(root: Root, path: &str, name: &str, v: u32) -> io::Result<()> {
    write_raw(root, path, name, REG_DWORD, v.to_le_bytes().to_vec())
}

pub fn set_u64(root: Root, path: &str, name: &str, v: u64) -> io::Result<()> {
    write_raw(root, path, name, REG_QWORD, v.to_le_bytes().to_vec())
}

pub fn set_string(root: Root, path: &str, name: &str, v: &str) -> io::Result<()> {
    let mut b = Vec::new();
    for u in v.encode_utf16() {
        b.extend_from_slice(&u.to_le_bytes());
    }
    b.extend_from_slice(&0u16.to_le_bytes());
    write_raw(root, path, name, REG_SZ, b)
}

pub fn set_expand(root: Root, path: &str, name: &str, v: &str) -> io::Result<()> {
    let mut b = Vec::new();
    for u in v.encode_utf16() {
        b.extend_from_slice(&u.to_le_bytes());
    }
    b.extend_from_slice(&0u16.to_le_bytes());
    write_raw(root, path, name, REG_EXPAND_SZ, b)
}

pub fn set_multi_sz(root: Root, path: &str, name: &str, items: &[String]) -> io::Result<()> {
    write_raw(root, path, name, REG_MULTI_SZ, encode_multi(items))
}

/// Deleting a value that does not exist is not an error. The key is opened with write access:
/// `RegDeleteValueW` needs `KEY_SET_VALUE`.
pub fn delete_value(root: Root, path: &str, name: &str) -> io::Result<()> {
    match root.base().open_subkey_with_flags(path, KEY_SET_VALUE) {
        Ok(k) => match k.delete_value(name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Exact state of one value, for undo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegSnapshot {
    pub root: Root,
    pub path: String,
    pub name: String,
    pub existed: bool,
    pub kind: u32,
    pub data: Vec<u8>,
}

impl RegSnapshot {
    pub fn describe(&self) -> String {
        if self.existed {
            format!(
                "{}\\{}\\{} = <{} bytes, type {}>",
                self.root.display(),
                self.path,
                self.name,
                self.data.len(),
                self.kind
            )
        } else {
            format!(
                "{}\\{}\\{} (did not exist)",
                self.root.display(),
                self.path,
                self.name
            )
        }
    }
}

pub fn snapshot(root: Root, path: &str, name: &str) -> RegSnapshot {
    match get_raw(root, path, name) {
        Ok(v) => RegSnapshot {
            root,
            path: path.to_string(),
            name: name.to_string(),
            existed: true,
            kind: kind(&v),
            data: v.bytes,
        },
        Err(_) => RegSnapshot {
            root,
            path: path.to_string(),
            name: name.to_string(),
            existed: false,
            kind: 0,
            data: vec![],
        },
    }
}

/// Puts the value back exactly as it was (or removes it when it did not exist).
pub fn restore(s: &RegSnapshot) -> io::Result<()> {
    if s.existed {
        write_raw(s.root, &s.path, &s.name, s.kind, s.data.clone())
    } else {
        delete_value(s.root, &s.path, &s.name)
    }
}

/// SIDs of the loaded user hives (`HKEY_USERS\S-1-5-21-...`, without the `_Classes` and default pseudo hives).
pub fn loaded_user_sids() -> Vec<String> {
    RegKey::predef(HKEY_USERS)
        .enum_keys()
        .filter_map(|r| r.ok())
        .filter(|k| k.starts_with("S-1-5-21-") && !k.ends_with("_Classes"))
        .collect()
}

/// Current user's account name and the machine name.
pub fn identity() -> (String, String) {
    let user = std::env::var("USERNAME").unwrap_or_default();
    let host = std::env::var("COMPUTERNAME").unwrap_or_default();
    let dom = std::env::var("USERDOMAIN").unwrap_or_default();
    if dom.is_empty() || dom.eq_ignore_ascii_case(&host) {
        (user, host)
    } else {
        (format!("{dom}\\{user}"), host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_string_round_trip() {
        let items = vec!["a".to_string(), "b c".to_string()];
        assert_eq!(decode_multi(&encode_multi(&items)), items);
        assert_eq!(decode_multi(&[]), Vec::<String>::new());
        assert_eq!(
            decode_string(
                "hi\0\0"
                    .encode_utf16()
                    .flat_map(|u| u.to_le_bytes())
                    .collect::<Vec<u8>>()
                    .as_slice()
            ),
            "hi"
        );
    }

    #[test]
    fn snapshot_restore_round_trip() {
        const P: &str = "Software\\NetSafe-Test";
        const N: &str = "Value";
        delete_value(Root::Cu, P, N).unwrap();
        let before = snapshot(Root::Cu, P, N);
        assert!(!before.existed);
        set_u32(Root::Cu, P, N, 7).unwrap();
        assert_eq!(get_u32(Root::Cu, P, N).unwrap(), 7);
        let snap = snapshot(Root::Cu, P, N);
        assert!(snap.existed && snap.data == 7u32.to_le_bytes().to_vec());
        set_u32(Root::Cu, P, N, 9).unwrap();
        restore(&snap).unwrap();
        assert_eq!(get_u32(Root::Cu, P, N).unwrap(), 7);
        restore(&before).unwrap();
        assert!(!value_exists(Root::Cu, P, N));
        let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(P);
    }
}
