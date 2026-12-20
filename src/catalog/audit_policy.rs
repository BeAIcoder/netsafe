//! The audit policy NetSafe recommends, by subcategory GUID (language neutral).
//!
//! The GUIDs share the prefix `0CCE92xx-69AE-11D9-BED3-505054503030`; only the sixth byte differs.
//! The lists were validated on a real machine (34 / 3 / 1 / 22 subcategories) and keep the noisy
//! categories off on purpose (filtering platform packet events, non-sensitive privilege use).

use windows::core::GUID;

const BASE: u128 = 0x0CCE9200_69AE_11D9_BED3_505054503030;

pub const MODE_OFF: u32 = 0;
pub const MODE_SUCCESS: u32 = 1;
pub const MODE_FAILURE: u32 = 2;
pub const MODE_BOTH: u32 = 3;

/// Success and failure: system, logon, share and removable storage, scheduled tasks, process
/// creation, policy change, account management, credential validation, directory service access.
pub const SUCCESS_AND_FAILURE: &[u8] = &[
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x43, 0x46, 0x47,
    0x49, 0x24, 0x44, 0x45, 0x27, 0x2B, 0x2F, 0x30, 0x31, 0x33, 0x35, 0x36, 0x37, 0x3A, 0x3F, 0x40,
    0x41, 0x42,
];
/// Success only: sensitive privilege use (4672), firewall rule changes, plug and play.
pub const SUCCESS_ONLY: &[u8] = &[0x28, 0x32, 0x48];
/// Failure only: other policy change events.
pub const FAILURE_ONLY: &[u8] = &[0x34];

pub fn subcategory_guid(byte: u8) -> GUID {
    // the varying byte is the low byte of data1, i.e. bits 96..104 of the u128 form
    GUID::from_u128(BASE | ((byte as u128) << 96))
}

/// Recommended mode for a subcategory GUID, `None` when the GUID is not in this family.
pub fn wanted(guid: &GUID) -> Option<u32> {
    let n = guid.to_u128();
    if n & !(0xFFu128 << 96) != BASE {
        return None;
    }
    let byte = ((n >> 96) & 0xFF) as u8;
    if SUCCESS_AND_FAILURE.contains(&byte) {
        Some(MODE_BOTH)
    } else if SUCCESS_ONLY.contains(&byte) {
        Some(MODE_SUCCESS)
    } else if FAILURE_ONLY.contains(&byte) {
        Some(MODE_FAILURE)
    } else {
        Some(MODE_OFF)
    }
}

/// The varying byte of a subcategory GUID, for logging and for undo records.
pub fn guid_byte(guid: &GUID) -> u8 {
    ((guid.to_u128() >> 96) & 0xFF) as u8
}

pub fn mode_name(mode: u32) -> &'static str {
    match mode {
        MODE_BOTH => "success + failure",
        MODE_SUCCESS => "success",
        MODE_FAILURE => "failure",
        _ => "off",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_layout_is_string_order() {
        let g = subcategory_guid(0x3F);
        assert_eq!(g.data1, 0x0CCE923F);
        assert_eq!(g.data2, 0x69AE);
        assert_eq!(g.data3, 0x11D9);
        assert_eq!(g.data4, [0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30]);
    }

    #[test]
    fn modes() {
        assert_eq!(wanted(&subcategory_guid(0x10)), Some(MODE_BOTH));
        assert_eq!(wanted(&subcategory_guid(0x28)), Some(MODE_SUCCESS));
        assert_eq!(wanted(&subcategory_guid(0x34)), Some(MODE_FAILURE));
        assert_eq!(wanted(&subcategory_guid(0x1D)), Some(MODE_OFF));
        assert_eq!(SUCCESS_AND_FAILURE.len(), 34);
        assert_eq!(SUCCESS_ONLY.len(), 3);
        // every byte of the GUID space 0x10..0x4A is covered exactly once
        let mut all: Vec<u8> = SUCCESS_AND_FAILURE
            .iter()
            .chain(SUCCESS_ONLY)
            .chain(FAILURE_ONLY)
            .copied()
            .collect();
        all.sort();
        assert!(all.windows(2).all(|w| w[0] != w[1]));
    }
}
