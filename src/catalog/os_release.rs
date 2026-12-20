//! Life cycle of the Windows 10 / 11 releases (identified by build number).
use chrono::NaiveDate;

pub struct OsRelease {
    pub build: u32,
    /// `24H2`
    pub version: &'static str,
    pub family: &'static str,
    /// General availability, `YYYY-MM-DD`.
    pub released: &'static str,
    /// End of servicing for Home / Pro / Pro Education / Pro for Workstations.
    pub eol_home_pro: &'static str,
    /// End of servicing for Enterprise / Education.
    pub eol_enterprise: &'static str,
    /// Long-term servicing channel editions of the same build.
    pub ltsc: Option<LtscLife>,
}

pub struct LtscLife {
    pub enterprise: &'static str,
    pub iot_enterprise: &'static str,
}

pub const WINDOWS_10: &str = "Windows 10";
pub const WINDOWS_11: &str = "Windows 11";

const fn rel(
    build: u32,
    version: &'static str,
    family: &'static str,
    released: &'static str,
    eol_home_pro: &'static str,
    eol_enterprise: &'static str,
) -> OsRelease {
    OsRelease {
        build,
        version,
        family,
        released,
        eol_home_pro,
        eol_enterprise,
        ltsc: None,
    }
}

pub const RELEASES: &[OsRelease] = &[
    OsRelease {
        build: 17763,
        version: "1809",
        family: WINDOWS_10,
        released: "2018-11-13",
        eol_home_pro: "2020-11-10",
        eol_enterprise: "2020-11-10",
        ltsc: Some(LtscLife {
            enterprise: "2029-01-09",
            iot_enterprise: "2029-01-09",
        }),
    },
    rel(
        18363,
        "1909",
        WINDOWS_10,
        "2019-11-12",
        "2021-05-11",
        "2021-05-11",
    ),
    rel(
        19041,
        "2004",
        WINDOWS_10,
        "2020-05-27",
        "2021-12-14",
        "2021-12-14",
    ),
    rel(
        19042,
        "20H2",
        WINDOWS_10,
        "2020-10-20",
        "2022-06-14",
        "2022-06-14",
    ),
    rel(
        19043,
        "21H1",
        WINDOWS_10,
        "2021-05-18",
        "2022-12-13",
        "2022-12-13",
    ),
    OsRelease {
        build: 19044,
        version: "21H2",
        family: WINDOWS_10,
        released: "2021-11-16",
        eol_home_pro: "2023-06-13",
        eol_enterprise: "2023-06-13",
        ltsc: Some(LtscLife {
            enterprise: "2027-01-12",
            iot_enterprise: "2032-01-13",
        }),
    },
    rel(
        19045,
        "22H2",
        WINDOWS_10,
        "2022-10-18",
        "2025-10-14",
        "2025-10-14",
    ),
    rel(
        22000,
        "21H2",
        WINDOWS_11,
        "2021-10-04",
        "2023-10-10",
        "2024-10-08",
    ),
    rel(
        22621,
        "22H2",
        WINDOWS_11,
        "2022-09-20",
        "2024-10-08",
        "2025-10-14",
    ),
    rel(
        22631,
        "23H2",
        WINDOWS_11,
        "2023-10-31",
        "2025-11-11",
        "2026-11-10",
    ),
    OsRelease {
        build: 26100,
        version: "24H2",
        family: WINDOWS_11,
        released: "2024-10-01",
        eol_home_pro: "2026-10-13",
        eol_enterprise: "2027-10-12",
        ltsc: Some(LtscLife {
            enterprise: "2029-10-09",
            iot_enterprise: "2034-10-10",
        }),
    },
    rel(
        26200,
        "25H2",
        WINDOWS_11,
        "2025-09-30",
        "2027-10-12",
        "2028-10-10",
    ),
];

/// Release whose build number matches (`26100.4061` -> the 24H2 entry).
pub fn release(build: u32) -> Option<&'static OsRelease> {
    RELEASES.iter().find(|r| r.build == build)
}

/// How the edition is serviced, which decides which end-of-support date applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditionClass {
    /// Home, Pro, Pro Education, Pro for Workstations, Single Language ...
    HomePro,
    /// Enterprise, Education
    Enterprise,
    /// Enterprise LTSC / IoT Enterprise LTSC
    Ltsc,
    Server,
    Unknown,
}

pub fn edition_class(edition_id: &str, product_name: &str) -> EditionClass {
    let id = edition_id.to_ascii_lowercase();
    let name = product_name.to_ascii_lowercase();
    if id.starts_with("server") || name.contains("server") {
        return EditionClass::Server;
    }
    // `EnterpriseS`, `IoTEnterpriseS`: the LTSC editions
    if id.ends_with("enterprises") || name.contains("ltsc") {
        return EditionClass::Ltsc;
    }
    if id.starts_with("enterprise") || id.starts_with("education") {
        return EditionClass::Enterprise;
    }
    if id.starts_with("core")
        || id.starts_with("professional")
        || id.starts_with("starter")
        || id.starts_with("cloud")
    {
        return EditionClass::HomePro;
    }
    EditionClass::Unknown
}

/// End of servicing for an edition of a release: `(date, how it was determined, assumed)`.
///
/// `assumed` is set when the date is not a published figure for this edition but a conservative
/// derivation (LTSC editions of builds without published LTSC life cycle: five years after release).
pub fn support_end(
    r: &OsRelease,
    edition_id: &str,
    product_name: &str,
) -> (Option<NaiveDate>, &'static str, bool) {
    match edition_class(edition_id, product_name) {
        EditionClass::Server => (
            None,
            "Windows Server: life cycle depends on the server version",
            false,
        ),
        EditionClass::Ltsc => {
            let iot = edition_id.to_ascii_lowercase().starts_with("iot")
                || product_name.to_ascii_lowercase().contains("iot");
            match &r.ltsc {
                Some(l) => {
                    let d = if iot { l.iot_enterprise } else { l.enterprise };
                    (
                        Some(date(d)),
                        if iot {
                            "LTSC edition (IoT Enterprise)"
                        } else {
                            "LTSC edition (Enterprise)"
                        },
                        false,
                    )
                }
                None => (
                    Some(date(r.released) + chrono::Duration::days(5 * 365)),
                    "LTSC edition, five years after release assumed",
                    true,
                ),
            }
        }
        EditionClass::HomePro => (Some(date(r.eol_home_pro)), "Home / Pro servicing", false),
        EditionClass::Enterprise => (
            Some(date(r.eol_enterprise)),
            "Enterprise / Education servicing",
            false,
        ),
        EditionClass::Unknown => (
            Some(date(r.eol_enterprise)),
            "unknown edition, Enterprise life cycle assumed",
            true,
        ),
    }
}

pub fn date(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Datelike;

    #[test]
    fn builds_are_unique_and_sorted() {
        let mut last = 0;
        for r in RELEASES {
            assert!(r.build > last, "builds must be sorted and unique");
            last = r.build;
            assert!(date(r.released).year() >= 2018);
            assert!(date(r.eol_home_pro) > date(r.released));
            assert!(date(r.eol_enterprise) >= date(r.eol_home_pro));
        }
        assert_eq!(release(26200).map(|r| r.version), Some("25H2"));
        assert!(release(12345).is_none());
    }

    #[test]
    fn editions() {
        assert_eq!(
            edition_class("Professional", "Windows 10 Pro"),
            EditionClass::HomePro
        );
        assert_eq!(
            edition_class("Core", "Windows 11 Home"),
            EditionClass::HomePro
        );
        assert_eq!(
            edition_class("Enterprise", "Windows 11 Enterprise"),
            EditionClass::Enterprise
        );
        assert_eq!(
            edition_class("Education", "Windows 11 Education"),
            EditionClass::Enterprise
        );
        assert_eq!(
            edition_class("EnterpriseS", "Windows 10 Enterprise LTSC"),
            EditionClass::Ltsc
        );
        assert_eq!(
            edition_class("IoTEnterpriseS", "Windows 11 IoT Enterprise LTSC"),
            EditionClass::Ltsc
        );
        assert_eq!(
            edition_class("ServerStandard", "Windows Server 2022 Standard"),
            EditionClass::Server
        );
    }

    #[test]
    fn support_ends() {
        let r = release(26100).unwrap();
        assert_eq!(
            support_end(r, "Professional", "Windows 11 Pro").0,
            Some(date("2026-10-13"))
        );
        assert_eq!(
            support_end(r, "IoTEnterpriseS", "Windows 11 IoT Enterprise LTSC").0,
            Some(date("2034-10-10"))
        );
        assert!(!support_end(r, "IoTEnterpriseS", "").2);
        let r2 = release(26200).unwrap();
        let (d, _, assumed) = support_end(r2, "IoTEnterpriseS", "Windows 11 IoT Enterprise LTSC");
        assert!(assumed && d.unwrap() > date("2030-01-01"));
        assert!(support_end(r2, "ServerStandard", "Windows Server")
            .0
            .is_none());
    }
}
