//! Reference data for the ERP domain (v0.7.0): Yonyou (用友) and Kingdee (金蝶) business systems.
//!
//! Snapshot: 2026-12-29 (see `docs/调研报告-用友金蝶与AI编程Agent威胁-2026-12.md` §1–2).
//! Fragments are lowercase substrings. They are matched against uninstall DisplayName /
//! Publisher (`match_app`), service names and binary paths (`match_service`), and install
//! directories / IIS physical paths (`match_path`, `match_dir_hint`). Only product-specific
//! names that can be verified from public vendor material or a local install are listed;
//! generic words are avoided so unrelated software is not reported.

pub const SNAPSHOT_DATE: &str = "2026-12-29";

/// One Yonyou / Kingdee product line (or a group of products sharing one code line).
pub struct ErpProduct {
    /// Stable identifier used in findings and tests.
    pub key: &'static str,
    /// `"Yonyou"` or `"Kingdee"`.
    pub vendor: &'static str,
    pub zh_name: &'static str,
    pub en_name: &'static str,
    /// Lowercase substrings matched against uninstall DisplayName / Publisher.
    pub uninstall_fragments: &'static [&'static str],
    /// Lowercase substrings matched against a service name or its binary path.
    pub service_fragments: &'static [&'static str],
    /// Lowercase substrings matched against executable / binary paths.
    pub exe_fragments: &'static [&'static str],
    /// Well-known install directory names (checked under the common roots).
    pub dir_hints: &'static [&'static str],
    /// Vendor product-line label (as published in security advisories).
    pub product_line: &'static str,
}

pub static PRODUCTS: &[ErpProduct] = &[
    // ---------------------------------------------------------------- Yonyou
    ErpProduct {
        key: "yonyou_nc",
        vendor: "Yonyou",
        zh_name: "用友 NC / NC Cloud / YonBIP 高级版",
        en_name: "Yonyou NC / NC Cloud / YonBIP Advanced",
        uninstall_fragments: &[
            "用友nc",
            "用友 nc",
            "nc cloud",
            "nccloud",
            "nc",
            "nc6",
            "nc5",
            "nc57",
            "yonbip 高级版",
            "yonbip高级版",
            "ufida nc",
        ],
        service_fragments: &["nccloud", "nchome", "ufida nc"],
        exe_fragments: &["nccloud", "nchome"],
        dir_hints: &["nchome", "NCCloud"],
        product_line: "NC / NC Cloud / YonBIP 高级版",
    },
    ErpProduct {
        key: "yonyou_yonbip",
        vendor: "Yonyou",
        zh_name: "用友 YonBIP 旗舰版",
        en_name: "Yonyou YonBIP Flagship",
        uninstall_fragments: &["yonbip 旗舰版", "yonbip旗舰版", "用友yonbip", "yonbip"],
        service_fragments: &["yonbip"],
        exe_fragments: &["yonbip"],
        dir_hints: &["YonBIP"],
        product_line: "YonBIP",
    },
    ErpProduct {
        key: "yonyou_grp",
        vendor: "Yonyou",
        zh_name: "用友政务 GRP-U8 / A++",
        en_name: "Yonyou Government GRP-U8 / A++",
        uninstall_fragments: &[
            "grp-u8",
            "grpu8",
            "grp u8",
            "用友政务",
            "a++ v8",
            "财务云a++",
        ],
        service_fragments: &["grpu8", "grp-u8"],
        exe_fragments: &["grpu8", "grp-u8"],
        dir_hints: &["GRP-U8", "GRPU8"],
        product_line: "用友政务",
    },
    ErpProduct {
        key: "yonyou_u8cloud",
        vendor: "Yonyou",
        zh_name: "用友 U8 Cloud",
        en_name: "Yonyou U8 Cloud",
        uninstall_fragments: &["u8 cloud", "u8cloud"],
        service_fragments: &["u8cloud"],
        exe_fragments: &["u8cloud"],
        dir_hints: &["U8cloud"],
        product_line: "U8 Cloud",
    },
    ErpProduct {
        key: "yonyou_u8plus",
        vendor: "Yonyou",
        zh_name: "用友 U8+",
        en_name: "Yonyou U8+",
        uninstall_fragments: &["u8+", "u8", "用友u8", "用友 u8", "ufida u8", "u8 erp"],
        service_fragments: &["u8soft", "u8taskservice", "u8market", "ufida.u8"],
        exe_fragments: &["u8soft"],
        dir_hints: &["U8SOFT"],
        product_line: "U8+",
    },
    ErpProduct {
        key: "yonyou_u9",
        vendor: "Yonyou",
        zh_name: "用友 U9 / U9 Cloud / U9 智能工厂",
        en_name: "Yonyou U9 / U9 Cloud / U9 Smart Factory",
        uninstall_fragments: &[
            "u9 cloud",
            "u9cloud",
            "u9",
            "用友u9",
            "用友 u9",
            "u9 erp",
            "u9智能工厂",
            "u9 智能工厂",
            "ufida u9",
        ],
        service_fragments: &["u9cloud", "u9service", "u9smart", "ufida.u9"],
        exe_fragments: &["u9cloud", "u9smart"],
        dir_hints: &["U9", "U9Cloud"],
        product_line: "U9 / U9 Cloud / U9 智能工厂",
    },
    ErpProduct {
        key: "chanjet_tplus",
        vendor: "Yonyou",
        zh_name: "畅捷通 T+",
        en_name: "Chanjet T+",
        uninstall_fragments: &["畅捷通", "chanjet", "t+", "tplus", "t plus"],
        service_fragments: &["chanjet", "tplus", "tpluspro"],
        exe_fragments: &["chanjet", "tplus"],
        dir_hints: &["Chanjet"],
        product_line: "畅捷通 T+",
    },
    ErpProduct {
        key: "yonyou_analytics",
        vendor: "Yonyou",
        zh_name: "用友分析云",
        en_name: "Yonyou Analytics Cloud",
        uninstall_fragments: &["用友分析云", "分析云", "yonyou analytics"],
        service_fragments: &["yonyouanalytics", "yonyou analytics"],
        exe_fragments: &["yonyouanalytics"],
        dir_hints: &["YonyouAnalytics"],
        product_line: "分析云",
    },
    // ---------------------------------------------------------------- Kingdee
    ErpProduct {
        key: "kingdee_eas",
        vendor: "Kingdee",
        zh_name: "金蝶 EAS Cloud / s-HR Cloud",
        en_name: "Kingdee EAS Cloud / s-HR Cloud",
        uninstall_fragments: &[
            "eas cloud",
            "eascloud",
            "eas",
            "kingdee eas",
            "金蝶eas",
            "金蝶 eas",
            "s-hr",
            "金蝶s-hr",
        ],
        service_fragments: &[
            "kingdee.eas",
            "easservice",
            "eascloud",
            "kingdee eas",
            "\\eas\\",
            "s-hr",
            "shrservice",
        ],
        exe_fragments: &["kingdee\\eas", "easclient"],
        dir_hints: &["EAS"],
        product_line: "EAS Cloud / s-HR Cloud",
    },
    ErpProduct {
        key: "kingdee_kis",
        vendor: "Kingdee",
        zh_name: "金蝶 KIS 云·专业版",
        en_name: "Kingdee KIS Cloud Professional",
        uninstall_fragments: &[
            "kis云",
            "kis 云",
            "kis",
            "金蝶kis",
            "金蝶 kis",
            "kis专业版",
            "kis 专业版",
            "kiscloud",
            "kis cloud",
        ],
        service_fragments: &["kiscloud", "kingdee.kis", "kingdee\\kis", "\\kis\\"],
        exe_fragments: &["kingdee\\kis", "kiscloud"],
        dir_hints: &["KIS"],
        product_line: "KIS 云·专业版",
    },
    ErpProduct {
        key: "kingdee_ai",
        vendor: "Kingdee",
        zh_name: "金蝶 AI 苍穹 / 星瀚 / 套件",
        en_name: "Kingdee AI Cosmic / Xinghan / Suite",
        uninstall_fragments: &[
            "金蝶苍穹",
            "金蝶星瀚",
            "金蝶ai",
            "金蝶 ai",
            "kingdee ai",
            "kingdeeai",
            "cosmic",
            "xinghan",
            "ai套件",
            "ai 套件",
        ],
        service_fragments: &[
            "kingdeeai",
            "kingdee cosmic",
            "kingdee\\cosmic",
            "kdcosmic",
            "kdai",
        ],
        exe_fragments: &["kingdeeai", "kingdee\\cosmic"],
        dir_hints: &["Cosmic"],
        product_line: "AI 苍穹 / 星瀚 / 套件",
    },
    ErpProduct {
        key: "kingdee_k3cloud",
        vendor: "Kingdee",
        zh_name: "金蝶云星空（K3Cloud）",
        en_name: "Kingdee Cloud Galaxy (K3Cloud)",
        uninstall_fragments: &[
            "云星空",
            "金蝶云星空",
            "k3cloud",
            "k/3 cloud",
            "k3 cloud",
            "kingdee k3",
        ],
        service_fragments: &[
            "k3cloud",
            "k3cloudmanager",
            "kingdee.k3cloud",
            "kingdee\\k3cloud",
        ],
        exe_fragments: &["k3cloud"],
        dir_hints: &["K3Cloud", "Kingdee"],
        product_line: "云星空 / K3Cloud",
    },
];

/// Substring match where short ASCII fragments (≤ 3 chars, e.g. `u8`, `eas`, `kis`, `nc`) must
/// fall on word boundaries so `EasyAntiCheat` does not match `eas`.
fn frag_hit(hay: &str, frag: &str) -> bool {
    if frag.is_empty() || hay.len() < frag.len() {
        return false;
    }
    if !(frag.is_ascii() && frag.len() <= 3) {
        return hay.contains(frag);
    }
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let hb = hay.as_bytes();
    let mut from = 0usize;
    while from < hay.len() {
        let Some(rel) = hay[from..].find(frag) else {
            break;
        };
        let idx = from + rel;
        let end = idx + frag.len();
        let before_ok = idx == 0 || !word(hb[idx - 1]);
        let after_ok = end >= hb.len() || !word(hb[end]);
        if before_ok && after_ok {
            return true;
        }
        from = idx + frag.len().max(1);
    }
    false
}

/// Match an installed program's DisplayName / Publisher against the product catalog.
pub fn match_app(name: &str, publisher: &str) -> Option<&'static ErpProduct> {
    let n = name.to_ascii_lowercase();
    let p = publisher.to_ascii_lowercase();
    for prod in PRODUCTS {
        for frag in prod.uninstall_fragments {
            if frag_hit(&n, frag) || frag_hit(&p, frag) {
                return Some(prod);
            }
        }
    }
    None
}

/// Match a Windows service name or its binary path against the product catalog.
pub fn match_service(name: &str, path: &str) -> Option<&'static ErpProduct> {
    let n = name.to_ascii_lowercase();
    let p = path.replace('/', "\\").to_ascii_lowercase();
    for prod in PRODUCTS {
        for frag in prod.service_fragments {
            if n.contains(frag) || p.contains(frag) {
                return Some(prod);
            }
        }
        for frag in prod.exe_fragments {
            if p.contains(frag) || n.contains(frag) {
                return Some(prod);
            }
        }
    }
    None
}

/// Does `low_path` contain `hint_low` as a complete path segment?
fn path_has_segment(low_path: &str, hint_low: &str) -> bool {
    if hint_low.is_empty() {
        return false;
    }
    let p = low_path.replace('/', "\\");
    let needle = format!("\\{hint_low}");
    let mut from = 0usize;
    while let Some(rel) = p[from..].find(&needle) {
        let idx = from + rel;
        let end = idx + needle.len();
        if end == p.len() || p.as_bytes()[end] == b'\\' {
            return true;
        }
        from = idx + 1;
        if from >= p.len() {
            break;
        }
    }
    p == hint_low || p.starts_with(&format!("{hint_low}\\"))
}

/// Match a filesystem path (install directory, IIS physical path, process command line) against
/// the catalog. Directory hints are checked first (full path segment), then fragments.
pub fn match_path(path: &str) -> Option<&'static ErpProduct> {
    if path.trim().is_empty() {
        return None;
    }
    let p = path.replace('/', "\\").to_ascii_lowercase();
    for prod in PRODUCTS {
        for hint in prod.dir_hints {
            if path_has_segment(&p, &hint.to_ascii_lowercase()) {
                return Some(prod);
            }
        }
    }
    for prod in PRODUCTS {
        for frag in prod.exe_fragments {
            if p.contains(frag) {
                return Some(prod);
            }
        }
        for frag in prod.uninstall_fragments {
            if frag_hit(&p, frag) {
                return Some(prod);
            }
        }
    }
    None
}

/// Match a single directory name against the catalog's `dir_hints`.
pub fn match_dir_hint(dir_name: &str) -> Option<&'static ErpProduct> {
    let d = dir_name
        .trim()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    for prod in PRODUCTS {
        for hint in prod.dir_hints {
            if hint.eq_ignore_ascii_case(&d) {
                return Some(prod);
            }
        }
    }
    None
}

/// Localised vendor label.
pub fn vendor_label(vendor: &str) -> String {
    match vendor {
        "Yonyou" => crate::t!("用友", "Yonyou"),
        "Kingdee" => crate::t!("金蝶", "Kingdee"),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_of(p: Option<&'static ErpProduct>) -> Option<&'static str> {
        p.map(|x| x.key)
    }

    #[test]
    fn matches_yonyou_products_by_display_name() {
        let pub_yy = "用友网络科技股份有限公司";
        assert_eq!(
            key_of(match_app("用友U8+ V16.5", pub_yy)),
            Some("yonyou_u8plus")
        );
        assert_eq!(
            key_of(match_app("用友U8 Cloud 5.1", pub_yy)),
            Some("yonyou_u8cloud")
        );
        assert_eq!(
            key_of(match_app("用友NC Cloud 2023", pub_yy)),
            Some("yonyou_nc")
        );
        assert_eq!(
            key_of(match_app("YonBIP旗舰版", pub_yy)),
            Some("yonyou_yonbip")
        );
        assert_eq!(
            key_of(match_app("用友 YonBIP 高级版", pub_yy)),
            Some("yonyou_nc")
        );
        assert_eq!(key_of(match_app("用友U9 Cloud", pub_yy)), Some("yonyou_u9"));
        assert_eq!(
            key_of(match_app("用友U9 智能工厂", pub_yy)),
            Some("yonyou_u9")
        );
        assert_eq!(
            key_of(match_app("畅捷通T+ 标准版", "畅捷通信息技术股份有限公司")),
            Some("chanjet_tplus")
        );
        assert_eq!(
            key_of(match_app("用友政务GRP-U8Cloud", pub_yy)),
            Some("yonyou_grp")
        );
        assert_eq!(
            key_of(match_app("用友分析云", pub_yy)),
            Some("yonyou_analytics")
        );
        assert_eq!(key_of(match_app("U8", "用友")), Some("yonyou_u8plus"));
        assert_eq!(key_of(match_app("NC6.5", "用友")), Some("yonyou_nc"));
        assert_eq!(key_of(match_app("U9", pub_yy)), Some("yonyou_u9"));
    }

    #[test]
    fn matches_kingdee_products_by_display_name() {
        let pub_kd = "金蝶软件（中国）有限公司";
        assert_eq!(
            key_of(match_app("金蝶云星空 8.0", pub_kd)),
            Some("kingdee_k3cloud")
        );
        assert_eq!(
            key_of(match_app("K3Cloud 2023", pub_kd)),
            Some("kingdee_k3cloud")
        );
        assert_eq!(
            key_of(match_app("金蝶KIS云·专业版", pub_kd)),
            Some("kingdee_kis")
        );
        assert_eq!(
            key_of(match_app("金蝶EAS Cloud 8.5", pub_kd)),
            Some("kingdee_eas")
        );
        assert_eq!(
            key_of(match_app("金蝶s-HR Cloud", pub_kd)),
            Some("kingdee_eas")
        );
        assert_eq!(key_of(match_app("金蝶AI苍穹", pub_kd)), Some("kingdee_ai"));
        assert_eq!(key_of(match_app("金蝶AI套件", pub_kd)), Some("kingdee_ai"));
        assert_eq!(
            key_of(match_app("EAS Cloud", "Kingdee")),
            Some("kingdee_eas")
        );
        assert_eq!(key_of(match_app("KIS 专业版", pub_kd)), Some("kingdee_kis"));
    }

    #[test]
    fn ignores_unrelated_software() {
        assert!(match_app("Google Chrome", "Google LLC").is_none());
        assert!(match_app("Microsoft Edge", "Microsoft Corporation").is_none());
        assert!(match_app("Visual Studio Code", "Microsoft Corporation").is_none());
        assert!(match_app("EasyAntiCheat", "EasyAntiCheat Ltd").is_none());
        assert!(match_app("", "").is_none());
    }

    #[test]
    fn matches_services_and_paths() {
        assert_eq!(
            key_of(match_service(
                "K3CloudManager",
                r"C:\Program Files\Kingdee\K3Cloud\Services\K3CloudManager.exe"
            )),
            Some("kingdee_k3cloud")
        );
        assert_eq!(
            key_of(match_service(
                "U8TaskService",
                r"C:\U8SOFT\U8TaskService.exe"
            )),
            Some("yonyou_u8plus")
        );
        assert_eq!(
            key_of(match_service(
                "Kingdee EAS Service",
                r"C:\Kingdee\EAS\server\bin\eas.exe"
            )),
            Some("kingdee_eas")
        );
        // "eas" must not be matched as a substring of EasyAntiCheat
        assert!(match_service(
            "EasyAntiCheat",
            r"C:\Program Files (x86)\EasyAntiCheat\EasyAntiCheat.exe"
        )
        .is_none());
        assert!(match_service("spooler", r"C:\Windows\System32\spoolsv.exe").is_none());

        assert_eq!(
            key_of(match_path(r"C:\U8SOFT\WebRoot")),
            Some("yonyou_u8plus")
        );
        assert_eq!(
            key_of(match_path(r"C:\Program Files\Kingdee\K3Cloud\WebSite")),
            Some("kingdee_k3cloud")
        );
        assert_eq!(
            key_of(match_path(r"D:\Kingdee\EAS\server")),
            Some("kingdee_eas")
        );
        assert_eq!(
            key_of(match_path(r"C:\Program Files\Kingdee\KIS\Web")),
            Some("kingdee_kis")
        );
        assert!(match_path(r"C:\Program Files\Google\Chrome").is_none());
        assert!(match_path(r"C:\Program Files\SyncApp").is_none());
        assert!(match_path(r"C:\Program Files\EasyAntiCheat").is_none());
        assert!(match_path("").is_none());

        assert_eq!(key_of(match_dir_hint("U8SOFT")), Some("yonyou_u8plus"));
        assert_eq!(key_of(match_dir_hint("K3Cloud")), Some("kingdee_k3cloud"));
        assert!(match_dir_hint("Windows").is_none());
    }

    #[test]
    fn catalog_covers_both_vendors_and_snapshot_is_set() {
        assert_eq!(SNAPSHOT_DATE, "2026-12-29");
        assert!(PRODUCTS.iter().any(|p| p.vendor == "Yonyou"));
        assert!(PRODUCTS.iter().any(|p| p.vendor == "Kingdee"));
        let keys: Vec<&str> = PRODUCTS.iter().map(|p| p.key).collect();
        for want in [
            "yonyou_nc",
            "yonyou_yonbip",
            "yonyou_u8plus",
            "yonyou_u8cloud",
            "yonyou_u9",
            "chanjet_tplus",
            "yonyou_grp",
            "yonyou_analytics",
            "kingdee_k3cloud",
            "kingdee_eas",
            "kingdee_kis",
            "kingdee_ai",
        ] {
            assert!(keys.contains(&want), "missing product {want}");
        }
    }
}
