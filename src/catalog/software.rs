//! Reference data for the software domain: risky / end-of-life software versions and browsers.

use std::cmp::Ordering;

/// Numeric version groups: `"24.09 (x64)"` → `[24, 9]`.
pub fn parse_version(s: &str) -> Vec<u64> {
    let mut parts = Vec::new();
    for piece in s.trim().split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        if piece.is_empty() {
            continue;
        }
        let mut all_num = true;
        let mut group = Vec::new();
        for seg in piece.split('.') {
            if seg.is_empty() {
                continue;
            }
            match seg.parse::<u64>() {
                Ok(v) => group.push(v),
                Err(_) => {
                    all_num = false;
                    break;
                }
            }
        }
        if all_num && !group.is_empty() {
            parts.extend(group);
            break;
        }
        // leading token was not numeric (e.g. "v" or "(x64)") — keep scanning the next piece
        let _ = &piece;
    }
    parts
}

pub fn cmp_versions(a: &str, b: &str) -> Ordering {
    let (va, vb) = (parse_version(a), parse_version(b));
    let n = va.len().max(vb.len());
    for i in 0..n {
        let x = va.get(i).copied().unwrap_or(0);
        let y = vb.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => continue,
            o => return o,
        }
    }
    Ordering::Equal
}

pub struct RiskySoftware {
    /// Lower-case substring of the installed program's DisplayName.
    pub name: &'static str,
    /// Friendly product name for messages.
    pub label: &'static str,
    /// Lowest version that is fine. Installed versions below this are reported.
    pub min_safe: &'static str,
    /// 1 = medium, 2 = low
    pub sev: u8,
    pub zh: &'static str,
    pub en: &'static str,
}

pub const RISKY: &[RiskySoftware] = &[
    RiskySoftware {
        name: "7-zip",
        label: "7-Zip",
        min_safe: "24.09",
        sev: 1,
        zh: "旧版 7-Zip 存在已公开的高危漏洞（如 CVE-2022-29072 本地提权、24.09 修复的 Mark-of-the-Web 绕过 CVE-2024-11477）。",
        en: "Older 7-Zip releases have published high-risk flaws (CVE-2022-29072 local privilege escalation; the Mark-of-the-Web bypass CVE-2024-11477 fixed in 24.09).",
    },
    RiskySoftware {
        name: "winrar",
        label: "WinRAR",
        min_safe: "6.23",
        sev: 1,
        zh: "低于 6.23 的 WinRAR 存在 CVE-2023-38831：打开伪装的压缩包即可执行其中的程序，曾被用于针对交易的攻击。",
        en: "WinRAR below 6.23 has CVE-2023-38831: opening a crafted archive runs a bundled program; it was used in targeted attacks.",
    },
    RiskySoftware {
        name: "vmware workstation",
        label: "VMware Workstation",
        min_safe: "17.6",
        sev: 1,
        zh: "旧版 VMware Workstation 多次出现虚拟机逃逸与权限提升漏洞，请升级到 17.6 或更高版本。",
        en: "Older VMware Workstation versions had several guest-to-host escape and privilege escalation flaws; upgrade to 17.6 or later.",
    },
    RiskySoftware {
        name: "vmware player",
        label: "VMware Player",
        min_safe: "17.6",
        sev: 1,
        zh: "旧版 VMware Player 存在虚拟机逃逸与权限提升漏洞，请升级到 17.6 或更高版本。",
        en: "Older VMware Player versions had guest-to-host escape and privilege escalation flaws; upgrade to 17.6 or later.",
    },
    RiskySoftware {
        name: "oracle vm virtualbox",
        label: "VirtualBox",
        min_safe: "7.1",
        sev: 1,
        zh: "旧版 VirtualBox 有多个已修复的特权提升/逃逸漏洞，请升级到 7.1 或更新的版本。",
        en: "Older VirtualBox releases have several fixed privilege escalation / escape flaws; upgrade to 7.1 or newer.",
    },
    RiskySoftware {
        name: "easyconnect",
        label: "Sangfor EasyConnect",
        min_safe: "99.0",
        sev: 1,
        zh: "深信服 EasyConnect 旧版 VPN 客户端存在已公开的高危漏洞且维护有限，厂商已转向 EasyConnect 2.0 / aTrust。如仍在用，请升级到单位提供的最新版本并仅在需要时运行。",
        en: "The legacy Sangfor EasyConnect VPN client has published high-risk flaws and limited maintenance; the vendor moved to EasyConnect 2.0 / aTrust. If still needed, upgrade to the current build from your organisation and run it only when required.",
    },
    RiskySoftware {
        name: "adobe flash",
        label: "Adobe Flash",
        min_safe: "99.0",
        sev: 2,
        zh: "Adobe Flash 已于 2020 年底停止支持，不应再安装。请卸载。",
        en: "Adobe Flash has been end-of-life since the end of 2020 and should be uninstalled.",
    },
    RiskySoftware {
        name: "microsoft silverlight",
        label: "Microsoft Silverlight",
        min_safe: "99.0",
        sev: 2,
        zh: "Silverlight 已于 2021 年停止支持，请卸载。",
        en: "Silverlight is end-of-life since 2021; uninstall it.",
    },
    RiskySoftware {
        name: "microsoft .net runtime",
        label: ".NET Runtime",
        min_safe: "10.0",
        sev: 2,
        zh: ".NET 6/7/8/9 运行时均已停止支持（.NET 8 于 2026-11 结束支持）。如无软件依赖旧版本，请卸载旧版并升级到 .NET 10 (LTS)。",
        en: ".NET 6/7/8/9 runtimes are all out of support (.NET 8 ended in Nov 2026). Remove old runtimes that no application needs and move to .NET 10 LTS.",
    },
    RiskySoftware {
        name: "microsoft asp.net core",
        label: "ASP.NET Core Runtime",
        min_safe: "10.0",
        sev: 2,
        zh: "旧版 ASP.NET Core 运行时已停止支持，请升级到 .NET 10 (LTS)。",
        en: "Older ASP.NET Core runtimes are out of support; move to .NET 10 LTS.",
    },
    RiskySoftware {
        name: "python 3.",
        label: "Python 3",
        min_safe: "3.11",
        sev: 2,
        zh: "Python 3.10 及更早版本已停止安全更新（3.10 于 2026-10 结束支持）。请升级到受支持的 3.11 以上版本。",
        en: "Python 3.10 and older no longer receive security fixes (3.10 ended in Oct 2026). Upgrade to a supported 3.11+ release.",
    },
    RiskySoftware {
        name: "python 2.",
        label: "Python 2",
        min_safe: "99.0",
        sev: 2,
        zh: "Python 2 已于 2020 年停止支持，不应再使用。",
        en: "Python 2 has been end-of-life since 2020.",
    },
    RiskySoftware {
        name: "node.js",
        label: "Node.js",
        min_safe: "22.0",
        sev: 2,
        zh: "Node.js 20 及更早版本已停止支持（20.x 于 2026-04 结束支持）。请升级到 22 LTS 或更新的版本。",
        en: "Node.js 20 and older are out of support (20.x ended in Apr 2026). Upgrade to 22 LTS or newer.",
    },
    RiskySoftware {
        name: "git",
        label: "Git",
        min_safe: "2.45.1",
        sev: 2,
        zh: "旧版 Git 存在已修复的高危漏洞（如 CVE-2024-32002 克隆时执行代码，2.45.1 修复）。请升级到最新版。",
        en: "Older Git has fixed high-risk flaws (e.g. CVE-2024-32002 code execution on clone, fixed in 2.45.1). Update to the latest release.",
    },
    RiskySoftware {
        name: "openssh",
        label: "OpenSSH",
        min_safe: "9.5",
        sev: 1,
        zh: "旧版 OpenSSH for Windows 受 regreSSHion (CVE-2024-6387) 等漏洞影响，请升级到 9.5 以上。",
        en: "Older OpenSSH for Windows is affected by regreSSHion (CVE-2024-6387) and others; upgrade to 9.5+.",
    },
    RiskySoftware {
        name: "putty",
        label: "PuTTY",
        min_safe: "0.81",
        sev: 2,
        zh: "低于 0.81 的 PuTTY 存在 CVE-2024-31497（ECDSA 私钥恢复）。请升级。",
        en: "PuTTY below 0.81 has CVE-2024-31497 (ECDSA private key recovery). Update it.",
    },
];

/// Chromium-family browsers store extensions in `<User Data>/<profile>/Extensions/<id>/<version>/manifest.json`.
pub struct ChromiumBrowser {
    pub name: &'static str,
    pub exes: &'static [&'static str],
    /// User Data folders relative to a profile directory (`%LOCALAPPDATA%` or `%APPDATA%`).
    pub user_data: &'static [&'static str],
    /// Lowest major version considered recent enough (heuristic; browsers auto-update).
    pub min_major: u64,
}

pub const CHROMIUM: &[ChromiumBrowser] = &[
    ChromiumBrowser {
        name: "Google Chrome",
        exes: &[
            r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
            r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
            r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe",
        ],
        user_data: &[r"%LOCALAPPDATA%\Google\Chrome\User Data"],
        min_major: 110,
    },
    ChromiumBrowser {
        name: "Microsoft Edge",
        exes: &[
            r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
            r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
        ],
        user_data: &[r"%LOCALAPPDATA%\Microsoft\Edge\User Data"],
        min_major: 110,
    },
    ChromiumBrowser {
        name: "Brave",
        exes: &[
            r"%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe",
        ],
        user_data: &[r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data"],
        min_major: 1,
    },
    ChromiumBrowser {
        name: "Vivaldi",
        exes: &[r"%LOCALAPPDATA%\Vivaldi\Application\vivaldi.exe"],
        user_data: &[r"%LOCALAPPDATA%\Vivaldi\User Data"],
        min_major: 1,
    },
];

pub struct GeckoBrowser {
    pub name: &'static str,
    pub exes: &'static [&'static str],
    /// Profile parent folders relative to `%APPDATA%`.
    pub profile_parents: &'static [&'static str],
    pub min_major: u64,
}

pub const GECKO: &[GeckoBrowser] = &[
    GeckoBrowser {
        name: "Mozilla Firefox",
        exes: &[
            r"%ProgramFiles%\Mozilla Firefox\firefox.exe",
            r"%ProgramFiles(x86)%\Mozilla Firefox\firefox.exe",
        ],
        profile_parents: &[r"%APPDATA%\Mozilla\Firefox\Profiles"],
        min_major: 110,
    },
    GeckoBrowser {
        name: "Mozilla Thunderbird",
        exes: &[
            r"%ProgramFiles%\Mozilla Thunderbird\thunderbird.exe",
            r"%ProgramFiles(x86)%\Mozilla Thunderbird\thunderbird.exe",
        ],
        profile_parents: &[r"%APPDATA%\Mozilla\Thunderbird\Profiles"],
        min_major: 110,
    },
];

/// Bank / USB-key helper extensions: `nativeMessaging` to the local USB-key middleware is their
/// normal way of working, so that permission alone is not reported as high risk for them.
pub fn is_bank_extension(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    const KEYS: &[&str] = &[
        "银行", "建行", "工行", "农行", "中行", "交行", "招行", "邮储", "中信", "光大", "民生",
        "浦发", "兴业", "广发", "网银", "ukey", "usbkey", "u-key", "u盾", "ccb", "icbc", "bank",
        "金融", "证书", "psbc",
    ];
    KEYS.iter().any(|k| n.contains(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("24.09 (x64)"), vec![24, 9]);
        assert_eq!(parse_version("v2.45.1.windows.1"), vec![2, 45, 1]);
        assert_eq!(parse_version("4.18.25090.1009"), vec![4, 18, 25090, 1009]);
        assert_eq!(cmp_versions("23.01", "24.09"), Ordering::Less);
        assert_eq!(cmp_versions("24.09", "24.9"), Ordering::Equal);
        assert_eq!(cmp_versions("24.10", "24.09"), Ordering::Greater);
        assert_eq!(cmp_versions("7.0.20", "7.1"), Ordering::Less);
        assert_eq!(cmp_versions("17.6.1", "17.6"), Ordering::Greater);
        assert!(parse_version("").is_empty());
    }
}
