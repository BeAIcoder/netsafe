//! Keywords and group resource strings for firewall rule classification (language neutral group
//! IDs plus English and Chinese display-name fragments).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleKind {
    /// Remote-control software the user may run on purpose (ToDesk, Sunlogin, TeamViewer ...).
    RemoteControl,
    /// Remote administration built into Windows (RDP, Remote Assistance, WinRM).
    RemoteAdmin,
    /// File and printer sharing.
    FileSharing,
    /// Network discovery, SSDP/UPnP, mDNS, NetBIOS name services.
    Discovery,
    /// Casting / projection / Wi-Fi Direct.
    Casting,
    /// Windows Media Player network sharing.
    MediaSharing,
    /// Developer tools and local AI runtimes that open a listening port.
    DevTool,
}

impl RuleKind {
    pub fn name(self) -> String {
        use crate::t;
        match self {
            RuleKind::RemoteControl => t!("远控软件", "remote-control software"),
            RuleKind::RemoteAdmin => t!("远程管理", "remote administration"),
            RuleKind::FileSharing => t!("文件/打印机共享", "file and printer sharing"),
            RuleKind::Discovery => t!("网络发现/UPnP", "network discovery / UPnP"),
            RuleKind::Casting => t!("投影/无线显示", "casting / wireless display"),
            RuleKind::MediaSharing => t!("媒体共享", "media sharing"),
            RuleKind::DevTool => t!("开发工具/本地服务", "developer tools / local services"),
        }
    }
}

fn contains_any(hay: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| hay.contains(n))
}

/// Classifies a rule by its group id, display name, description, application and service.
pub fn classify(name: &str, group: &str, app: &str, service: &str) -> Option<RuleKind> {
    let n = name.to_ascii_lowercase();
    let g = group.to_ascii_lowercase();
    let a = app.to_ascii_lowercase().replace('/', "\\");
    let s = service.to_ascii_lowercase();

    // ---- remote-control software (by application path or name)
    if contains_any(&a, REMOTE_CONTROL_APPS) || contains_any(&n, REMOTE_CONTROL_NAMES) {
        return Some(RuleKind::RemoteControl);
    }
    // ---- developer tools / local AI runtimes
    if contains_any(&a, DEV_APPS) || contains_any(&n, DEV_NAMES) {
        return Some(RuleKind::DevTool);
    }
    // ---- Windows built-in groups (resource IDs in @FirewallAPI.dll are language neutral)
    if g == "@firewallapi.dll,-28502"
        || contains_any(&n, &["file and printer sharing", "文件和打印机共享"])
        || contains_any(&s, &["spoolsv", "lsass"])
    {
        return Some(RuleKind::FileSharing);
    }
    if g == "@firewallapi.dll,-32752"
        || contains_any(
            &n,
            &[
                "network discovery",
                "网络发现",
                "ssdp",
                "upnp",
                "ws-discovery",
                "wsd",
                "fdrespub",
                "function discovery",
                "mDNS",
                "nbns",
                "netbios name",
                "netbios datagram",
                "llmnr",
            ],
        )
    {
        return Some(RuleKind::Discovery);
    }
    if g == "@firewallapi.dll,-33012"
        || contains_any(
            &n,
            &[
                "remote assistance",
                "远程协助",
                "remote desktop",
                "远程桌面",
                "winrm",
                "windows remote management",
                "remote service management",
                "windows admin center",
                "powershell remoting",
            ],
        )
    {
        return Some(RuleKind::RemoteAdmin);
    }
    if contains_any(
        &n,
        &[
            "wireless display",
            "无线显示器",
            "cast to device",
            "投影",
            "play to",
            "media streaming",
            "miracast",
            "wi-fi direct",
            "wifi direct",
            "wireless portable",
            "alljoyn",
            "proximity",
            "wfd",
        ],
    ) {
        return Some(RuleKind::Casting);
    }
    if contains_any(
        &n,
        &[
            "windows media player",
            "media player network",
            "wmpnetwk",
            "媒体播放器",
        ],
    ) {
        return Some(RuleKind::MediaSharing);
    }
    None
}

const REMOTE_CONTROL_NAMES: &[&str] = &[
    "todesk",
    "sunlogin",
    "向日葵",
    "awesun",
    "oray",
    "teamviewer",
    "anydesk",
    "rustdesk",
    "vnc",
    "ultraviewer",
    "netsupport",
    "radmin",
    "splashtop",
    "parsec",
    "dameware",
    "screenconnect",
    "logmein",
    "ammyy",
    "gameviewer",
    "chromoting",
    "chrome remote desktop",
    "workbuddy",
    "帮我吧",
    "爱思远控",
];
const REMOTE_CONTROL_APPS: &[&str] = &[
    "\\todesk\\",
    "\\sunlogin",
    "\\oray",
    "\\awesun",
    "\\teamviewer\\",
    "\\anydesk\\",
    "\\rustdesk",
    "\\remoting_host.exe",
    "tvnserver.exe",
    "winvnc",
    "uvnc",
    "ultraviewer",
    "client32.exe",
    "rserver3.exe",
    "srserver.exe",
    "parsecd.exe",
    "dntus",
    "screenconnect",
    "logmein",
    "ammyy",
    "gameviewer",
    "\\workbuddy",
];
const DEV_NAMES: &[&str] = &[
    "node.js",
    "python",
    "ollama",
    "lm studio",
    "jupyter",
    "comfyui",
    "vite",
    "webpack",
    "dev server",
    "localhost",
    "trae",
    "kimi",
    "tabbit",
    "wps comate",
    "comfy",
];
const DEV_APPS: &[&str] = &[
    "\\nodejs\\node.exe",
    "\\python",
    "python.exe",
    "pythonw.exe",
    "ollama.exe",
    "lm studio",
    "jupyter",
    "comfyui",
    "trae",
    "kimi.exe",
    "tabbit",
    "comate",
    "code.exe",
    "cursor.exe",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_rules() {
        assert_eq!(
            classify(
                "ToDesk Service",
                "",
                r"C:\Program Files\ToDesk\ToDesk.exe",
                ""
            ),
            Some(RuleKind::RemoteControl)
        );
        assert_eq!(
            classify(
                "文件和打印机共享 (回显请求 - ICMPv4-In)",
                "@FirewallAPI.dll,-28502",
                "System",
                ""
            ),
            Some(RuleKind::FileSharing)
        );
        assert_eq!(
            classify(
                "网络发现 (SSDP-In)",
                "@FirewallAPI.dll,-32752",
                "System",
                ""
            ),
            Some(RuleKind::Discovery)
        );
        assert_eq!(
            classify("远程桌面 - 用户模式(TCP-In)", "", "System", "TermService"),
            Some(RuleKind::RemoteAdmin)
        );
        assert_eq!(
            classify(
                "Node.js: Server-side JavaScript",
                "",
                r"C:\Program Files\nodejs\node.exe",
                ""
            ),
            Some(RuleKind::DevTool)
        );
        assert_eq!(
            classify(
                "Some random app",
                "",
                r"C:\Program Files\Vendor\app.exe",
                ""
            ),
            None
        );
        assert_eq!(
            classify("Wi-Fi Direct", "", "System", ""),
            Some(RuleKind::Casting)
        );
    }
}
