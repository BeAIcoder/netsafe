//! Well-known remote-control tools, recognised by name fragments, executables and service names.

pub struct RemoteTool {
    /// Display name (language neutral product name).
    pub name: &'static str,
    /// Lower-case fragments matched against service / rule / autorun names.
    pub names: &'static [&'static str],
    /// Lower-case executable file names.
    pub exes: &'static [&'static str],
    /// Lower-case service names.
    pub services: &'static [&'static str],
}

pub const TOOLS: &[RemoteTool] = &[
    RemoteTool {
        name: "ToDesk",
        names: &["todesk"],
        exes: &["todesk.exe", "todesk_service.exe"],
        services: &["todesk service", "todesk_service", "todeskservice"],
    },
    RemoteTool {
        name: "向日葵 / AweSun (Oray)",
        names: &["sunlogin", "向日葵", "awesun", "oray"],
        exes: &[
            "sunloginclient.exe",
            "sunloginservice.exe",
            "sunloginremoteclient.exe",
            "awesun.exe",
            "awesunservice.exe",
        ],
        services: &[
            "sunloginclient",
            "sunloginservice",
            "awesun remote",
            "awesunservice",
            "sunloginremote",
        ],
    },
    RemoteTool {
        name: "TeamViewer",
        names: &["teamviewer"],
        exes: &["teamviewer.exe", "tv_w32.exe", "tv_x64.exe"],
        services: &["teamviewer", "teamviewer_service"],
    },
    RemoteTool {
        name: "AnyDesk",
        names: &["anydesk"],
        exes: &["anydesk.exe"],
        services: &["anydesk"],
    },
    RemoteTool {
        name: "RustDesk",
        names: &["rustdesk"],
        exes: &["rustdesk.exe"],
        services: &["rustdesk"],
    },
    RemoteTool {
        name: "Chrome Remote Desktop",
        names: &["chromoting", "chrome remote desktop", "remoting_host"],
        exes: &["remoting_host.exe"],
        services: &["chromoting"],
    },
    RemoteTool {
        name: "Parsec",
        names: &["parsec"],
        exes: &["parsecd.exe", "parsec.exe"],
        services: &["parsec"],
    },
    RemoteTool {
        name: "Splashtop",
        names: &["splashtop"],
        exes: &["srserver.exe", "sragent.exe", "srmanager.exe"],
        services: &["splashtop streamer", "splashtopremote", "srservice"],
    },
    RemoteTool {
        name: "UltraViewer",
        names: &["ultraviewer"],
        exes: &[
            "ultraviewer_service.exe",
            "ultraviewer_desktop.exe",
            "ultraviewer.exe",
        ],
        services: &["ultraviewerservice"],
    },
    RemoteTool {
        name: "NetSupport Manager",
        names: &["netsupport"],
        exes: &["client32.exe", "pciclient32.exe"],
        services: &["netsupport manager client"],
    },
    RemoteTool {
        name: "Radmin",
        names: &["radmin", "rserver3"],
        exes: &["rserver3.exe"],
        services: &["rserver3", "radmin server"],
    },
    RemoteTool {
        name: "TightVNC",
        names: &["tvnserver", "tightvnc"],
        exes: &["tvnserver.exe"],
        services: &["tvnserver"],
    },
    RemoteTool {
        name: "RealVNC / UltraVNC / WinVNC",
        names: &["winvnc", "vncserver", "uvnc", "realvnc"],
        exes: &[
            "winvnc.exe",
            "winvnc4.exe",
            "vncserver.exe",
            "uvnc_service.exe",
            "vncservice.exe",
        ],
        services: &["winvnc", "uvnc_service", "vncserver"],
    },
    RemoteTool {
        name: "Dameware / SolarWinds",
        names: &["dameware", "dntus", "dwservice", "dwagent"],
        exes: &["dntus26.exe", "dwservice.exe", "dwagent.exe"],
        services: &[],
    },
    RemoteTool {
        name: "ScreenConnect / ConnectWise",
        names: &["screenconnect", "connectwise"],
        exes: &["screenconnect.clientservice.exe"],
        services: &["screenconnect client"],
    },
    RemoteTool {
        name: "LogMeIn",
        names: &["logmein", "lmiguardiansvc"],
        exes: &["logmein.exe", "lmiguardiansvc.exe"],
        services: &["lmiguardiansvc"],
    },
    RemoteTool {
        name: "Ammyy Admin",
        names: &["ammyy"],
        exes: &["aa_v3.exe", "ammyy.exe"],
        services: &["ammyy admin"],
    },
    RemoteTool {
        name: "NetEase GameViewer",
        names: &["gameviewer"],
        exes: &["gameviewer.exe"],
        services: &["gameviewerservice"],
    },
    RemoteTool {
        name: "NetEase UU Remote",
        names: &["uuremote", "uu远程"],
        exes: &["uuremote.exe", "uuremoteservice.exe"],
        services: &["uuremoteservice"],
    },
    RemoteTool {
        name: "WorkBuddy Remote",
        names: &["workbuddy"],
        exes: &[
            "workbuddy.exe",
            "workbuddy_remote.exe",
            "workbuddyremote.exe",
            "workbuddyremoteserver.exe",
            "workbuddyremotesvc.exe",
            "workbuddyremoteclient.exe",
        ],
        services: &[
            "workbuddy remote",
            "workbuddyremote",
            "workbuddyremoteservice",
            "workbuddyremotesvc",
        ],
    },
];

fn lower_eq_any(hay: &str, list: &[&str]) -> bool {
    list.contains(&hay)
}

fn contains_any(hay: &str, list: &[&str]) -> bool {
    list.iter().any(|x| hay.contains(x))
}

/// Tool matched by executable file name (`ToDesk.exe`).
pub fn by_exe(file_name: &str) -> Option<&'static RemoteTool> {
    let n = file_name.to_ascii_lowercase();
    TOOLS.iter().find(|t| lower_eq_any(&n, t.exes))
}

/// Tool matched by a service name, rule name, display name or command line.
pub fn by_text(text: &str) -> Option<&'static RemoteTool> {
    let n = text.to_ascii_lowercase();
    TOOLS
        .iter()
        .find(|t| lower_eq_any(&n, t.services) || contains_any(&n, t.names))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_tools() {
        assert_eq!(by_exe("ToDesk.exe").map(|t| t.name), Some("ToDesk"));
        assert_eq!(
            by_exe("SunloginClient.exe").map(|t| t.name),
            Some("向日葵 / AweSun (Oray)")
        );
        assert_eq!(by_text("TeamViewer").map(|t| t.name), Some("TeamViewer"));
        assert_eq!(by_text("Remote Desktop").map(|t| t.name), None);
        assert!(TOOLS.iter().all(|t| !t.exes.is_empty()));
    }
}
