//! High-risk port and protocol catalog for the "ports & protocol protection" domain.
//!
//! Sources (checked 2026-12-20):
//!  * CISA Known Exploited Vulnerabilities catalog, version 2026.12.18 (1,861 entries):
//!    CVE-2017-0143..0148 SMBv1 (EternalBlue/WannaCry, ransomware known), CVE-2020-0796 SMBv3,
//!    CVE-2019-0708 RDP (BlueKeep, NVD CVSS 3.1 = 9.8), CVE-2020-1472 Netlogon (Zerologon),
//!    CVE-2021-34527 Print Spooler (PrintNightmare), CVE-2019-1405 UPnP, CVE-2025-33073 Windows
//!    SMB Client, CVE-2015-1635 / CVE-2021-31166 HTTP.sys.
//!  * CISA #StopRansomware Guide (2025-03): do not expose RDP (TCP 3389); disable unused ports
//!    and protocols; disable SMBv1 and upgrade to SMBv3; block TCP 445 and 137/138/139; patch
//!    internet-facing software.
//!  * Microsoft Learn KB832017 "Service overview and network port requirements": RPC 135,
//!    NetBIOS 137/138/139, SMB 445, RDS 3389, WinRM 5985/5986, FTP 21, Telnet 23, TFTP 69,
//!    LPD 515, SSDP 1900, UPnP 2869, SQL Server 1433/1434, SNMP 161.
//!  * Microsoft MS17-010: SMBv1 remote code execution; workaround: disable SMBv1.
//!  * Classic backdoor / trojan default ports (Metasploit 4444, Back Orifice 31337 / 54320-21,
//!    NetBus 12345, SubSeven 27374, IRC C2 6666-6669): heuristic, a hit needs a human look.
use crate::model::Severity;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    TcpUdp,
}

impl Proto {
    /// Does this entry apply to an endpoint table row with `proto` ("TCP" / "UDP")?
    pub fn matches(self, proto: &str) -> bool {
        match self {
            Proto::Tcp => proto.eq_ignore_ascii_case("TCP"),
            Proto::Udp => proto.eq_ignore_ascii_case("UDP"),
            Proto::TcpUdp => proto.eq_ignore_ascii_case("TCP") || proto.eq_ignore_ascii_case("UDP"),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
            Proto::TcpUdp => "TCP/UDP",
        }
    }

    /// `INetFwRule::Protocol` value (6 TCP, 17 UDP).
    pub fn fw_protocol(self) -> i32 {
        match self {
            Proto::Tcp => 6,
            Proto::Udp => 17,
            Proto::TcpUdp => 6,
        }
    }
}

pub struct RiskPort {
    pub port: u16,
    pub proto: Proto,
    /// Stable identifier used in evidence and tests.
    pub key: &'static str,
    pub service_zh: &'static str,
    pub service_en: &'static str,
    /// Why the port is dangerous when reachable from an untrusted network (CVE / worm names).
    pub threat_zh: &'static str,
    pub threat_en: &'static str,
    /// Source reference for the threat / port facts.
    pub source: &'static str,
    /// Default severity when this port is reachable on the Public profile.
    pub severity: Severity,
    /// Included in the firewall block rule (`block_highrisk_ports_public` / `..._all`).
    pub shield: bool,
}

pub const RISK_PORTS: &[RiskPort] = &[
    RiskPort {
        port: 445,
        proto: Proto::Tcp,
        key: "smb",
        service_zh: "SMB 文件共享",
        service_en: "SMB file sharing",
        threat_zh: "WannaCry / EternalBlue (CVE-2017-0144)、NotPetya；SMBv3 蠕虫漏洞 CVE-2020-0796；CISA KEV 标注已被勒索软件利用",
        threat_en: "WannaCry / EternalBlue (CVE-2017-0144), NotPetya; SMBv3 wormable bug CVE-2020-0796; CISA KEV lists known ransomware use",
        source: "CISA KEV; MS17-010; CISA #StopRansomware Guide; KB832017",
        severity: Severity::High,
        shield: true,
    },
    RiskPort {
        port: 139,
        proto: Proto::Tcp,
        key: "netbios-session",
        service_zh: "NetBIOS 会话服务",
        service_en: "NetBIOS session service",
        threat_zh: "NetBIOS/SMB 旧式会话通道，蠕虫横向传播；CISA 指南要求阻断 TCP 137/138/139",
        threat_en: "Legacy NetBIOS/SMB session channel used by worms for lateral movement; CISA guide says block TCP 137/138/139",
        source: "CISA #StopRansomware Guide; KB832017",
        severity: Severity::High,
        shield: true,
    },
    RiskPort {
        port: 137,
        proto: Proto::Udp,
        key: "netbios-name",
        service_zh: "NetBIOS 名称服务",
        service_en: "NetBIOS name service",
        threat_zh: "局域网名称广播可被投毒/欺骗，蠕虫利用其定位目标",
        threat_en: "LAN name broadcast can be spoofed; worms use it to locate targets",
        source: "CISA #StopRansomware Guide; KB832017",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 138,
        proto: Proto::Udp,
        key: "netbios-dgram",
        service_zh: "NetBIOS 数据报服务",
        service_en: "NetBIOS datagram service",
        threat_zh: "旧式 NetBIOS 数据报，蠕虫传播通道；SMBv2 及以上已不需要它",
        threat_en: "Legacy NetBIOS datagrams, a worm propagation channel; SMBv2+ no longer needs them",
        source: "CISA #StopRansomware Guide; KB832017",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 135,
        proto: Proto::Tcp,
        key: "rpc",
        service_zh: "RPC 终结点映射器",
        service_en: "RPC endpoint mapper",
        threat_zh: "Blaster / Conficker / WannaCry 等利用 RPC 进行远程横向移动",
        threat_en: "Blaster / Conficker / WannaCry and others use RPC for remote lateral movement",
        source: "KB832017; CISA #StopRansomware Guide",
        severity: Severity::High,
        shield: true,
    },
    RiskPort {
        port: 3389,
        proto: Proto::TcpUdp,
        key: "rdp",
        service_zh: "远程桌面 (RDP)",
        service_en: "Remote Desktop (RDP)",
        threat_zh: "BlueKeep (CVE-2019-0708, CVSS 9.8, 蠕虫级 RCE，KEV 勒索已知)；暴露 RDP 是勒索软件常见初始入口",
        threat_en: "BlueKeep (CVE-2019-0708, CVSS 9.8, wormable RCE, KEV ransomware-known); exposed RDP is a common ransomware initial access vector",
        source: "CISA KEV; NVD; CISA #StopRansomware Guide; KB832017",
        severity: Severity::High,
        shield: true,
    },
    RiskPort {
        port: 23,
        proto: Proto::Tcp,
        key: "telnet",
        service_zh: "Telnet",
        service_en: "Telnet",
        threat_zh: "明文管理协议，Mirai 等僵尸网络重点爆破的端口",
        threat_en: "Plain-text administration; heavily brute-forced by Mirai-style botnets",
        source: "KB832017; CISA #StopRansomware Guide",
        severity: Severity::High,
        shield: true,
    },
    RiskPort {
        port: 21,
        proto: Proto::Tcp,
        key: "ftp",
        service_zh: "FTP",
        service_en: "FTP",
        threat_zh: "明文凭据与数据，易被嗅探和匿名登录",
        threat_en: "Plain-text credentials and data; anonymous login is common",
        source: "KB832017",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 69,
        proto: Proto::Udp,
        key: "tftp",
        service_zh: "TFTP",
        service_en: "TFTP",
        threat_zh: "无认证的文件传输协议，可被用于投放载荷或读取配置",
        threat_en: "Unauthenticated file transfer, usable to drop payloads or read configuration",
        source: "KB832017",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 515,
        proto: Proto::Tcp,
        key: "lpd",
        service_zh: "LPD 打印服务",
        service_en: "LPD print service",
        threat_zh: "遗留打印协议，历史上多次出现缓冲区溢出漏洞",
        threat_en: "Legacy printing protocol with a history of buffer overflow flaws",
        source: "KB832017",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 5985,
        proto: Proto::Tcp,
        key: "winrm-http",
        service_zh: "WinRM (HTTP)",
        service_en: "WinRM (HTTP)",
        threat_zh: "远程命令执行/横向移动入口，明文 HTTP 传输",
        threat_en: "Remote command execution and lateral movement over plain HTTP",
        source: "KB832017",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 5986,
        proto: Proto::Tcp,
        key: "winrm-https",
        service_zh: "WinRM (HTTPS)",
        service_en: "WinRM (HTTPS)",
        threat_zh: "远程命令执行/横向移动入口",
        threat_en: "Remote command execution and lateral movement entry",
        source: "KB832017",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 1433,
        proto: Proto::Tcp,
        key: "mssql",
        service_zh: "Microsoft SQL Server",
        service_en: "Microsoft SQL Server",
        threat_zh: "数据库直接暴露常被弱口令爆破与勒索团伙利用",
        threat_en: "Exposed databases are brute-forced and used by ransomware crews",
        source: "KB832017; CISA #StopRansomware Guide",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 1434,
        proto: Proto::Udp,
        key: "mssql-browser",
        service_zh: "SQL Server Browser",
        service_en: "SQL Server Browser",
        threat_zh: "Slammer 蠕虫 (2003) 利用的 UDP 1434 漏洞",
        threat_en: "UDP 1434 was exploited by the Slammer worm (2003)",
        source: "KB832017",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 3306,
        proto: Proto::Tcp,
        key: "mysql",
        service_zh: "MySQL",
        service_en: "MySQL",
        threat_zh: "数据库直接暴露，弱口令与未授权访问风险",
        threat_en: "Exposed database: weak passwords and unauthorized access risk",
        source: "CISA/NSA exposed-service guidance",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 5432,
        proto: Proto::Tcp,
        key: "postgres",
        service_zh: "PostgreSQL",
        service_en: "PostgreSQL",
        threat_zh: "数据库直接暴露，弱口令与未授权访问风险",
        threat_en: "Exposed database: weak passwords and unauthorized access risk",
        source: "CISA/NSA exposed-service guidance",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 6379,
        proto: Proto::Tcp,
        key: "redis",
        service_zh: "Redis",
        service_en: "Redis",
        threat_zh: "默认无认证，未授权访问可写 SSH 公钥 / 计划任务",
        threat_en: "No authentication by default; unauthorized access allows writing SSH keys / cron jobs",
        source: "CISA/NSA exposed-service guidance",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 11211,
        proto: Proto::Tcp,
        key: "memcached",
        service_zh: "Memcached",
        service_en: "Memcached",
        threat_zh: "无认证缓存服务，常被用于 DDoS 反射放大",
        threat_en: "Unauthenticated cache service, often abused for DDoS reflection",
        source: "CISA/NSA exposed-service guidance",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 27017,
        proto: Proto::Tcp,
        key: "mongodb",
        service_zh: "MongoDB",
        service_en: "MongoDB",
        threat_zh: "旧版本默认无认证，暴露实例常被批量勒索删除",
        threat_en: "Old versions had no auth by default; exposed instances are mass-ransomed",
        source: "CISA/NSA exposed-service guidance",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 9200,
        proto: Proto::Tcp,
        key: "elasticsearch",
        service_zh: "Elasticsearch",
        service_en: "Elasticsearch",
        threat_zh: "旧版本默认无认证，数据泄露与勒索高发",
        threat_en: "Old versions lacked auth by default; data leaks and ransom cases are common",
        source: "CISA/NSA exposed-service guidance",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 2375,
        proto: Proto::Tcp,
        key: "docker-api",
        service_zh: "Docker Remote API",
        service_en: "Docker Remote API",
        threat_zh: "未加密的 Docker API 可直接以 root 权限创建容器",
        threat_en: "Unencrypted Docker API allows creating containers as root",
        source: "CISA/NSA exposed-service guidance",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 5900,
        proto: Proto::Tcp,
        key: "vnc",
        service_zh: "VNC",
        service_en: "VNC",
        threat_zh: "VNC 远程桌面，公网扫描与弱口令爆破高发",
        threat_en: "VNC remote desktop, heavily scanned and brute-forced",
        source: "KB832017 (companion ports); CISA/NSA exposed-service guidance",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 5901,
        proto: Proto::Tcp,
        key: "vnc-1",
        service_zh: "VNC (display :1)",
        service_en: "VNC (display :1)",
        threat_zh: "VNC 远程桌面第二显示端口",
        threat_en: "Second VNC display port",
        source: "CISA/NSA exposed-service guidance",
        severity: Severity::Medium,
        shield: true,
    },
    RiskPort {
        port: 1900,
        proto: Proto::Udp,
        key: "ssdp",
        service_zh: "SSDP / UPnP 发现",
        service_en: "SSDP / UPnP discovery",
        threat_zh: "局域网设备发现，可被用于 DDoS 放大与设备探测；UPnP 组件有在野利用记录 (CVE-2019-1405, KEV)",
        threat_en: "LAN device discovery, used for DDoS amplification and probing; UPnP components have known exploited bugs (CVE-2019-1405, KEV)",
        source: "CISA KEV; KB832017",
        severity: Severity::Low,
        shield: true,
    },
    RiskPort {
        port: 2869,
        proto: Proto::Tcp,
        key: "upnp",
        service_zh: "UPnP Device Host",
        service_en: "UPnP Device Host",
        threat_zh: "UPnP 设备事件通知端口，无业务需要时不应对外开放",
        threat_en: "UPnP event notification port; should not be exposed unless needed",
        source: "KB832017",
        severity: Severity::Low,
        shield: true,
    },
    RiskPort {
        port: 5353,
        proto: Proto::Udp,
        key: "mdns",
        service_zh: "mDNS",
        service_en: "mDNS",
        threat_zh: "多播名称解析，暴露主机名/服务信息，可被局域网欺骗",
        threat_en: "Multicast name resolution leaks host/service info and can be spoofed on the LAN",
        source: "Microsoft Learn; RFC 6762",
        severity: Severity::Low,
        shield: true,
    },
    RiskPort {
        port: 5355,
        proto: Proto::Udp,
        key: "llmnr",
        service_zh: "LLMNR",
        service_en: "LLMNR",
        threat_zh: "LLMNR 广播可被 Responder 类工具投毒获取 NTLM 哈希",
        threat_en: "LLMNR broadcasts can be poisoned with Responder-style tools to capture NTLM hashes",
        source: "CISA/NSA guidance",
        severity: Severity::Low,
        shield: true,
    },
    RiskPort {
        port: 3702,
        proto: Proto::Udp,
        key: "ws-discovery",
        service_zh: "WS-Discovery",
        service_en: "WS-Discovery",
        threat_zh: "设备发现探测端口，可被用于信息收集与反射放大",
        threat_en: "Device discovery probe port, used for reconnaissance and reflection",
        source: "Microsoft Learn; CISA/NSA guidance",
        severity: Severity::Low,
        shield: true,
    },
];

/// Ports that malware families / backdoors use by default. A hit is a heuristic signal that needs
/// a human look, not proof of infection.
pub struct MalwarePort {
    pub port: u16,
    pub proto: Proto,
    pub name: &'static str,
    pub severity: Severity,
    pub note_zh: &'static str,
    pub note_en: &'static str,
}

pub const MALWARE_PORTS: &[MalwarePort] = &[
    MalwarePort {
        port: 4444,
        proto: Proto::Tcp,
        name: "Metasploit / RAT",
        severity: Severity::High,
        note_zh: "Metasploit 默认反弹 shell 端口，也被大量远控木马使用",
        note_en: "Default Metasploit reverse-shell port, used by many RATs",
    },
    MalwarePort {
        port: 4445,
        proto: Proto::Tcp,
        name: "Metasploit (alt)",
        severity: Severity::High,
        note_zh: "Metasploit 备选监听端口",
        note_en: "Alternate Metasploit listener",
    },
    MalwarePort {
        port: 1337,
        proto: Proto::Tcp,
        name: "Backdoor (common)",
        severity: Severity::High,
        note_zh: "“leet”端口，常见后门默认值",
        note_en: "'leet' port often used as a backdoor default",
    },
    MalwarePort {
        port: 31337,
        proto: Proto::Tcp,
        name: "Back Orifice",
        severity: Severity::High,
        note_zh: "Back Orifice 后门默认端口",
        note_en: "Back Orifice backdoor default port",
    },
    MalwarePort {
        port: 54320,
        proto: Proto::Tcp,
        name: "Back Orifice 2000 (ctrl)",
        severity: Severity::High,
        note_zh: "Back Orifice 2000 控制端口",
        note_en: "Back Orifice 2000 control port",
    },
    MalwarePort {
        port: 54321,
        proto: Proto::Tcp,
        name: "Back Orifice 2000 (data)",
        severity: Severity::High,
        note_zh: "Back Orifice 2000 数据端口",
        note_en: "Back Orifice 2000 data port",
    },
    MalwarePort {
        port: 12345,
        proto: Proto::Tcp,
        name: "NetBus",
        severity: Severity::High,
        note_zh: "NetBus 后门默认端口",
        note_en: "NetBus backdoor default port",
    },
    MalwarePort {
        port: 27374,
        proto: Proto::Tcp,
        name: "SubSeven",
        severity: Severity::High,
        note_zh: "SubSeven 后门默认端口",
        note_en: "SubSeven backdoor default port",
    },
    MalwarePort {
        port: 6666,
        proto: Proto::Tcp,
        name: "IRC / C2",
        severity: Severity::Medium,
        note_zh: "IRC 常用于僵尸网络 C2（也可能是正常 IRC 客户端）",
        note_en: "IRC is used for botnet C2 (could also be a legitimate IRC client)",
    },
    MalwarePort {
        port: 6667,
        proto: Proto::Tcp,
        name: "IRC / C2",
        severity: Severity::Medium,
        note_zh: "IRC 常用于僵尸网络 C2（也可能是正常 IRC 客户端）",
        note_en: "IRC is used for botnet C2 (could also be a legitimate IRC client)",
    },
    MalwarePort {
        port: 6668,
        proto: Proto::Tcp,
        name: "IRC / C2",
        severity: Severity::Medium,
        note_zh: "IRC 常用于僵尸网络 C2",
        note_en: "IRC is used for botnet C2",
    },
    MalwarePort {
        port: 6669,
        proto: Proto::Tcp,
        name: "IRC / C2",
        severity: Severity::Medium,
        note_zh: "IRC 常用于僵尸网络 C2",
        note_en: "IRC is used for botnet C2",
    },
];

/// The risk catalog entry for a (port, protocol) endpoint, if any.
pub fn lookup(port: u16, proto: &str) -> Option<&'static RiskPort> {
    RISK_PORTS
        .iter()
        .find(|p| p.port == port && p.proto.matches(proto))
}

pub fn by_key(key: &str) -> Option<&'static RiskPort> {
    RISK_PORTS.iter().find(|p| p.key == key)
}

/// The backdoor port entry, if any.
pub fn malware(port: u16) -> Option<&'static MalwarePort> {
    MALWARE_PORTS.iter().find(|m| m.port == port)
}

/// Ports of the shield list for one transport ("TCP" or "UDP"), sorted and unique.
pub fn shield_ports(proto: &str) -> Vec<u16> {
    let mut v: Vec<u16> = RISK_PORTS
        .iter()
        .filter(|p| p.shield && p.proto.matches(proto))
        .map(|p| p.port)
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Ports of the shield list as a comma separated string for `INetFwRule::LocalPorts`.
pub fn shield_port_list(proto: &str) -> String {
    shield_ports(proto)
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Grouping / name prefix of the firewall rules NetSafe creates.
pub const RULE_GROUP: &str = "NetSafe";
pub const RULE_PUBLIC_TCP: &str = "NetSafe Block High-Risk Ports TCP (Public)";
pub const RULE_PUBLIC_UDP: &str = "NetSafe Block High-Risk Ports UDP (Public)";
pub const RULE_ALL_TCP: &str = "NetSafe Block High-Risk Ports TCP (All Profiles)";
pub const RULE_ALL_UDP: &str = "NetSafe Block High-Risk Ports UDP (All Profiles)";

/// Names of the two rules (TCP, UDP) for a scope: `all == false` -> Public profile only.
pub fn rule_names(all_profiles: bool) -> [&'static str; 2] {
    if all_profiles {
        [RULE_ALL_TCP, RULE_ALL_UDP]
    } else {
        [RULE_PUBLIC_TCP, RULE_PUBLIC_UDP]
    }
}

/// Is this one of the firewall rules NetSafe itself creates?
pub fn is_shield_rule(name: &str) -> bool {
    name == RULE_PUBLIC_TCP
        || name == RULE_PUBLIC_UDP
        || name == RULE_ALL_TCP
        || name == RULE_ALL_UDP
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_sane() {
        // No duplicate (port, proto) pairs.
        for (i, a) in RISK_PORTS.iter().enumerate() {
            for b in RISK_PORTS.iter().skip(i + 1) {
                let overlap = a.port == b.port
                    && ((a.proto == b.proto)
                        || (a.proto == Proto::TcpUdp && b.proto != Proto::TcpUdp)
                        || (b.proto == Proto::TcpUdp && a.proto != Proto::TcpUdp));
                assert!(!overlap, "duplicate risk entry {} / {}", a.key, b.key);
            }
            assert!(a.shield, "{} should be shielded", a.key);
            assert!(!a.threat_en.is_empty() && !a.source.is_empty());
        }
        assert_eq!(lookup(445, "TCP").map(|p| p.key), Some("smb"));
        assert!(lookup(445, "UDP").is_none());
        assert_eq!(lookup(3389, "TCP").map(|p| p.key), Some("rdp"));
        assert_eq!(lookup(3389, "UDP").map(|p| p.key), Some("rdp"));
        assert_eq!(lookup(137, "UDP").map(|p| p.key), Some("netbios-name"));
        assert!(by_key("nope").is_none());
        let tcp = shield_port_list("TCP");
        let udp = shield_port_list("UDP");
        for p in ["445", "139", "135", "3389", "23", "5985"] {
            assert!(tcp.split(',').any(|x| x == p), "TCP list misses {p}");
        }
        for p in ["137", "138", "1434", "1900", "5353", "3389"] {
            assert!(udp.split(',').any(|x| x == p), "UDP list misses {p}");
        }
        assert!(is_shield_rule(RULE_PUBLIC_TCP));
        assert!(!is_shield_rule("Some other rule"));
        assert_eq!(rule_names(false)[0], RULE_PUBLIC_TCP);
        assert_eq!(rule_names(true)[1], RULE_ALL_UDP);
    }

    #[test]
    fn malware_ports_are_known() {
        assert_eq!(malware(4444).map(|m| m.severity), Some(Severity::High));
        assert_eq!(malware(6667).map(|m| m.severity), Some(Severity::Medium));
        assert!(malware(80).is_none());
    }
}
