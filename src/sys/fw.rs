//! Windows Firewall through the `INetFwPolicy2` COM interface.
//!
//! Rules are identified by their COM object, not by display name: Windows ships pairs of built-in
//! rules that share the same (localised) name but differ by profile (e.g. one Domain-only twin
//! and one Private+Public twin for the same echo-request rule). Mutating through the enumerated
//! object and journaling a selector + the new state lets undo find exactly the rule that was
//! changed.
use anyhow::{anyhow, bail, Result};
use windows::core::{Interface, BSTR, GUID};
use windows::Win32::Foundation::VARIANT_BOOL;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK, NET_FW_PROFILE2_ALL,
    NET_FW_PROFILE_TYPE2, NET_FW_RULE_DIR_IN,
};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::VARIANT;

// CLSID_NetFwPolicy2
const CLSID_POLICY2: GUID = GUID::from_u128(0xE2B3C97F_6AE1_41AC_817A_F6F92166D7DD);
// CLSID_NetFwRule (the rule object passed to INetFwRules::Add)
const CLSID_RULE: GUID = GUID::from_u128(0x2C5BC43E_3369_4C33_AB0C_BE9469677AF4);

/// Profile bit values as used in `Profiles`.
pub const PROFILE_DOMAIN: i32 = 1;
pub const PROFILE_PRIVATE: i32 = 2;
pub const PROFILE_PUBLIC: i32 = 4;
/// `INetFwRule::Profiles` uses this sentinel for "all profiles".
pub const ALL_PROFILES: i32 = 0x7FFF_FFFF;

pub struct Fw {
    policy: INetFwPolicy2,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FwRule {
    pub name: String,
    pub group: String,
    pub description: String,
    pub app: String,
    pub service: String,
    /// 6 TCP, 17 UDP, 1 ICMP, 4 ICMPv6, 256 any
    pub protocol: i32,
    pub local_ports: String,
    pub remote_ports: String,
    pub local_addresses: String,
    pub remote_addresses: String,
    pub inbound: bool,
    pub enabled: bool,
    pub allow: bool,
    pub profiles: i32,
    pub edge_traversal: bool,
}

impl FwRule {
    pub fn applies_to(&self, profile: i32) -> bool {
        self.profiles & profile != 0
    }

    pub fn profiles_text(&self) -> String {
        let mut v = vec![];
        if self.applies_to(PROFILE_DOMAIN) {
            v.push("Domain");
        }
        if self.applies_to(PROFILE_PRIVATE) {
            v.push("Private");
        }
        if self.applies_to(PROFILE_PUBLIC) {
            v.push("Public");
        }
        if v.is_empty() {
            return "None".into();
        }
        v.join(",")
    }

    /// Remote side is not restricted at all (`*`, `Any`, `0.0.0.0/0`, `::/0`).
    pub fn remote_is_any(&self) -> bool {
        let r = self.remote_addresses.trim();
        r.is_empty() || r == "*" || r.eq_ignore_ascii_case("Any")
    }

    /// Remote side is limited to the local subnet(s).
    pub fn remote_is_local_subnet_only(&self) -> bool {
        let r = self.remote_addresses.trim();
        !r.is_empty()
            && r.split(',').all(|p| {
                p.trim().eq_ignore_ascii_case("LocalSubnet")
                    || p.trim().eq_ignore_ascii_case("LocalSubnet4")
                    || p.trim().eq_ignore_ascii_case("LocalSubnet6")
            })
    }

    /// Number of TCP/UDP ports the rule opens (rough; `*` counts as all).
    pub fn port_count(&self) -> usize {
        let p = self.local_ports.trim();
        if self.protocol != 6 && self.protocol != 17 {
            return 0;
        }
        if p.is_empty()
            || p == "*"
            || p.eq_ignore_ascii_case("Any")
            || p.eq_ignore_ascii_case("RPC")
            || p.eq_ignore_ascii_case("RPC-EPMap")
            || p.eq_ignore_ascii_case("IPHTTPS")
        {
            return 65536;
        }
        p.split(',')
            .map(|part| match part.trim().split_once('-') {
                Some((a, b)) => {
                    b.parse::<usize>()
                        .unwrap_or(1)
                        .saturating_sub(a.parse::<usize>().unwrap_or(1))
                        + 1
                }
                None => 1,
            })
            .sum()
    }
}

/// Identity of a rule that survives a profile / enabled change: display name, description,
/// application, protocol, local ports and direction.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RuleSelector {
    pub name: String,
    pub description: String,
    pub app: String,
    pub protocol: i32,
    pub local_ports: String,
    pub inbound: bool,
}

impl RuleSelector {
    pub fn of(r: &FwRule) -> RuleSelector {
        RuleSelector {
            name: r.name.clone(),
            description: r.description.clone(),
            app: r.app.clone(),
            protocol: r.protocol,
            local_ports: r.local_ports.clone(),
            inbound: r.inbound,
        }
    }
    pub fn matches(&self, r: &FwRule) -> bool {
        r.name == self.name
            && r.description == self.description
            && r.app == self.app
            && r.protocol == self.protocol
            && r.local_ports == self.local_ports
            && r.inbound == self.inbound
    }
}

/// The mutable state of a rule that NetSafe changes.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RuleState {
    pub name: String,
    pub enabled: bool,
    pub profiles: i32,
    pub remote_addresses: String,
}

/// One journaled firewall change: which rule, what it was, what was set.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RuleChange {
    pub selector: RuleSelector,
    pub old: RuleState,
    #[serde(default)]
    pub new_enabled: Option<bool>,
    #[serde(default)]
    pub new_profiles: Option<i32>,
    #[serde(default)]
    pub new_remote: Option<String>,
}

fn bstr(b: BSTR) -> String {
    b.to_string()
}

fn profile(p: i32) -> NET_FW_PROFILE_TYPE2 {
    NET_FW_PROFILE_TYPE2(p)
}

fn read_rule(r: &INetFwRule) -> FwRule {
    // text property, bool property
    macro_rules! s {
        ($m:ident) => {
            unsafe { r.$m() }.map(bstr).unwrap_or_default()
        };
    }
    macro_rules! b {
        ($m:ident) => {
            unsafe { r.$m() }.map(|b| b.as_bool()).unwrap_or(false)
        };
    }
    FwRule {
        name: s!(Name),
        group: s!(Grouping),
        description: s!(Description),
        app: s!(ApplicationName),
        service: s!(ServiceName),
        protocol: unsafe { r.Protocol() }.unwrap_or(256),
        local_ports: s!(LocalPorts),
        remote_ports: s!(RemotePorts),
        local_addresses: s!(LocalAddresses),
        remote_addresses: s!(RemoteAddresses),
        inbound: unsafe { r.Direction() }
            .map(|d| d == NET_FW_RULE_DIR_IN)
            .unwrap_or(false),
        enabled: b!(Enabled),
        allow: unsafe { r.Action() }
            .map(|a| a == NET_FW_ACTION_ALLOW)
            .unwrap_or(false),
        profiles: unsafe { r.Profiles() }.unwrap_or(0),
        edge_traversal: b!(EdgeTraversal),
    }
}

fn rule_state(r: &INetFwRule) -> RuleState {
    RuleState {
        name: unsafe { r.Name() }.map(bstr).unwrap_or_default(),
        enabled: unsafe { r.Enabled() }.map(|b| b.as_bool()).unwrap_or(false),
        profiles: unsafe { r.Profiles() }.unwrap_or(0),
        remote_addresses: unsafe { r.RemoteAddresses() }.map(bstr).unwrap_or_default(),
    }
}

fn set_enabled_obj(r: &INetFwRule, on: bool) -> Result<()> {
    // Firewall COM treats only VARIANT_TRUE (-1) as true; 1 is stored as false.
    unsafe { r.SetEnabled(VARIANT_BOOL(if on { -1 } else { 0 })) }
        .map_err(|e| anyhow!("SetEnabled: {e}"))
}
fn set_profiles_obj(r: &INetFwRule, profiles: i32) -> Result<()> {
    unsafe { r.SetProfiles(profiles) }.map_err(|e| anyhow!("SetProfiles: {e}"))
}
fn set_remote_obj(r: &INetFwRule, addrs: &str) -> Result<()> {
    unsafe { r.SetRemoteAddresses(&BSTR::from(addrs)) }
        .map_err(|e| anyhow!("SetRemoteAddresses: {e}"))
}

impl Fw {
    /// COM must be initialised on the calling thread (the engine's workers do that).
    pub fn open() -> Result<Fw> {
        let policy: INetFwPolicy2 =
            unsafe { CoCreateInstance(&CLSID_POLICY2, None, CLSCTX_INPROC_SERVER) }
                .map_err(|e| anyhow!("firewall policy: {e}"))?;
        Ok(Fw { policy })
    }

    /// Bitmask of the profiles that are active on this machine right now.
    pub fn current_profiles(&self) -> Result<i32> {
        unsafe { self.policy.CurrentProfileTypes() }
            .map_err(|e| anyhow!("CurrentProfileTypes: {e}"))
    }

    pub fn firewall_enabled(&self, p: i32) -> Result<bool> {
        unsafe { self.policy.get_FirewallEnabled(profile(p)) }
            .map(|b| b.as_bool())
            .map_err(|e| anyhow!("FirewallEnabled: {e}"))
    }

    /// `true` = block by default (the safe default), `false` = allow inbound unless a rule blocks.
    pub fn default_inbound_blocked(&self, p: i32) -> Result<bool> {
        unsafe { self.policy.get_DefaultInboundAction(profile(p)) }
            .map(|a| a == NET_FW_ACTION_BLOCK)
            .map_err(|e| anyhow!("DefaultInboundAction: {e}"))
    }

    /// `true` = block outbound by default, `false` = allow outbound unless a rule blocks.
    pub fn default_outbound_blocked(&self, p: i32) -> Result<bool> {
        unsafe { self.policy.get_DefaultOutboundAction(profile(p)) }
            .map(|a| a == NET_FW_ACTION_BLOCK)
            .map_err(|e| anyhow!("DefaultOutboundAction: {e}"))
    }

    pub fn is_rule_group_enabled(&self, group: &str) -> Result<bool> {
        unsafe {
            self.policy
                .IsRuleGroupEnabled(NET_FW_PROFILE2_ALL.0, &BSTR::from(group))
        }
        .map(|b| b.as_bool())
        .map_err(|e| anyhow!("IsRuleGroupEnabled: {e}"))
    }

    /// Every rule with its COM object (all profiles, enabled or not).
    pub fn rules_obj(&self) -> Result<Vec<(FwRule, INetFwRule)>> {
        let rules = unsafe { self.policy.Rules() }.map_err(|e| anyhow!("Rules: {e}"))?;
        let en: IEnumVARIANT = unsafe { rules._NewEnum() }
            .map_err(|e| anyhow!("rule enumerator: {e}"))?
            .cast()
            .map_err(|e| anyhow!("IEnumVARIANT: {e}"))?;
        let mut out = Vec::new();
        loop {
            let mut item = [VARIANT::default()];
            let mut fetched = 0u32;
            if unsafe { en.Next(&mut item, &mut fetched) }.is_err() || fetched == 0 {
                break;
            }
            let rule = unsafe {
                let inner = &*item[0].Anonymous.Anonymous;
                let vt = inner.vt.0;
                let ptr = if vt == 13 || vt == 9 {
                    (*inner.Anonymous.punkVal).clone()
                } else {
                    None
                };
                ptr.and_then(|p| p.cast::<INetFwRule>().ok())
            };
            if let Some(r) = rule {
                out.push((read_rule(&r), r));
            }
        }
        Ok(out)
    }

    /// Every rule (without the COM objects).
    pub fn rules(&self) -> Result<Vec<FwRule>> {
        Ok(self.rules_obj()?.into_iter().map(|(r, _)| r).collect())
    }

    /// Rule objects whose selector matches (used by undo).
    pub fn find_objects(&self, sel: &RuleSelector) -> Result<Vec<(FwRule, INetFwRule)>> {
        Ok(self
            .rules_obj()?
            .into_iter()
            .filter(|(r, _)| sel.matches(r))
            .collect())
    }

    /// All rules (enabled or not) with exactly this display name.
    pub fn find_named(&self, name: &str) -> Result<Vec<FwRule>> {
        Ok(self
            .rules()?
            .into_iter()
            .filter(|r| r.name == name)
            .collect())
    }

    /// Creates an inbound block rule if it does not exist yet. Returns `true` when the rule was
    /// added, `false` when an identical rule already exists. A rule with the same name but
    /// different settings is never overwritten: that returns an error instead.
    pub fn ensure_block_rule(
        &self,
        name: &str,
        description: &str,
        group: &str,
        protocol: i32,
        local_ports: &str,
        profiles: i32,
    ) -> Result<bool> {
        let exists = |r: &FwRule| -> bool {
            r.name == name
                && r.group == group
                && r.protocol == protocol
                && r.local_ports == local_ports
                && r.profiles == profiles
                && r.inbound
                && r.enabled
                && !r.allow
                && r.app.is_empty()
                && r.service.is_empty()
                && r.remote_is_any()
        };
        let existing = self.find_named(name)?;
        if !existing.is_empty() {
            if existing.iter().all(exists) {
                return Ok(false);
            }
            let r = &existing[0];
            bail!(
                "firewall rule {:?} already exists with different settings (group={:?}, proto={}, ports={:?}, profiles={}, enabled={}, allow={}); remove or rename it first",
                name, r.group, r.protocol, r.local_ports, r.profiles, r.enabled, r.allow
            );
        }
        let rule: INetFwRule = unsafe { CoCreateInstance(&CLSID_RULE, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| anyhow!("create firewall rule object: {e}"))?;
        unsafe {
            rule.SetName(&BSTR::from(name))?;
            rule.SetDescription(&BSTR::from(description))?;
            rule.SetGrouping(&BSTR::from(group))?;
            rule.SetDirection(NET_FW_RULE_DIR_IN)?;
            rule.SetAction(NET_FW_ACTION_BLOCK)?;
            rule.SetEnabled(VARIANT_BOOL(-1))?;
            rule.SetProfiles(profiles)?;
            rule.SetProtocol(protocol)?;
            rule.SetLocalPorts(&BSTR::from(local_ports))?;
            rule.SetRemoteAddresses(&BSTR::from("*"))?;
        }
        let rules = unsafe { self.policy.Rules() }.map_err(|e| anyhow!("Rules: {e}"))?;
        unsafe { rules.Add(&rule) }.map_err(|e| anyhow!("add firewall rule {name:?}: {e}"))?;
        let after = self.find_named(name)?;
        if after.len() != 1 || !exists(&after[0]) {
            bail!(
                "firewall rule {name:?}: read-back after Add does not match ({:?})",
                after.first().map(|r| (
                    r.group.clone(),
                    r.protocol,
                    r.local_ports.clone(),
                    r.profiles,
                    r.enabled,
                    r.allow
                ))
            );
        }
        Ok(true)
    }

    /// Removes every rule with this display name. Returns how many rules were removed (`0` when
    /// none existed, which makes undo idempotent).
    pub fn remove_rule_named(&self, name: &str) -> Result<usize> {
        let existing = self.find_named(name)?;
        if existing.is_empty() {
            return Ok(0);
        }
        let n = existing.len();
        let rules = unsafe { self.policy.Rules() }.map_err(|e| anyhow!("Rules: {e}"))?;
        // Remove takes the rule name; repeat in case explorer duplicated same-named rules.
        for _ in 0..n + 2 {
            if self.find_named(name)?.is_empty() {
                break;
            }
            unsafe { rules.Remove(&BSTR::from(name)) }
                .map_err(|e| anyhow!("remove firewall rule {name:?}: {e}"))?;
        }
        let left = self.find_named(name)?.len();
        if left != 0 {
            bail!("firewall rule {name:?}: {left} rule(s) still present after Remove");
        }
        Ok(n)
    }

    pub fn set_profile_enabled(&self, p: i32, on: bool) -> Result<()> {
        unsafe {
            self.policy
                .put_FirewallEnabled(profile(p), VARIANT_BOOL(on as i16))
        }
        .map_err(|e| anyhow!("put_FirewallEnabled: {e}"))
    }

    pub fn set_default_inbound_block(&self, p: i32, block: bool) -> Result<()> {
        let action = if block {
            NET_FW_ACTION_BLOCK
        } else {
            NET_FW_ACTION_ALLOW
        };
        unsafe { self.policy.put_DefaultInboundAction(profile(p), action) }
            .map_err(|e| anyhow!("put_DefaultInboundAction: {e}"))
    }

    /// Restores a journaled change: finds the rule by selector (preferring the one whose current
    /// state equals what the fix set) and puts the old enabled / profiles / remote back.
    pub fn restore_change(&self, ch: &RuleChange) -> Result<String> {
        let cands = self.find_objects(&ch.selector)?;
        if cands.is_empty() {
            return Err(anyhow!("rule {:?} not found", ch.selector.name));
        }
        let want_new = |r: &FwRule| -> bool {
            ch.new_enabled.map(|e| r.enabled == e).unwrap_or(true)
                && ch.new_profiles.map(|p| r.profiles == p).unwrap_or(true)
                && ch
                    .new_remote
                    .as_ref()
                    .map(|s| &r.remote_addresses == s)
                    .unwrap_or(true)
        };
        let chosen = cands.iter().find(|(r, _)| want_new(r)).or_else(|| {
            if cands.len() == 1 {
                Some(&cands[0])
            } else {
                None
            }
        });
        let Some((_, obj)) = chosen else {
            return Err(anyhow!("rule {:?}: {} candidates with the same identity and none matches the state the fix left behind", ch.selector.name, cands.len()));
        };
        set_enabled_obj(obj, ch.old.enabled)?;
        set_profiles_obj(obj, ch.old.profiles)?;
        set_remote_obj(obj, &ch.old.remote_addresses)?;
        let after = rule_state(obj);
        if after != ch.old {
            return Err(anyhow!(
                "rule {:?}: read-back differs after restore",
                ch.old.name
            ));
        }
        Ok(format!(
            "firewall rule restored: {} [enabled={}, profiles={}, remote={:?}]",
            ch.old.name, ch.old.enabled, ch.old.profiles, ch.old.remote_addresses
        ))
    }
}

/// Applies new values to one enumerated rule object and returns the journal entry, or `None` when
/// the rule already has the wanted state.
pub fn change_rule(
    r: &FwRule,
    obj: &INetFwRule,
    enabled: Option<bool>,
    profiles: Option<i32>,
    remote: Option<&str>,
) -> Result<Option<RuleChange>> {
    let old = rule_state(obj);
    let mut want = old.clone();
    if let Some(e) = enabled {
        want.enabled = e;
    }
    if let Some(p) = profiles {
        want.profiles = p;
    }
    if let Some(rm) = remote {
        want.remote_addresses = rm.to_string();
    }
    if want == old {
        return Ok(None);
    }
    if let Some(e) = enabled {
        set_enabled_obj(obj, e)?;
    }
    if let Some(p) = profiles {
        set_profiles_obj(obj, p)?;
    }
    if let Some(rm) = remote {
        set_remote_obj(obj, rm)?;
    }
    let after = rule_state(obj);
    if after != want {
        return Err(anyhow!("rule {:?}: read-back differs after change", r.name));
    }
    let new_enabled = if want.enabled != old.enabled {
        Some(want.enabled)
    } else {
        None
    };
    let new_profiles = if want.profiles != old.profiles {
        Some(want.profiles)
    } else {
        None
    };
    let new_remote = if want.remote_addresses != old.remote_addresses {
        Some(want.remote_addresses.clone())
    } else {
        None
    };
    Ok(Some(RuleChange {
        selector: RuleSelector::of(r),
        old,
        new_enabled,
        new_profiles,
        new_remote,
    }))
}

/// Human readable description of an intended change (for dry-run logs).
pub fn describe_change(
    r: &FwRule,
    enabled: Option<bool>,
    profiles: Option<i32>,
    remote: Option<&str>,
) -> String {
    let mut parts = Vec::new();
    if let Some(e) = enabled {
        if e != r.enabled {
            parts.push(format!("enabled {}→{e}", r.enabled));
        }
    }
    if let Some(p) = profiles {
        if p != r.profiles {
            parts.push(format!("profiles {}→{p}", r.profiles));
        }
    }
    if let Some(rm) = remote {
        if rm != r.remote_addresses {
            parts.push(format!("remote {:?}→{rm:?}", r.remote_addresses));
        }
    }
    format!(
        "firewall rule {:?}: {}",
        r.name,
        if parts.is_empty() {
            "no change".to_string()
        } else {
            parts.join(", ")
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(ports: &str, proto: i32, remote: &str) -> FwRule {
        FwRule {
            name: String::new(),
            group: String::new(),
            description: String::new(),
            app: String::new(),
            service: String::new(),
            protocol: proto,
            local_ports: ports.into(),
            remote_ports: String::new(),
            local_addresses: String::new(),
            remote_addresses: remote.into(),
            inbound: true,
            enabled: true,
            allow: true,
            // Domain + Private only (1 | 2)
            profiles: 3,
            edge_traversal: false,
        }
    }

    #[test]
    fn reads_the_firewall() {
        crate::sys::com::init_thread();
        let fw = Fw::open().expect("policy");
        let cur = fw.current_profiles().expect("current profiles");
        assert!(cur != 0);
        assert!(fw.firewall_enabled(PROFILE_PUBLIC).expect("public enabled"));
        assert!(fw
            .default_inbound_blocked(PROFILE_PUBLIC)
            .expect("default inbound"));
        let objs = fw.rules_obj().expect("rules");
        assert!(objs.len() > 100, "{} rules", objs.len());
        assert!(objs.iter().any(|(r, _)| r.inbound && r.enabled && r.allow));
        assert!(objs.iter().all(|(r, _)| !r.name.is_empty()));
    }

    #[test]
    fn rule_helpers() {
        assert_eq!(mk("*", 6, "*").port_count(), 65536);
        assert_eq!(mk("139,445", 6, "*").port_count(), 2);
        assert_eq!(mk("5000-5100", 17, "*").port_count(), 101);
        assert!(mk("", 256, "*").remote_is_any());
        assert!(!mk("", 6, "10.3.2.0/24").remote_is_any());
        assert!(mk("", 6, "LocalSubnet").remote_is_local_subnet_only());
        assert!(mk("", 6, "").applies_to(PROFILE_PRIVATE));
        assert!(!mk("", 6, "").applies_to(PROFILE_PUBLIC));
        assert_eq!(mk("", 6, "").profiles_text(), "Domain,Private");
        let mut pubrule = mk("", 6, "");
        pubrule.profiles = PROFILE_PRIVATE | PROFILE_PUBLIC;
        assert!(pubrule.applies_to(PROFILE_PUBLIC));
        assert_eq!(pubrule.profiles_text(), "Private,Public");
        let sel = RuleSelector::of(&pubrule);
        assert!(sel.matches(&pubrule));
        let mut other = pubrule.clone();
        other.local_ports = "80".into();
        assert!(!sel.matches(&other));
    }
}
