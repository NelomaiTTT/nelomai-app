//! A device-owned, boot-scoped PF filter. The running tunnel owns routes and
//! utuns separately. All writes are confined to our filter anchor/reference.
mod native;
#[cfg(test)]
mod tests;

use self::native::{interface_index, Native, Reference};
use crate::member_network::{journal::ScopedJournal, macos::MacSplitBypasses, policy::LanBypass};
use defguard_wireguard_rs::peer::Peer;
use ipnet::IpNet;
use nelomai_client_tunnel::{
    redundancy::SessionScope, DesktopTunnelOptions, Ipv4RoutePlan, KillSwitchState,
};
use nelomai_contracts::{RuntimeSlot, PANEL_BACKUP_ADDRESS};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fmt::Write,
    fs::{self, File},
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::DirBuilderExt,
    path::Path,
};

const ANCHOR: &str = "com.apple/000.nelomai-killswitch";
const MAX_BYPASSES: usize = 32_768;
const MAX_LAN_BYPASSES: usize = 512;
const MAX_PEERS: usize = 64;
const JOURNAL: &str = "macos-pf.json";

#[derive(Debug, thiserror::Error)]
#[error("macos_pf_states_unconfirmed")]
pub(crate) struct UnconfirmedPfStates;

pub(crate) struct Guard {
    file: ScopedJournal<Record>,
    boot: String,
    broker_uid: u32,
}

#[derive(Clone, Copy)]
enum ProjectionChange<'a> {
    Arm,
    Apply,
    Replace(&'a Projection),
    RetireLinks {
        previous: &'a Projection,
        keep_active: bool,
    },
}

impl Guard {
    pub(crate) fn open(root: &Path, boot: &str, broker_uid: u32) -> io::Result<Self> {
        if broker_uid == 0 || !valid_boot(boot) {
            return Err(invalid());
        }
        nelomai_contracts::dispatcher::trusted(root, 0)?;
        let directory = root.join("killswitch");
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => File::open(root)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
        let scope = SessionScope {
            runtime: RuntimeSlot::Latest,
            runtime_generation: 1,
            session_id: "00000000-0000-4000-8000-000000000012".into(),
            connection_generation: 1,
        };
        Ok(Self {
            file: ScopedJournal::open_named(&directory, scope, 0, JOURNAL)?,
            boot: boot.into(),
            broker_uid,
        })
    }

    pub(crate) fn has_claim(&self) -> io::Result<bool> {
        let Some(record) = self.read()? else {
            return Ok(false);
        };
        if record.has_rules_or_reference() {
            return Ok(true);
        }
        // An interrupted write-ahead intent alone did not establish protection.
        let actual = Native::new().inspect_anchor()?;
        record.match_projection(&actual)?;
        Ok(!actual.is_empty())
    }

    pub(crate) fn blocks_forward_nat(&self) -> io::Result<bool> {
        self.blocks_forward_nat_with(|| Native::new().inspect_anchor())
    }

    fn blocks_forward_nat_with(
        &self,
        inspect_anchor: impl FnOnce() -> io::Result<Vec<String>>,
    ) -> io::Result<bool> {
        if self
            .read()?
            .is_some_and(|record| record.has_rules_or_reference())
        {
            return Ok(true);
        }
        // A missing journal does not prove that the private PF anchor is empty.
        Ok(!inspect_anchor()?.is_empty())
    }

    pub(crate) fn status(&mut self) -> io::Result<KillSwitchState> {
        let native = Native::new();
        self.status_with(
            || native.inspect_anchor(),
            |links| native.check_link_incarnations(links),
            || native.verify_environment(),
            |reference| native.verify_enabled_reference(reference),
            Self::retain_blocked,
        )
    }

    fn status_with(
        &mut self,
        inspect_anchor: impl Fn() -> io::Result<Vec<String>>,
        check_link_incarnations: impl FnOnce(&[Link]) -> io::Result<bool>,
        verify_environment: impl FnOnce() -> io::Result<bool>,
        verify_enabled_reference: impl FnOnce(&RefOwnership) -> io::Result<()>,
        retire_blocked: impl FnOnce(&mut Self) -> io::Result<()>,
    ) -> io::Result<KillSwitchState> {
        let actual = inspect_anchor()?;
        let Some(record) = self.read()? else {
            return if actual.is_empty() {
                Ok(KillSwitchState::Off)
            } else {
                Err(conflict())
            };
        };
        let projection = record.match_projection(&actual)?;
        let Some(projection) = projection else {
            return Ok(KillSwitchState::Off);
        };
        let has_live_link = check_link_incarnations(&projection.links)?;
        let retired;
        let (record, projection) = if !has_live_link && projection.needs_blocked_retirement() {
            retire_blocked(self)?;
            retired = self.read()?.ok_or_else(conflict)?;
            if retired.pending.is_some()
                || retired.current.rules.is_empty()
                || retired.current.needs_blocked_retirement()
            {
                return Err(conflict());
            }
            (&retired, &retired.current)
        } else {
            (&record, projection)
        };
        native::verify_enforcement_with(
            &projection.rules,
            verify_environment,
            inspect_anchor,
            || verify_enabled_reference(&record.reference),
        )?;
        Ok(KillSwitchState::Enforced)
    }

    pub(crate) fn apply(&mut self, policy: &PeerPolicy, links: &[(&str, u32)]) -> io::Result<()> {
        self.apply_projection(policy, links, ProjectionChange::Apply)
    }

    pub(crate) fn arm(&mut self, policy: &PeerPolicy, links: &[(&str, u32)]) -> io::Result<()> {
        self.apply_projection(policy, links, ProjectionChange::Arm)
    }

    pub(crate) fn replace_live_split(
        &mut self,
        policy: &PeerPolicy,
        link: (&str, u32),
    ) -> io::Result<()> {
        let native = Native::new();
        let record = self.read()?.ok_or_else(conflict)?;
        let actual = native.inspect_anchor()?;
        let previous = record.match_projection(&actual)?.ok_or_else(conflict)?;
        // A live split change may replace a confirmed projection. It cannot
        // recreate a lost PF reference or adopt an unrelated anchor.
        self.apply_projection(policy, &[link], ProjectionChange::Replace(previous))
    }

    pub(crate) fn retain_blocked(&mut self) -> io::Result<()> {
        self.retire_permissions(|_| false, None, false).map(drop)
    }

    pub(crate) fn revalidate_active_lan(&mut self) -> io::Result<()> {
        use crate::member_network::macos::{check_assigned_lan_routes, NativeMacCommands};

        self.revalidate_active_lan_with(
            || Native::new().inspect_anchor(),
            |lan| check_assigned_lan_routes(&mut NativeMacCommands, lan),
            |guard, policy, previous| {
                let links: Vec<_> = previous
                    .links
                    .iter()
                    .map(|link| (link.name.as_str(), link.index))
                    .collect();
                guard.apply_projection(policy, &links, ProjectionChange::Replace(previous))
            },
        )
    }

    fn revalidate_active_lan_with(
        &mut self,
        inspect_anchor: impl FnOnce() -> io::Result<Vec<String>>,
        read_lan_routes: impl FnOnce(&[LanBypass]) -> (Vec<LanBypass>, Vec<LanBypass>),
        replace: impl FnOnce(&mut Self, &PeerPolicy, &Projection) -> io::Result<()>,
    ) -> io::Result<()> {
        let Some(record) = self.read()? else {
            return Ok(());
        };
        let previous = if let Some(pending) = &record.pending {
            let Some(current_policy) = record.current.active_lan_policy() else {
                return Ok(());
            };
            let Some(pending_policy) = pending.active_lan_policy() else {
                return Ok(());
            };
            // Only recover an interrupted LAN readback. A different scope
            // belongs to the live split or retirement operation that began it.
            if record.current.links != pending.links
                || current_policy.peers != pending_policy.peers
                || current_policy.bypass != pending_policy.bypass
                || current_policy.requested_lan() != pending_policy.requested_lan()
            {
                return Ok(());
            }
            let actual = inspect_anchor()?;
            let Some(previous) = record.match_projection(&actual)? else {
                return Ok(());
            };
            previous
        } else {
            &record.current
        };
        let Some(policy) = previous.active_lan_policy() else {
            return Ok(());
        };
        let (verified, conflicts) = read_lan_routes(policy.requested_lan());
        let mut updated = policy.clone();
        updated.replace_lan_proof(verified, conflicts);
        if record.pending.is_some() || updated != *policy {
            replace(self, &updated, previous)?;
        }
        Ok(())
    }

    pub(crate) fn retire_member(
        &mut self,
        interface: Option<u32>,
        peer: Option<SocketAddr>,
    ) -> io::Result<bool> {
        self.retire_permissions(|link| Some(link.index) != interface, peer, true)
    }

    pub(crate) fn confirm_enforcement(&mut self) -> io::Result<()> {
        match self.status()? {
            KillSwitchState::Enforced => Ok(()),
            KillSwitchState::Off => Err(conflict()),
        }
    }

    fn retire_permissions(
        &mut self,
        keep_link: impl Fn(&Link) -> bool,
        peer: Option<SocketAddr>,
        keep_active: bool,
    ) -> io::Result<bool> {
        let native = Native::new();
        let actual = native.inspect_anchor()?;
        let Some(record) = self.read()? else {
            return if actual.is_empty() {
                Ok(false)
            } else {
                Err(conflict())
            };
        };
        let Some(previous) = record.match_projection(&actual)? else {
            return if keep_active && self.has_claim()? {
                Err(conflict())
            } else {
                Ok(false)
            };
        };
        if keep_active {
            native.verify_enforcement(&record.reference, &previous.rules)?;
        }
        let links = previous
            .links
            .iter()
            .filter(|link| keep_link(link))
            .map(|link| (link.name.as_str(), link.index))
            .collect::<Vec<_>>();
        let mut policy = previous.recovery_policy()?;
        if links.is_empty()
            || previous
                .rules
                .iter()
                .any(|rule| rule.contains(" route-to "))
        {
            // PF's interface network test can survive a gateway change within
            // the same prefix. Retained enforcement never grants this bypass.
            policy.clear_lan();
        }
        if let Some(peer) = peer {
            policy.peers.retain(|entry| *entry != peer);
        }
        if links.len() == previous.links.len() && previous.policy.as_ref() == Some(&policy) {
            return Ok(true);
        }
        self.apply_projection(
            &policy,
            &links,
            ProjectionChange::RetireLinks {
                previous,
                keep_active,
            },
        )?;
        Ok(true)
    }

    fn apply_projection(
        &mut self,
        policy: &PeerPolicy,
        links: &[(&str, u32)],
        change: ProjectionChange<'_>,
    ) -> io::Result<()> {
        let mut policy = policy.clone();
        if links.is_empty() {
            policy.clear_lan();
        }
        policy.validate()?;
        let native = Native::new();
        let actual = native.inspect_anchor()?;
        let mut record = match self.read()? {
            Some(record) => record,
            None if actual.is_empty()
                && matches!(change, ProjectionChange::Arm | ProjectionChange::Apply) =>
            {
                Record::new(&self.boot)?
            }
            None => return Err(conflict()),
        };
        let previous = record
            .match_projection(&actual)?
            .cloned()
            .unwrap_or_default();
        if let ProjectionChange::Replace(expected)
        | ProjectionChange::RetireLinks {
            previous: expected, ..
        } = change
        {
            if &previous != expected {
                return Err(conflict());
            }
        }
        let sharing = match change {
            ProjectionChange::Arm => native.verify_compatible_environment()?,
            ProjectionChange::Apply => native.verify_environment()?,
            ProjectionChange::Replace(_) => {
                native.verify_enforcement(&record.reference, &previous.rules)?;
                covers_sharing(&previous.rules)
            }
            ProjectionChange::RetireLinks { .. } => covers_sharing(&previous.rules),
        };
        let retiring_links = matches!(change, ProjectionChange::RetireLinks { .. });
        if !retiring_links {
            let (verified, conflicts) = crate::member_network::macos::check_assigned_lan_routes(
                &mut crate::member_network::macos::NativeMacCommands,
                policy.requested_lan(),
            );
            policy.replace_lan_proof(verified, conflicts);
            policy.validate()?;
        }
        let links = native.links(links)?;
        if let ProjectionChange::Replace(expected) = change {
            if links != expected.links {
                return Err(conflict());
            }
        }
        let mut body = render(&policy, &links, self.broker_uid, &record.label);
        if sharing {
            body.insert_str(0, &sharing_guard(&policy));
        }
        let expected = native.dry_run(&body)?;
        if expected.is_empty() || !owned_rules(&expected, &record.label) {
            return Err(invalid());
        }
        // Stop may shrink a proven owned anchor even when the surrounding
        // environment would refuse a fresh Arm. The new rules must be an
        // ordered subset of the rules read back from that anchor.
        if retiring_links && !rule_subset(&expected, &actual) {
            return Err(conflict());
        }
        let next = Projection {
            rules: expected,
            links,
            policy: Some(policy),
        };
        if matches!(change, ProjectionChange::Arm) {
            // Admitted PF rules cannot create new bypass states. Clear old
            // ones before journaling the projection so an interrupted clear
            // can be retried without an incomplete protection claim.
            if native.inspect_anchor()? != actual {
                return Err(conflict());
            }
            native.check_links(&next.links)?;
            if !sharing {
                native.retire_non_loopback_states()?;
            }
        }
        if actual != next.rules {
            record.current = previous.clone();
            record.pending = Some(next.clone());
            self.file.save_state(&record)?;
            if native.inspect_anchor()? != record.current.rules {
                return Err(conflict());
            }
            native.check_links(&next.links)?;
            native.load_rules(&body)?;
            if native.inspect_anchor()? != next.rules {
                return Err(conflict());
            }
        }
        // The system can recreate floating states until our inbound rules
        // are live. Only an explicit Arm may retire existing states.
        if sharing && matches!(change, ProjectionChange::Arm) {
            native.retire_non_loopback_states()?;
        }
        if record.current != next || record.pending.is_some() {
            record.current = next;
            record.pending = None;
            self.file.save_state(&record)?;
        }
        if let ProjectionChange::RetireLinks { keep_active, .. } = change {
            if keep_active {
                native.verify_enforcement(&record.reference, &record.current.rules)?;
            }
            return Ok(());
        }

        let reference = match native.resolve_reference(&record.reference)? {
            Some(reference) => reference,
            None => match change {
                ProjectionChange::RetireLinks { .. } => {
                    unreachable!("retirement preserves the reference")
                }
                ProjectionChange::Replace(_) => return Err(conflict()),
                ProjectionChange::Arm | ProjectionChange::Apply => {
                    let pending = native.prepare_reference()?;
                    record.reference = RefOwnership::Acquiring(pending.clone());
                    self.file.save_state(&record)?;
                    let reference = native.acquire_reference(&pending)?;
                    record.reference = RefOwnership::Owned(reference.clone());
                    self.file.save_state(&record)?;
                    reference
                }
            },
        };
        native.check_links(&record.current.links)?;
        native.verify_enforcement(&RefOwnership::Owned(reference), &record.current.rules)
    }

    pub(crate) fn release(&mut self) -> io::Result<()> {
        let native = Native::new();
        let actual = native.inspect_anchor()?;
        let Some(mut record) = self.read()? else {
            return if actual.is_empty() {
                Ok(())
            } else {
                Err(conflict())
            };
        };
        if let Some(owned) = record.match_projection(&actual)?.cloned() {
            record.current = owned;
            record.pending = Some(Projection::default());
            self.file.save_state(&record)?;
            if native.inspect_anchor()? != record.current.rules {
                return Err(conflict());
            }
            native.load_rules("")?;
            if !native.inspect_anchor()?.is_empty() {
                return Err(conflict());
            }
        }
        if let Some(reference) = native.resolve_reference(&record.reference)? {
            native.release_reference(&reference)?;
        }
        if !native.inspect_anchor()?.is_empty() {
            return Err(conflict());
        }
        record.current = Projection::default();
        record.pending = None;
        record.reference = RefOwnership::None;
        self.file.save_state(&record)
    }

    pub(crate) fn refresh_blocked_split(
        &mut self,
        options: &DesktopTunnelOptions,
    ) -> io::Result<KillSwitchState> {
        if self.status()? == KillSwitchState::Off {
            return Ok(KillSwitchState::Off);
        }
        let record = self.read()?.ok_or_else(conflict)?;
        let actual = Native::new().inspect_anchor()?;
        let previous = record.match_projection(&actual)?.ok_or_else(conflict)?;
        for link in &previous.links {
            if interface_index(&link.name)? != 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
        let mut policy = previous.recovery_policy()?;
        policy.bypass = explicit_bypasses(options)?;
        policy.clear_lan();
        self.apply_projection(&policy, &[], ProjectionChange::Replace(previous))?;
        Ok(KillSwitchState::Enforced)
    }

    fn read(&self) -> io::Result<Option<Record>> {
        let Some(record) = self.file.load()? else {
            return Ok(None);
        };
        if !record.valid() {
            return Err(invalid());
        }
        Ok((record.boot.eq_ignore_ascii_case(&self.boot) && record.has_claim()).then_some(record))
    }
}

fn explicit_bypasses(options: &DesktopTunnelOptions) -> io::Result<Vec<IpNet>> {
    let plan = Ipv4RoutePlan::from_options(options).map_err(|_| invalid())?;
    Ok(plan.excluded_networks.into_iter().map(IpNet::V4).collect())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefClaim {
    pid: i32,
    name: String,
    since: u64,
    previous: Vec<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RefOwnership {
    None,
    Acquiring(RefClaim),
    Owned(Reference),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    boot: String,
    label: String,
    current: Projection,
    pending: Option<Projection>,
    reference: RefOwnership,
}

impl Record {
    fn new(boot: &str) -> io::Result<Self> {
        let mut random = [0; 16];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let mut label = String::from("nlm_");
        for byte in random {
            write!(label, "{byte:02x}").expect("write string");
        }
        Ok(Self {
            boot: boot.into(),
            label,
            current: Projection::default(),
            pending: None,
            reference: RefOwnership::None,
        })
    }

    fn valid(&self) -> bool {
        valid_boot(&self.boot)
            && self.label.len() == 36
            && self.label.starts_with("nlm_")
            && self.label[4..].bytes().all(|b| b.is_ascii_hexdigit())
            && self.current.valid(&self.label)
            && self
                .pending
                .as_ref()
                .is_none_or(|next| next.valid(&self.label))
            && match &self.reference {
                RefOwnership::None => true,
                RefOwnership::Acquiring(claim) => {
                    claim.pid > 0
                        && valid_proc_name(&claim.name)
                        && claim.since > 0
                        && claim.previous.len() <= native::MAX_REFERENCES
                        && claim.previous.iter().all(|token| *token > 0)
                }
                RefOwnership::Owned(reference) => reference.valid(),
            }
    }

    fn has_claim(&self) -> bool {
        self.has_rules_or_reference() || self.pending.is_some()
    }

    fn has_rules_or_reference(&self) -> bool {
        !self.current.rules.is_empty() || !matches!(self.reference, RefOwnership::None)
    }

    fn match_projection(&self, actual: &[String]) -> io::Result<Option<&Projection>> {
        // Loss of an entire anchor can happen after external reload or after
        // a completed scoped removal whose acknowledgement was lost.
        if actual.is_empty() {
            return Ok(None);
        }
        if let Some(pending) = &self.pending {
            if actual == pending.rules {
                return Ok(Some(pending));
            }
        }
        if actual == self.current.rules {
            return Ok(Some(&self.current));
        }
        Err(conflict())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Projection {
    rules: Vec<String>,
    links: Vec<Link>,
    #[serde(default)]
    policy: Option<PeerPolicy>,
}

impl Projection {
    fn active_lan_policy(&self) -> Option<&PeerPolicy> {
        self.policy
            .as_ref()
            .filter(|policy| !self.links.is_empty() && !policy.requested_lan().is_empty())
    }

    fn valid(&self, label: &str) -> bool {
        owned_rules(&self.rules, label)
            && self.links.len() <= 2
            && self
                .policy
                .as_ref()
                .is_none_or(|policy| policy.validate().is_ok())
            && (!self.rules.is_empty() || self.links.is_empty())
            && self.links.iter().all(Link::valid)
    }

    fn recovery_policy(&self) -> io::Result<PeerPolicy> {
        if let Some(policy) = &self.policy {
            return Ok(policy.clone());
        }
        // Legacy automatic LAN discovery rejected host prefixes. Wider
        // passes need a fresh split policy to establish their provenance.
        let peers = self
            .rules
            .iter()
            .filter(|rule| rule.contains(" proto udp ") && rule.contains(" user "))
            .map(|rule| recovery_peer(rule).ok_or_else(conflict))
            .collect::<Result<Vec<_>, _>>()?;
        let explicit = self
            .rules
            .iter()
            .filter_map(|rule| recovery_explicit_host(rule))
            .collect();
        Ok(PeerPolicy::from_endpoints(peers, explicit))
    }

    fn needs_blocked_retirement(&self) -> bool {
        !self.links.is_empty()
            || self.policy.as_ref().is_none_or(|policy| {
                !policy.lan_bypasses.is_empty() || !policy.lan_route_conflicts.is_empty()
            })
    }
}

fn owned_rules(rules: &[String], label: &str) -> bool {
    rules.is_empty()
        || (rules.len() <= MAX_BYPASSES * 2 + MAX_LAN_BYPASSES * 4 + MAX_PEERS * 2 + 32
            && rules[..rules.len() - 1].iter().all(|rule| {
                rule.len() <= 512
                    && rule.is_ascii()
                    && (rule.starts_with("pass out quick ")
                        || rule == SHARING_BLOCK
                        || rule == IGMP_BLOCK
                        || (rule.starts_with("pass in quick on en0 inet ")
                            && rule.ends_with(" no state"))
                        || lan_classifier(rule, label)
                        || lan_conflict_rule(rule, label))
                    && !rule.contains(char::is_control)
            })
            && rules.last() == Some(&format!("block drop out quick all label \"{label}\"")))
}

fn lan_classifier(rule: &str, label: &str) -> bool {
    let fields = rule.split_whitespace().collect::<Vec<_>>();
    let ["pass", "out", "on", interface, family, "from", "any", "to", network, "no", "state", "tag", tag] =
        fields.as_slice()
    else {
        return false;
    };
    valid_lan_interface(interface)
        && matches!(*family, "inet" | "inet6")
        && *network == format!("({interface}:network)")
        && *tag == label
}

fn valid_lan_interface(interface: &str) -> bool {
    crate::forward_nat::valid_name(interface)
        && crate::member_network::macos::physical_interface(interface)
}

fn lan_conflict_rule(rule: &str, label: &str) -> bool {
    let fields = rule.split_whitespace().collect::<Vec<_>>();
    let ["block", "drop", "out", "quick", "on", interface, af, "from", "any", "to", destination, "label", quoted] =
        fields.as_slice()
    else {
        return false;
    };
    valid_lan_interface(interface)
        && *quoted == format!("\"{label}\"")
        && (destination
            .parse::<IpNet>()
            .map(|net| net.addr())
            .or_else(|_| destination.parse::<IpAddr>()))
        .is_ok_and(|addr| *af == family(addr))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PeerPolicy {
    peers: Vec<SocketAddr>,
    bypass: Vec<IpNet>,
    #[serde(default)]
    lan_bypasses: Vec<LanBypass>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lan_route_conflicts: Vec<LanBypass>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lan_requested: Vec<LanBypass>,
}

fn recovery_peer(rule: &str) -> Option<SocketAddr> {
    let fields = rule.split_whitespace().collect::<Vec<_>>();
    let ["pass", "out", "quick", ip_family, "proto", "udp", "from", "any", "to", address, "port", "=", port, "user", "=", "0", "no", "state"] =
        fields.as_slice()
    else {
        return None;
    };
    let address = address.parse().ok()?;
    (*ip_family == family(address)).then_some(SocketAddr::new(address, port.parse().ok()?))
}

fn recovery_explicit_host(rule: &str) -> Option<IpNet> {
    let address = rule
        .strip_prefix("pass out quick inet from any to ")?
        .strip_suffix(" no state")?
        .parse::<Ipv4Addr>()
        .ok()?;
    Some(IpNet::from(IpAddr::V4(address)))
}

impl PeerPolicy {
    pub(crate) fn from_route_options(
        options: &DesktopTunnelOptions,
        peers: &[Peer],
    ) -> io::Result<Self> {
        let peers = peers
            .iter()
            .map(|peer| peer.endpoint.ok_or_else(invalid))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::from_endpoints(peers, explicit_bypasses(options)?))
    }

    pub(crate) fn from_endpoints(mut peers: Vec<SocketAddr>, mut bypass: Vec<IpNet>) -> Self {
        peers.sort_unstable();
        peers.dedup();
        bypass.sort_unstable();
        bypass.dedup();
        Self {
            peers,
            bypass,
            lan_bypasses: Vec::new(),
            lan_route_conflicts: Vec::new(),
            lan_requested: Vec::new(),
        }
    }

    pub(crate) fn with_lan_bypasses(mut self, mut lan: Vec<LanBypass>) -> Self {
        lan.sort_unstable();
        lan.dedup();
        lan.truncate(MAX_LAN_BYPASSES);
        self.lan_bypasses = lan;
        self
    }

    pub(crate) fn set_bypasses(&mut self, mut bypasses: MacSplitBypasses) {
        self.bypass = bypasses.explicit;
        bypasses.lan.truncate(MAX_LAN_BYPASSES);
        self.lan_bypasses = bypasses.lan;
        self.lan_route_conflicts.clear();
        self.lan_requested.clear();
    }

    fn clear_lan(&mut self) {
        self.lan_bypasses.clear();
        self.lan_route_conflicts.clear();
        self.lan_requested.clear();
    }

    fn requested_lan(&self) -> &[LanBypass] {
        if self.lan_requested.is_empty() {
            &self.lan_bypasses
        } else {
            &self.lan_requested
        }
    }

    fn replace_lan_proof(&mut self, mut verified: Vec<LanBypass>, mut conflicts: Vec<LanBypass>) {
        if conflicts.len() > MAX_LAN_BYPASSES {
            // Drop affected permits atomically. Truncating the fence list
            // would leave matching gateway traffic in a surviving exception.
            verified.retain(|lan| {
                !conflicts.iter().any(|route| {
                    route.ifindex == lan.ifindex
                        && (lan.network.contains(&route.network)
                            || route.network.contains(&lan.network))
                })
            });
            conflicts.clear();
        }
        // A failed census closes the affected permissions, while a later
        // successful read can still prove the previously requested LAN.
        let requested = self.requested_lan();
        self.lan_requested = if requested == verified {
            Vec::new()
        } else {
            requested.to_vec()
        };
        self.lan_bypasses = verified;
        self.lan_route_conflicts = conflicts;
    }

    fn validate(&self) -> io::Result<()> {
        if self.peers.is_empty()
            || self.peers.len() > MAX_PEERS
            || self.bypass.len() > MAX_BYPASSES
            || self.lan_bypasses.len() > MAX_LAN_BYPASSES
            || self.lan_route_conflicts.len() > MAX_LAN_BYPASSES
            || self.lan_requested.len() > MAX_LAN_BYPASSES
            || self.bypass.iter().any(|net| *net != net.trunc())
            || self.requested_lan().iter().any(|lan| {
                !valid_lan_interface(&lan.interface)
                    || lan.ifindex == 0
                    || lan.network != lan.network.trunc()
                    || lan.network.prefix_len() == 0
                    || lan.network.prefix_len() == lan.network.max_prefix_len()
            })
            || self
                .lan_bypasses
                .iter()
                .any(|lan| !self.requested_lan().contains(lan))
            || self.lan_route_conflicts.iter().any(|route| {
                route.network != route.network.trunc()
                    || !self.lan_bypasses.iter().any(|lan| {
                        lan.interface == route.interface
                            && lan.ifindex == route.ifindex
                            && lan.network.contains(&route.network)
                    })
            })
            || self.peers.iter().any(|peer| {
                let ip = peer.ip();
                peer.port() == 0
                    || ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || match peer {
                        SocketAddr::V4(v4) => v4.ip().is_broadcast(),
                        SocketAddr::V6(v6) => {
                            v6.flowinfo() != 0
                                || v6.scope_id() != 0
                                || v6.ip().is_unicast_link_local()
                                || v6.ip().to_ipv4_mapped().is_some()
                        }
                    }
            })
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    name: String,
    index: u32,
    sources: Vec<IpAddr>,
}

impl Link {
    fn valid(&self) -> bool {
        numbered(&self.name, "utun")
            && self.index > 0
            && (1..=8).contains(&self.sources.len())
            && !self
                .sources
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_loopback() || ip.is_multicast())
    }
}

const SHARING_BLOCK: &str = "block drop in quick on en0 inet all";
const IGMP_BLOCK: &str = "block drop in quick inet proto igmp all";

fn covers_sharing(rules: &[String]) -> bool {
    rules
        .windows(2)
        .any(|pair| pair[0] == IGMP_BLOCK && pair[1] == SHARING_BLOCK)
}

// Apple's inbound keep-state rule would create floating return paths.
// Admit replies only for the existing policy, then fence its two stateful rules.
fn sharing_guard(policy: &PeerPolicy) -> String {
    let mut body = String::new();
    for peer in policy.peers.iter().filter(|peer| peer.is_ipv4()) {
        writeln!(
            body,
            "pass in quick on en0 inet proto udp from {} port {} to any no state",
            peer.ip(),
            peer.port()
        )
        .expect("write string");
    }
    writeln!(
        body,
        "pass in quick on en0 inet proto udp from any port 67 to any port 68 no state"
    )
    .expect("write string");
    writeln!(body,"pass in quick on en0 inet proto tcp from {PANEL_BACKUP_ADDRESS} port 443 to any flags any no state").expect("write string");
    for network in policy.bypass.iter().filter(|net| net.addr().is_ipv4()) {
        writeln!(
            body,
            "pass in quick on en0 inet from {network} to any no state"
        )
        .expect("write string");
    }
    for lan in policy
        .lan_bypasses
        .iter()
        .filter(|lan| lan.interface == "en0" && lan.network.addr().is_ipv4())
    {
        writeln!(
            body,
            "pass in quick on en0 inet from {} to any no state",
            lan.network
        )
        .expect("write string");
    }
    writeln!(body, "{IGMP_BLOCK}\n{SHARING_BLOCK}").expect("write string");
    body
}

fn render(policy: &PeerPolicy, links: &[Link], uid: u32, label: &str) -> String {
    let mut rules = String::new();
    let mut pass = |rule: std::fmt::Arguments<'_>| {
        writeln!(rules, "pass out quick {rule}").expect("write string");
    };
    pass(format_args!("on lo0 all no state"));
    for link in links {
        for source in &link.sources {
            let name = &link.name;
            let family = family(*source);
            // PF's interface matcher is name-based. Restrict its permit to
            // the assigned address of the proven tunnel incarnation. A PF
            // state can outlive that incarnation, so these permits are stateless.
            pass(format_args!(
                "on {name} {family} from {source} to any no state"
            ));
        }
    }
    pass(format_args!(
        "inet proto udp from any port 68 to 255.255.255.255 port 67 no state"
    ));
    pass(format_args!(
        "inet6 proto udp from any port 546 to ff02::1:2 port 547 no state"
    ));
    for kind in [133, 135, 136] {
        pass(format_args!(
            "inet6 proto icmp6 from any to {{ fe80::/10, ff02::/16 }} icmp6-type {kind} no state"
        ));
    }
    for peer in &policy.peers {
        let address = peer.ip();
        let family = family(address);
        let port = peer.port();
        pass(format_args!(
            "{family} proto udp from any to {address} port {port} user 0 no state"
        ));
    }
    pass(format_args!(
        "inet proto tcp from any to {PANEL_BACKUP_ADDRESS} port 443 user {uid} flags any no state"
    ));
    for net in &policy.bypass {
        let family = family(net.addr());
        pass(format_args!("{family} from any to {net} no state"));
    }
    let active = !links.is_empty();
    for route in policy.lan_route_conflicts.iter().filter(|_| active) {
        let interface = &route.interface;
        let network = route.network;
        let family = family(network.addr());
        writeln!(
            rules,
            "block drop out quick on {interface} {family} from any to {network} label \"{label}\""
        )
        .expect("write string");
    }
    let mut classified = BTreeSet::new();
    for lan in policy.lan_bypasses.iter().filter(|_| active) {
        let interface = &lan.interface;
        let network = lan.network;
        let family = family(network.addr());
        if classified.insert((interface, family)) {
            // The tag matches the current interface network. The following
            // pass also requires the proven prefix and keeps the FIB next hop.
            writeln!(rules,
                "pass out on {interface} {family} from any to ({interface}:network) no state tag {label}"
            ).expect("write string");
        }
        writeln!(
            rules,
            "pass out quick on {interface} {family} from any to {network} no state tagged {label}"
        )
        .expect("write string");
    }
    writeln!(rules, "block drop out quick all label \"{label}\"").expect("write string");
    rules
}

fn family(address: IpAddr) -> &'static str {
    if address.is_ipv4() {
        "inet"
    } else {
        "inet6"
    }
}

fn rule_subset(narrowed: &[String], current: &[String]) -> bool {
    let mut existing = current.iter();
    narrowed
        .iter()
        .all(|rule| existing.any(|entry| entry == rule))
}

fn safe_foreign_filter(rule: &str, before_guard: bool) -> bool {
    let words: Vec<_> = rule.split_whitespace().collect();
    // Inbound block rules cannot shadow our output filter or create state.
    if let ["block", "drop", "in", rest @ ..] | ["block", "in", rest @ ..] = words.as_slice() {
        return !rest
            .iter()
            .any(|word| ["route-to", "reply-to", "dup-to", "tag", "tagged"].contains(word));
    }
    // A native loopback rule after our guard can't create physical state.
    !before_guard
        && matches!(
            words.as_slice(),
            ["pass", "out" | "in", "on", "lo0", "all", "no", "state"]
        )
}

fn numbered(name: &str, prefix: &str) -> bool {
    crate::forward_nat::valid_name(name)
        && name.strip_prefix(prefix).is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn valid_boot(boot: &str) -> bool {
    boot.len() == 36
        && boot.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn valid_proc_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= libc::MAXCOMLEN && !name.chars().any(char::is_control)
}

fn invalid() -> io::Error {
    io::Error::other("invalid_macos_killswitch")
}

fn conflict() -> io::Error {
    io::Error::other("macos_killswitch_ownership_unconfirmed")
}
