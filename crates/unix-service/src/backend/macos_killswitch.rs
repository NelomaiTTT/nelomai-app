//! A device-owned, boot-scoped PF filter. The running tunnel owns routes and
//! utuns separately. All writes are confined to our filter anchor/reference.
mod native;
#[cfg(test)]
mod tests;

use self::native::{interface_index, Native, Reference};
use crate::member_network::journal::ScopedJournal;
use defguard_wireguard_rs::peer::Peer;
use ipnet::IpNet;
use nelomai_client_tunnel::{
    redundancy::SessionScope, DesktopTunnelOptions, Ipv4RoutePlan, KillSwitchState,
};
use nelomai_contracts::{RuntimeSlot, PANEL_BACKUP_ADDRESS};
use serde::{Deserialize, Serialize};
use std::{
    fmt::Write,
    fs::{self, File},
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    os::unix::fs::DirBuilderExt,
    path::Path,
};

const ANCHOR: &str = "com.apple/000.nelomai-killswitch";
const MAX_BYPASSES: usize = 32_768;
const MAX_PEERS: usize = 64;
const JOURNAL: &str = "macos-pf.json";

pub(crate) struct Guard {
    file: ScopedJournal<Record>,
    boot: String,
    broker_uid: u32,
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
        if !record.current.rules.is_empty() || !matches!(record.reference, RefOwnership::None) {
            return Ok(true);
        }
        // An interrupted write-ahead intent alone did not establish protection.
        let actual = Native::new().inspect_anchor()?;
        record.match_projection(&actual)?;
        Ok(!actual.is_empty())
    }

    pub(crate) fn status(&mut self) -> io::Result<KillSwitchState> {
        let native = Native::new();
        let actual = native.inspect_anchor()?;
        let Some(record) = self.read()? else {
            return if actual.is_empty() {
                Ok(KillSwitchState::Off)
            } else {
                Err(conflict())
            };
        };
        let projection = record.match_projection(&actual)?;
        let reference = native.resolve_reference(&record.reference)?;
        if let Some(projection) = projection {
            native.check_link_incarnations(&projection.links)?;
            native.verify_enforcement(reference)?;
        } else {
            return Ok(KillSwitchState::Off);
        }
        Ok(KillSwitchState::Enforced)
    }

    pub(crate) fn apply(&mut self, policy: &PeerPolicy, links: &[(&str, u32)]) -> io::Result<()> {
        self.apply_projection(policy, links, None)
    }

    fn apply_projection(
        &mut self,
        policy: &PeerPolicy,
        links: &[(&str, u32)],
        replacing: Option<&Projection>,
    ) -> io::Result<()> {
        policy.validate()?;
        let native = Native::new();
        let actual = native.inspect_anchor()?;
        let mut record = match self.read()? {
            Some(record) => record,
            None if actual.is_empty() && replacing.is_none() => Record::new(&self.boot)?,
            None => return Err(conflict()),
        };
        let previous = record
            .match_projection(&actual)?
            .cloned()
            .unwrap_or_default();
        if let Some(expected) = replacing {
            if &previous != expected {
                return Err(conflict());
            }
            native.verify_enforcement(native.resolve_reference(&record.reference)?)?;
        }
        native.verify_environment()?;
        let links = native.links(links)?;
        let body = render(policy, &links, self.broker_uid, &record.label);
        let expected = native.dry_run(&body)?;
        if expected.is_empty() || !owned_rules(&expected, &record.label) {
            return Err(invalid());
        }
        let next = Projection {
            rules: expected,
            links,
        };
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
        if record.current != next || record.pending.is_some() {
            record.current = next;
            record.pending = None;
            self.file.save_state(&record)?;
        }

        let reference = match native.resolve_reference(&record.reference)? {
            Some(reference) => reference,
            None if replacing.is_some() => return Err(conflict()),
            None => {
                let pending = native.prepare_reference()?;
                record.reference = RefOwnership::Acquiring(pending.clone());
                self.file.save_state(&record)?;
                let reference = native.acquire_reference(&pending)?;
                record.reference = RefOwnership::Owned(reference.clone());
                self.file.save_state(&record)?;
                reference
            }
        };
        native.verify_enforcement(Some(reference))?;
        native.check_links(&record.current.links)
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
        let peers = previous
            .rules
            .iter()
            .filter(|rule| rule.contains(" proto udp ") && rule.contains(" user "))
            .map(|rule| recovery_peer(rule).ok_or_else(conflict))
            .collect::<Result<Vec<_>, _>>()?;
        use crate::member_network::macos::{MacNetwork, NativeMacCommands};
        let bypass = MacNetwork {
            commands: NativeMacCommands,
        }
        .resolve_blocked_split(options)?;
        self.apply_projection(
            &PeerPolicy::from_endpoints(peers, bypass),
            &[],
            Some(previous),
        )?;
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
        !self.current.rules.is_empty()
            || self.pending.is_some()
            || !matches!(self.reference, RefOwnership::None)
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
}

impl Projection {
    fn valid(&self, label: &str) -> bool {
        owned_rules(&self.rules, label)
            && self.links.len() <= 2
            && (!self.rules.is_empty() || self.links.is_empty())
            && self.links.iter().all(Link::valid)
    }
}

fn owned_rules(rules: &[String], label: &str) -> bool {
    rules.is_empty()
        || (rules.len() <= MAX_BYPASSES + MAX_PEERS + 32
            && rules[..rules.len() - 1].iter().all(|rule| {
                rule.len() <= 512
                    && rule.is_ascii()
                    && rule.starts_with("pass out quick ")
                    && !rule.contains(char::is_control)
            })
            && rules.last() == Some(&format!("block drop out quick all label \"{label}\"")))
}

pub(crate) struct PeerPolicy {
    peers: Vec<SocketAddr>,
    pub(crate) bypass: Vec<IpNet>,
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

impl PeerPolicy {
    pub(crate) fn from_route_options(
        options: &DesktopTunnelOptions,
        peers: &[Peer],
    ) -> io::Result<Self> {
        let routes = Ipv4RoutePlan::from_options(options).map_err(|_| invalid())?;
        let peers = peers
            .iter()
            .map(|peer| peer.endpoint.ok_or_else(invalid))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::from_endpoints(
            peers,
            routes
                .excluded_networks
                .into_iter()
                .map(IpNet::V4)
                .collect(),
        ))
    }

    pub(crate) fn from_endpoints(mut peers: Vec<SocketAddr>, mut bypass: Vec<IpNet>) -> Self {
        peers.sort_unstable();
        peers.dedup();
        bypass.sort_unstable();
        bypass.dedup();
        Self { peers, bypass }
    }

    fn validate(&self) -> io::Result<()> {
        if self.peers.is_empty()
            || self.peers.len() > MAX_PEERS
            || self.bypass.len() > MAX_BYPASSES
            || self.bypass.iter().any(|net| *net != net.trunc())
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

fn safe_states(output: &str) -> bool {
    output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .all(|line| {
            let mut fields = line.split_whitespace();
            fields.next() == Some("lo0")
                && fields.next().is_some()
                && fields.any(|f| f == "->" || f == "<-")
        })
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
