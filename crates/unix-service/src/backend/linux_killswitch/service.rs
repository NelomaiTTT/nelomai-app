use super::{
    owner::{NativeNft, Owner},
    RecoveryTraffic, MAX_PREFIXES,
};
use crate::member_network::{
    linux::{retain_current_ipv6_lan, SplitBypasses},
    policy::LanBypass,
};
use defguard_wireguard_rs::peer::Peer;
use ipnet::IpNet;
use nelomai_client_tunnel::{
    redundancy::SessionScope, DesktopTunnelOptions, Ipv4RoutePlan, KillSwitchState,
};
use nelomai_contracts::RuntimeSlot;
use std::{
    fs::{self, File},
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::fs::DirBuilderExt,
    path::Path,
};

// Keep both families fenced, including a family unavailable through the VPN.
const PROTECTED: [IpNet; 2] = [
    IpNet::V4(ipnet::Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 0)),
    IpNet::V6(ipnet::Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 0)),
];

/// Device-owned within the boot, independent of tunnel members and panel leases.
pub(crate) struct Guard {
    owner: Owner<NativeNft>,
    broker_uid: u32,
}

impl Guard {
    pub(crate) fn open(root: &Path, boot: &str, broker_uid: u32) -> io::Result<Self> {
        if broker_uid == 0 {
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
            owner: Owner::open(&directory, scope, 0, boot, NativeNft::default())?,
            broker_uid,
        })
    }

    pub(crate) fn has_claim(&self) -> io::Result<bool> {
        self.owner.has_claim()
    }

    pub(crate) fn status(&mut self) -> io::Result<KillSwitchState> {
        Ok(if self.owner.status()? {
            KillSwitchState::Enforced
        } else if NativeNft::executable().is_none() {
            return Err(io::Error::other(
                crate::member_network::diagnostic::FirewallCommandFailure::NftUnavailable,
            ));
        } else {
            KillSwitchState::Off
        })
    }

    pub(crate) fn apply(&mut self, policy: &PeerPolicy, links: &[(&str, u32)]) -> io::Result<()> {
        let replacing = self.owner.applied()?;
        // A running pair can reuse an earlier LAN scope when arming,
        // rebinding, or restoring its policy. Each apply needs current proof.
        let mut lan = policy.lan.clone();
        retain_current_ipv6_lan(&mut lan);
        let traffic = RecoveryTraffic {
            peers: &policy.peers,
            panel_uid: Some(self.broker_uid),
            lan: &lan,
        };
        if replacing {
            self.owner
                .replace_policy(&PROTECTED, &policy.bypass, links, traffic)
        } else {
            self.owner
                .arm_policy(&PROTECTED, &policy.bypass, links, traffic)
        }
    }

    pub(crate) fn apply_reconnect(
        &mut self,
        policy: &mut PeerPolicy,
        options: &DesktopTunnelOptions,
        tunnel_ipv6: bool,
    ) -> io::Result<()> {
        match resolve_reconnect_split(options, tunnel_ipv6) {
            Ok(bypass) => {
                policy.bypass = bypass.explicit;
                policy.lan = bypass.lan;
                self.apply(policy, &[])
            }
            Err(error) => {
                // Only the explicit address exclusions were prepared by the
                // caller. Remove any LAN prefix that discovery cannot verify.
                self.apply(policy, &[])?;
                Err(error)
            }
        }
    }

    pub(crate) fn replace_live_split(
        &mut self,
        policy: &PeerPolicy,
        link: (&str, u32),
    ) -> io::Result<()> {
        if !self.owner.applied()? {
            return Err(invalid());
        }
        self.owner.replace_policy(
            &PROTECTED,
            &policy.bypass,
            &[link],
            RecoveryTraffic {
                peers: &policy.peers,
                panel_uid: Some(self.broker_uid),
                lan: &policy.lan,
            },
        )
    }

    pub(crate) fn refresh_blocked_split(
        &mut self,
        options: &DesktopTunnelOptions,
    ) -> io::Result<KillSwitchState> {
        let Some(peers) = self.owner.stopped_recovery_peers()? else {
            return Ok(KillSwitchState::Off);
        };
        let bypass = resolve_blocked_split(options)?;
        let policy =
            PeerPolicy::from_endpoints(peers, bypass.explicit).with_lan_bypasses(bypass.lan);
        self.owner.replace_policy(
            &PROTECTED,
            &policy.bypass,
            &[],
            RecoveryTraffic {
                peers: &policy.peers,
                panel_uid: Some(self.broker_uid),
                lan: &policy.lan,
            },
        )?;
        Ok(KillSwitchState::Enforced)
    }

    pub(crate) fn release(&mut self) -> io::Result<()> {
        if self.has_claim()? {
            self.owner.disarm()?;
        }
        Ok(())
    }
}

fn resolve_blocked_split(options: &DesktopTunnelOptions) -> io::Result<SplitBypasses> {
    use crate::member_network::linux::{LinuxNetwork, NativeLinuxCommands};
    LinuxNetwork::new(NativeLinuxCommands::new()?, [])?.resolve_blocked_split(options)
}

fn resolve_reconnect_split(
    options: &DesktopTunnelOptions,
    tunnel_ipv6: bool,
) -> io::Result<SplitBypasses> {
    use crate::member_network::linux::{optional_ipv6_lan, LinuxNetwork, NativeLinuxCommands};
    if tunnel_ipv6 || !options.exclude_local_networks {
        return resolve_blocked_split(options);
    }
    let mut bypass =
        LinuxNetwork::new(NativeLinuxCommands::new()?, [])?.resolve_blocked_ipv4_split(options)?;
    let remaining = MAX_PREFIXES.saturating_sub(bypass.explicit.len() + bypass.lan.len());
    bypass.lan.extend(optional_ipv6_lan(remaining));
    Ok(bypass)
}

#[derive(Clone)]
pub(crate) struct PeerPolicy {
    peers: Vec<SocketAddr>,
    pub(crate) bypass: Vec<IpNet>,
    pub(crate) lan: Vec<LanBypass>,
}

impl PeerPolicy {
    pub(crate) fn from_route_options(
        options: &DesktopTunnelOptions,
        peers: &[Peer],
    ) -> io::Result<Self> {
        let routes = Ipv4RoutePlan::from_options(options).map_err(|_| invalid())?;
        Ok(Self::from_endpoints(
            Self::peer_endpoints(peers)?,
            routes
                .excluded_networks
                .into_iter()
                .map(IpNet::V4)
                .collect(),
        ))
    }

    fn peer_endpoints<'a>(
        peers: impl IntoIterator<Item = &'a Peer>,
    ) -> io::Result<Vec<SocketAddr>> {
        peers
            .into_iter()
            .map(|peer| peer.endpoint.ok_or_else(invalid))
            .collect()
    }

    pub(crate) fn with_current_peers<'a>(
        self,
        peers: impl IntoIterator<Item = &'a Peer>,
    ) -> io::Result<Self> {
        Ok(
            Self::from_endpoints(Self::peer_endpoints(peers)?, self.bypass)
                .with_lan_bypasses(self.lan),
        )
    }

    pub(crate) fn retain_shared_peers(&mut self, previous: &Self) {
        self.peers
            .retain(|endpoint| previous.peers.binary_search(endpoint).is_ok());
    }

    pub(crate) fn from_endpoints(mut peers: Vec<SocketAddr>, mut bypass: Vec<IpNet>) -> Self {
        peers.sort_unstable();
        peers.dedup();
        bypass.sort_unstable();
        bypass.dedup();
        Self {
            peers,
            bypass,
            lan: Vec::new(),
        }
    }

    pub(crate) fn with_lan_bypasses(mut self, mut lan: Vec<LanBypass>) -> Self {
        lan.sort_unstable();
        lan.dedup();
        self.lan = lan;
        self
    }
}

fn invalid() -> io::Error {
    io::Error::other("invalid_linux_killswitch_policy")
}
