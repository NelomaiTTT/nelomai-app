use super::{
    owner::{NativeNft, Owner},
    RecoveryTraffic,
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
        Ok(if self.owner.applied()? {
            KillSwitchState::Enforced
        } else if NativeNft::executable().is_none() {
            return Err(io::Error::other("desktop_killswitch_unavailable"));
        } else {
            KillSwitchState::Off
        })
    }

    pub(crate) fn apply(&mut self, policy: &PeerPolicy, links: &[(&str, u32)]) -> io::Result<()> {
        let traffic = RecoveryTraffic {
            peers: &policy.peers,
            panel_uid: Some(self.broker_uid),
        };
        if self.owner.applied()? {
            self.owner
                .replace_policy(&PROTECTED, &policy.bypass, links, traffic)
        } else {
            self.owner
                .arm_policy(&PROTECTED, &policy.bypass, links, traffic)
        }
    }

    pub(crate) fn refresh_blocked_split(
        &mut self,
        options: &DesktopTunnelOptions,
    ) -> io::Result<KillSwitchState> {
        let Some(peers) = self.owner.stopped_recovery_peers()? else {
            return Ok(KillSwitchState::Off);
        };
        use crate::member_network::linux::{LinuxNetwork, NativeLinuxCommands};
        let bypass =
            LinuxNetwork::new(NativeLinuxCommands::new()?, [])?.resolve_blocked_split(options)?;
        let policy = PeerPolicy::from_endpoints(peers, bypass);
        self.owner.replace_policy(
            &PROTECTED,
            &policy.bypass,
            &[],
            RecoveryTraffic {
                peers: &policy.peers,
                panel_uid: Some(self.broker_uid),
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

pub(crate) struct PeerPolicy {
    peers: Vec<SocketAddr>,
    pub(crate) bypass: Vec<IpNet>,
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
}

fn invalid() -> io::Error {
    io::Error::other("invalid_linux_killswitch_policy")
}
