use super::{OwnedRoute, RouteBackend, RouteScope};
#[cfg(target_os = "linux")]
use crate::member_network::{linux::SplitBypasses, policy::LanBypass};
use crate::process::{output_with_timeout, COMMAND_TIMEOUT};
use crate::ServiceError;
#[cfg(target_os = "linux")]
use defguard_wireguard_rs::peer::Peer;
use ipnet::{IpNet, Ipv4Net};
use nelomai_client_tunnel::redundancy::route_plan::tunnel_destinations_preserving;
#[cfg(target_os = "linux")]
use nelomai_client_tunnel::{DesktopTunnelOptions, Ipv4RoutePlan};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::net::SocketAddr;

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const AWG_ROUTE_STATE_FILE: &str = "awg-routes-state.json";
const AWG_ROUTE_STATE_FORMAT: u16 = 1;
const AWG_ROUTE_STATE_MAX_SIZE: u64 = 64 * 1024;
const AWG_FWMARK_TABLE: u32 = 42_761;
const AWG_MAIN_RULE_PRIORITY: u32 = 31_120;
const AWG_TUNNEL_RULE_PRIORITY: u32 = 31_121;

#[derive(Clone)]
pub(crate) struct LinuxEgress {
    interface: String,
    gateway: Option<String>,
    source: Option<String>,
}

pub(crate) struct SystemRouteBackend {
    ip: PathBuf,
}

impl SystemRouteBackend {
    pub(crate) fn new() -> Result<Self, ServiceError> {
        Ok(Self { ip: ip_command()? })
    }
}

pub(crate) fn ip_command() -> Result<PathBuf, ServiceError> {
    ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .ok_or_else(|| ServiceError::Backend("ip_command_unavailable".to_string()))
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum RouteFamily {
    Ipv4,
    Ipv6,
}

impl RouteFamily {
    fn ip_argument(self) -> &'static str {
        match self {
            Self::Ipv4 => "-4",
            Self::Ipv6 => "-6",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct UserspaceRoute {
    family: RouteFamily,
    destination: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct UserspaceRouteState {
    format_version: u16,
    interface_name: String,
    default_families: Vec<RouteFamily>,
    routes: Vec<UserspaceRoute>,
}

pub(crate) struct LinuxOrdinaryRoutes {
    ip: PathBuf,
    state_path: PathBuf,
    state: Option<UserspaceRouteState>,
    #[cfg(target_os = "linux")]
    live: Option<LiveRouteReceipt>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct OrdinaryRouteDevice<'a> {
    pub index: u32,
    pub name: &'a str,
    pub priority: u32,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub(crate) enum OrdinaryRouteFilter<'a> {
    Narrow(&'a SplitBypasses),
    Apply(&'a SplitBypasses),
    Restore,
    ConfirmPeers,
}

#[cfg(target_os = "linux")]
struct LiveRouteReceipt {
    index: u32,
    priority: u32,
    destinations: Vec<IpNet>,
    changes: native::RouteChanges,
    rollback: Option<RouteRollback>,
}

#[cfg(target_os = "linux")]
struct RouteRollback {
    writer: native::RoutingSocket,
    bypass: SplitBypasses,
    added: Vec<IpNet>,
    removed: Vec<IpNet>,
    retired_additions: Vec<IpNet>,
}

#[cfg(target_os = "linux")]
type EndpointPath = (String, Option<IpAddr>);

#[cfg(target_os = "linux")]
impl LiveRouteReceipt {
    fn restore(
        &mut self,
        device: OrdinaryRouteDevice<'_>,
        endpoints: &HashSet<IpAddr>,
        mut read_main: impl FnMut() -> Result<Vec<MainRoute>, ServiceError>,
        mut verify_device: impl FnMut() -> Result<(), ServiceError>,
        mut read_endpoint_paths: impl FnMut() -> Result<HashMap<IpAddr, EndpointPath>, ServiceError>,
        mut update_filter: impl FnMut(OrdinaryRouteFilter<'_>) -> Result<(), ServiceError>,
    ) -> Result<(), ServiceError> {
        let Some(rollback) = &mut self.rollback else {
            return Ok(());
        };
        let previous = &self.destinations;
        let changes = &mut self.changes;
        // A final filter update could have succeeded before its failure was
        // observed. Keep the shared direct scope while restoring coverage.
        verify_device()?;
        update_filter(OrdinaryRouteFilter::Narrow(&rollback.bypass))?;
        // The current attempt's peer snapshot must still describe the live
        // interface before any potentially overlapping routes are restored.
        update_filter(OrdinaryRouteFilter::ConfirmPeers)?;
        // A peer may have roamed while its retired prefix used physical egress.
        // Reinstalling that prefix would route the endpoint into its own tunnel.
        if rollback
            .removed
            .iter()
            .any(|net| endpoints.iter().any(|address| net.contains(address)))
        {
            return Err(ServiceError::Backend(
                "ordinary_endpoint_route_changed".into(),
            ));
        }
        let removed: HashSet<_> = rollback.removed.iter().copied().collect();
        let still_owned: Vec<_> = previous
            .iter()
            .filter(|net| !removed.contains(net))
            .chain(&rollback.added)
            .copied()
            .collect();
        let current = without_owned_rows(read_main()?, device, &still_owned)?;
        changes.confirm(&still_owned)?;
        if current.iter().any(|row| removed.contains(&row.net)) {
            return Err(route_conflict());
        }
        while let Some(&destination) = rollback.removed.last() {
            verify_device()?;
            changes.begin_add(&mut rollback.writer, device, destination)?;
            rollback.removed.pop();
            changes.confirm(&[destination])?;
        }
        if !rollback.added.is_empty() {
            let restored: Vec<_> = previous.iter().chain(&rollback.added).copied().collect();
            without_owned_rows(read_main()?, device, &restored)?;
            changes.confirm(&restored)?;
            while let Some(&destination) = rollback.added.last() {
                verify_device()?;
                changes.before_delete(destination)?;
                rollback.writer.change_route(device, destination, false)?;
                rollback.added.pop();
                rollback.retired_additions.push(destination);
            }
        }
        without_owned_rows(read_main()?, device, previous)?;
        verify_device()?;
        changes.confirm_after_filter(previous, device.index, &rollback.retired_additions)?;
        let paths = read_endpoint_paths()?;
        let restored = (|| {
            update_filter(OrdinaryRouteFilter::Restore)?;
            without_owned_rows(read_main()?, device, previous)?;
            if read_endpoint_paths()? != paths {
                return Err(ServiceError::Backend(
                    "ordinary_endpoint_route_changed".into(),
                ));
            }
            verify_device()?;
            update_filter(OrdinaryRouteFilter::ConfirmPeers)?;
            changes.confirm_after_filter(previous, device.index, &rollback.retired_additions)
        })();
        if let Err(error) = restored {
            // Restore may have opened the previous scope before its receipt
            // failed. Keep the route witness and narrow before reporting failure.
            update_filter(OrdinaryRouteFilter::Narrow(&rollback.bypass))?;
            return Err(error);
        }
        self.rollback = None;
        Ok(())
    }
}

impl LinuxOrdinaryRoutes {
    pub(crate) fn new(runtime_directory: impl AsRef<Path>) -> Result<Self, ServiceError> {
        let state_path = runtime_directory.as_ref().join(AWG_ROUTE_STATE_FILE);
        let state = load_userspace_route_state(&state_path)?;
        Ok(Self {
            ip: ip_command()?,
            state_path,
            state,
            #[cfg(target_os = "linux")]
            live: None,
        })
    }

    /// Old AWG journals were written before route/rule creation. Even an
    /// exact live value could have been installed independently after a crash.
    pub(crate) fn cleanup(&mut self) -> Result<(), ServiceError> {
        #[cfg(target_os = "linux")]
        {
            // The caller has proved that the exact original interface is
            // gone. Linux has already retired its routes with it.
            self.live = None;
        }
        let Some(state) = &self.state else {
            return Ok(());
        };
        for route in &state.routes {
            let text = query_ip(
                &self.ip,
                &[
                    route.family.ip_argument(),
                    "route",
                    "show",
                    "exact",
                    &route.destination,
                ],
            )?;
            if text.lines().any(|line| {
                let tokens: Vec<_> = line.split_whitespace().collect();
                value_after(&tokens, "dev") == Some(&state.interface_name)
                    && value_after(&tokens, "proto") == Some("static")
            }) {
                return Err(ServiceError::Backend(
                    "legacy_route_ownership_unconfirmed".into(),
                ));
            }
        }
        for family in &state.default_families {
            for priority in [AWG_MAIN_RULE_PRIORITY, AWG_TUNNEL_RULE_PRIORITY] {
                let output = query_ip(
                    &self.ip,
                    &[
                        family.ip_argument(),
                        "rule",
                        "show",
                        "priority",
                        &priority.to_string(),
                    ],
                )?;
                if userspace_rule_is_owned(&output, priority) {
                    return Err(ServiceError::Backend(
                        "legacy_route_ownership_unconfirmed".into(),
                    ));
                }
            }
            let output = query_ip(
                &self.ip,
                &[
                    family.ip_argument(),
                    "route",
                    "show",
                    "table",
                    &AWG_FWMARK_TABLE.to_string(),
                ],
            )?;
            if output.lines().any(|line| {
                let tokens: Vec<_> = line.split_whitespace().collect();
                tokens.first() == Some(&"default")
                    && value_after(&tokens, "dev") == Some(&state.interface_name)
            }) {
                return Err(ServiceError::Backend(
                    "legacy_route_ownership_unconfirmed".into(),
                ));
            }
        }
        remove_userspace_route_state(&self.state_path)?;
        self.state = None;
        Ok(())
    }

    pub(crate) fn has_routes(&self) -> bool {
        self.state.is_some()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn poll_changes(&mut self) {
        if let Some(live) = &mut self.live {
            live.changes.poll();
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn rollback_pending(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.rollback.is_some())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn peer_paths<'a>(
        &self,
        interface: &str,
        peers: impl IntoIterator<Item = &'a Peer>,
    ) -> Result<HashMap<SocketAddr, EndpointPath>, ServiceError> {
        let paths: HashMap<_, _> = peers
            .into_iter()
            .map(|peer| {
                let endpoint = peer.endpoint.ok_or(ServiceError::InvalidConfiguration)?;
                Self::endpoint_path(&self.ip, interface, endpoint.ip()).map(|path| (endpoint, path))
            })
            .collect::<Result<_, _>>()?;
        if paths.is_empty() {
            return Err(ServiceError::InvalidConfiguration);
        }
        Ok(paths)
    }

    #[cfg(target_os = "linux")]
    fn endpoint_path(
        ip: &Path,
        interface: &str,
        endpoint: IpAddr,
    ) -> Result<EndpointPath, ServiceError> {
        let family = if endpoint.is_ipv4() { "-4" } else { "-6" };
        let text = query_ip(ip, &["-j", family, "route", "get", &endpoint.to_string()])?;
        let rows: Vec<serde_json::Value> =
            serde_json::from_str(&text).map_err(|_| invalid_table())?;
        let [row] = rows.as_slice() else {
            return Err(invalid_table());
        };
        let name = row["dev"]
            .as_str()
            .filter(|s| !s.is_empty() && *s != interface)
            .ok_or_else(invalid_table)?;
        let gateway = row
            .get("gateway")
            .map(|v| {
                v.as_str()
                    .and_then(|ip| ip.parse().ok())
                    .ok_or_else(invalid_table)
            })
            .transpose()?;
        Ok((name.into(), gateway))
    }

    #[cfg(all(target_os = "linux", test))]
    pub(crate) fn enlarge_test_route_queue(&self) {
        native::enlarge_test_route_queue(&self.live.as_ref().unwrap().changes);
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn apply(
        &mut self,
        device: OrdinaryRouteDevice<'_>,
        peers: &[Peer],
        options: &DesktopTunnelOptions,
        verify_device: impl FnMut() -> Result<(), ServiceError>,
    ) -> Result<SplitBypasses, ServiceError> {
        if self.live.is_some() {
            return Err(route_conflict());
        }
        let mut live = LiveRouteReceipt {
            index: device.index,
            priority: device.priority,
            destinations: Vec::new(),
            changes: native::RouteChanges::new(device.priority)?,
            rollback: None,
        };
        let bypass = Self::change(
            &self.ip,
            device,
            peers,
            options,
            &mut live,
            verify_device,
            |_| Ok(()),
        )?;
        self.live = Some(live);
        Ok(bypass)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn refresh(
        &mut self,
        device: OrdinaryRouteDevice<'_>,
        peers: &[Peer],
        options: &DesktopTunnelOptions,
        verify_device: impl FnMut() -> Result<(), ServiceError>,
        update_filter: impl FnMut(OrdinaryRouteFilter<'_>) -> Result<(), ServiceError>,
    ) -> Result<(), ServiceError> {
        let live = self
            .live
            .as_mut()
            .filter(|old| old.index == device.index && old.priority == device.priority)
            .ok_or_else(|| ServiceError::Backend("desktop_live_split_busy".into()))?;
        Self::change(
            &self.ip,
            device,
            peers,
            options,
            live,
            verify_device,
            update_filter,
        )?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn change(
        ip: &Path,
        device: OrdinaryRouteDevice<'_>,
        peers: &[Peer],
        options: &DesktopTunnelOptions,
        live: &mut LiveRouteReceipt,
        mut verify_device: impl FnMut() -> Result<(), ServiceError>,
        mut update_filter: impl FnMut(OrdinaryRouteFilter<'_>) -> Result<(), ServiceError>,
    ) -> Result<SplitBypasses, ServiceError> {
        let interface = device.name;
        let policy = Ipv4RoutePlan::from_options(options)
            .map_err(|error| ServiceError::Backend(error.stable_code().into()))?;
        let endpoints: HashSet<_> = peers
            .iter()
            .map(|peer| {
                peer.endpoint
                    .map(|a| a.ip())
                    .ok_or(ServiceError::InvalidConfiguration)
            })
            .collect::<Result<_, _>>()?;
        let mut holes: Vec<_> = policy
            .excluded_networks
            .iter()
            .copied()
            .map(IpNet::V4)
            .collect();
        holes.extend(endpoints.iter().copied().map(IpNet::from));
        let allowed = peers
            .iter()
            .flat_map(|peer| &peer.allowed_ips)
            .map(|net| {
                IpNet::new(net.address, net.cidr)
                    .map(|net| net.trunc())
                    .map_err(|_| ServiceError::InvalidConfiguration)
            })
            .collect::<Result<Vec<_>, _>>()?;
        // A retry can carry a different allowed set. Read every family that
        // still has a route to prove, even if the new plan drops that family.
        let route_families: HashSet<_> = allowed
            .iter()
            .chain(&live.destinations)
            .chain(
                live.rollback
                    .iter()
                    .flat_map(|rollback| rollback.added.iter().chain(&rollback.retired_additions)),
            )
            .map(|net| {
                if net.addr().is_ipv4() {
                    RouteFamily::Ipv4
                } else {
                    RouteFamily::Ipv6
                }
            })
            .collect();
        let optional_lan = |required_count| {
            if policy.exclude_local_networks && allowed.iter().all(|route| route.addr().is_ipv4()) {
                let capacity =
                    crate::backend::linux_killswitch::MAX_PREFIXES.saturating_sub(required_count);
                crate::member_network::linux::optional_ipv6_lan(capacity)
            } else {
                Vec::new()
            }
        };
        let mut network = crate::member_network::linux::LinuxNetwork::new(
            crate::member_network::linux::NativeLinuxCommands::new()
                .map_err(|_| invalid_table())?,
            [],
        )
        .map_err(|_| invalid_table())?;
        let mut read_routes = || -> Result<(Vec<MainRoute>, HashMap<String, u32>), ServiceError> {
            let local_interfaces = if policy.exclude_local_networks {
                network.physical_links().map_err(|_| invalid_table())?
            } else {
                HashMap::new()
            };
            let mut routes = Vec::new();
            for family in [RouteFamily::Ipv4, RouteFamily::Ipv6] {
                if !route_families.contains(&family) {
                    continue;
                }
                // A higher-priority policy table could defeat all of our data
                // routes while the main-table readback still looks correct.
                network
                    .verify_main_rules(family == RouteFamily::Ipv6)
                    .map_err(|_| invalid_table())?;
                let rows = query_ip(
                    ip,
                    &["-j", family.ip_argument(), "route", "show", "table", "main"],
                )?;
                let mut rows = parse_main_routes(&rows, family)?;
                if policy.exclude_local_networks && rows.iter().any(|row| row.ra_candidate) {
                    let assigned = network
                        .assigned_ipv6_lans(&local_interfaces)
                        .unwrap_or_default();
                    for row in &mut rows {
                        if row.ra_candidate
                            && row
                                .device
                                .as_ref()
                                .and_then(|name| local_interfaces.get(name))
                                .is_some_and(|&index| assigned.contains(&(index, row.net)))
                        {
                            row.connected = true;
                        }
                    }
                }
                routes.extend(rows);
            }
            Ok((routes, local_interfaces))
        };
        let read_endpoint_paths = || {
            endpoints
                .iter()
                .map(|&address| {
                    Self::endpoint_path(ip, interface, address).map(|path| (address, path))
                })
                .collect::<Result<HashMap<_, _>, _>>()
        };
        live.restore(
            device,
            &endpoints,
            || Ok(read_routes()?.0),
            &mut verify_device,
            read_endpoint_paths,
            &mut update_filter,
        )?;
        let previous = &live.destinations;
        let changes = &mut live.changes;
        verify_device()?;
        let (main, local_interfaces) = read_routes()?;
        let main = without_owned_rows(main, device, previous)?;
        changes.confirm(previous)?;
        let destinations =
            ordinary_destinations(&allowed, &holes, &main, interface, &local_interfaces)?;
        let bypass = ordinary_bypass(&policy, &main, &local_interfaces);
        let ipv6_lan = optional_lan(bypass.explicit.len() + bypass.lan.len());
        let mut proposed_bypass = bypass.clone();
        proposed_bypass.lan.extend(ipv6_lan.iter().cloned());
        let paths = read_endpoint_paths()?;
        let mut rollback = RouteRollback {
            writer: native::RoutingSocket::new()?,
            bypass: proposed_bypass,
            added: Vec::new(),
            removed: Vec::new(),
            retired_additions: Vec::new(),
        };
        let result = (|| {
            update_filter(OrdinaryRouteFilter::Narrow(&rollback.bypass))?;
            let old: HashSet<_> = previous.iter().copied().collect();
            let target: HashSet<_> = destinations.iter().copied().collect();
            for &destination in destinations.iter().filter(|net| !old.contains(net)) {
                verify_device()?;
                changes.begin_add(&mut rollback.writer, device, destination)?;
                rollback.added.push(destination);
                changes.confirm(&[destination])?;
            }
            if old.iter().any(|net| !target.contains(net)) {
                let retiring = previous.iter().copied().filter(|net| !target.contains(net));
                let staged: Vec<_> = previous.iter().chain(&rollback.added).copied().collect();
                without_owned_rows(read_routes()?.0, device, &staged)?;
                changes.confirm(&staged)?;
                // Install all replacement coverage before retiring any old
                // route. Only the shared direct scope remains open here.
                for destination in retiring {
                    verify_device()?;
                    changes.before_delete(destination)?;
                    rollback.writer.change_route(device, destination, false)?;
                    rollback.removed.push(destination);
                }
            }
            let mut verify_projection = || {
                let (current_main, local_interfaces) = read_routes()?;
                let others = without_owned_rows(current_main, device, &destinations)?;
                if ordinary_destinations(&allowed, &holes, &others, interface, &local_interfaces)?
                    != destinations
                    || ordinary_bypass(&policy, &others, &local_interfaces) != bypass
                {
                    return Err(route_conflict());
                }
                if read_endpoint_paths()? != paths {
                    return Err(ServiceError::Backend(
                        "ordinary_endpoint_route_changed".into(),
                    ));
                }
                verify_device()
            };
            verify_projection()?;
            let mut committed_bypass = bypass.clone();
            if !ipv6_lan.is_empty() {
                let verified_ipv6_lan = optional_lan(bypass.explicit.len() + bypass.lan.len());
                committed_bypass.lan.extend(
                    ipv6_lan
                        .iter()
                        .filter(|prefix| verified_ipv6_lan.binary_search(prefix).is_ok())
                        .cloned(),
                );
            }
            changes.confirm(&destinations)?;
            update_filter(OrdinaryRouteFilter::Apply(&committed_bypass))?;
            // Confirm removals as well as additions after the filter round-trip.
            // A foreign route can reuse a retired tuple without an owned witness.
            verify_projection()?;
            update_filter(OrdinaryRouteFilter::ConfirmPeers)?;
            changes.confirm_after_filter(&destinations, device.index, &rollback.removed)?;
            Ok(committed_bypass)
        })();
        match result {
            Ok(bypass) => {
                live.destinations = destinations;
                Ok(bypass)
            }
            Err(error) => {
                // Narrow may already have applied before its reply failed.
                // Keep the receipt and writer alive until restoration is proven.
                live.rollback = Some(rollback);
                live.restore(
                    device,
                    &endpoints,
                    || Ok(read_routes()?.0),
                    verify_device,
                    read_endpoint_paths,
                    update_filter,
                )
                .and(Err(error))
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn create_wireguard_link(name: &str, group: u32) -> Result<(), ServiceError> {
        native::RoutingSocket::new()?.create_wireguard_link(name, group)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn set_link_group(index: u32, group: u32) -> Result<(), ServiceError> {
        native::RoutingSocket::new()?.set_link_group(index, group)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn delete_link(index: u32) -> Result<(), ServiceError> {
        native::RoutingSocket::new()?.delete_link(index)
    }
}

#[cfg(target_os = "linux")]
fn ordinary_bypass(
    policy: &Ipv4RoutePlan,
    rows: &[MainRoute],
    local_interfaces: &HashMap<String, u32>,
) -> SplitBypasses {
    // Foreign routes and peer-IP routing holes are not firewall exceptions.
    let explicit = policy
        .excluded_networks
        .iter()
        .copied()
        .map(IpNet::V4)
        .collect();
    let mut lan: Vec<_> = rows
        .iter()
        .filter(|row| row.connected)
        .filter_map(|row| {
            let interface = row.device.as_ref()?;
            if !crate::forward_nat::valid_name(interface) {
                return None;
            }
            Some(LanBypass {
                network: row.net,
                ifindex: *local_interfaces.get(interface)?,
                interface: interface.clone(),
            })
        })
        .collect();
    lan.sort_unstable();
    lan.dedup();
    SplitBypasses { explicit, lan }
}

fn invalid_table() -> ServiceError {
    ServiceError::Backend("route_table_unavailable".into())
}

fn route_conflict() -> ServiceError {
    ServiceError::Backend("route_conflict".into())
}

struct MainRoute {
    net: IpNet,
    device: Option<String>,
    connected: bool,
    ra_candidate: bool,
    static_direct: bool,
    metric: Option<u32>,
}

#[cfg(target_os = "linux")]
fn without_owned_rows(
    rows: Vec<MainRoute>,
    device: OrdinaryRouteDevice<'_>,
    owned: &[IpNet],
) -> Result<Vec<MainRoute>, ServiceError> {
    let expected: HashSet<_> = owned.iter().copied().collect();
    let mut confirmed = HashSet::new();
    let mut others = Vec::new();
    for row in rows {
        let matches = row.device.as_deref() == Some(device.name)
            && row.static_direct
            && row.metric == Some(device.priority);
        if expected.contains(&row.net) {
            if !matches || !confirmed.insert(row.net) {
                return Err(route_conflict());
            }
        } else if matches {
            // A matching tuple without a local exclusive-create ACK is not
            // ours. Its presence prevents replacing this projection.
            return Err(route_conflict());
        } else {
            others.push(row);
        }
    }
    if confirmed != expected {
        return Err(route_conflict());
    }
    Ok(others)
}

fn parse_main_routes(text: &str, family: RouteFamily) -> Result<Vec<MainRoute>, ServiceError> {
    let rows: Vec<serde_json::Value> = serde_json::from_str(text).map_err(|_| invalid_table())?;
    let mut routes = Vec::new();
    for row in rows {
        let dst = row["dst"].as_str().ok_or_else(invalid_table)?;
        if dst == "default" {
            continue;
        }
        let net = dst
            .parse::<IpNet>()
            .or_else(|_| dst.parse::<IpAddr>().map(IpNet::from))
            .map_err(|_| invalid_table())?;
        if net.addr().is_ipv4() != (family == RouteFamily::Ipv4) || net.trunc() != net {
            return Err(invalid_table());
        }
        let direct = row.get("gateway").is_none()
            && row.get("via").is_none()
            && row.get("nexthops").is_none();
        routes.push(MainRoute {
            net,
            device: row["dev"].as_str().map(str::to_owned),
            connected: row
                .as_object()
                .is_some_and(|fields| crate::member_network::linux::kernel_lan_route(fields, net)),
            ra_candidate: row
                .as_object()
                .is_some_and(|fields| crate::member_network::linux::ipv6_ra_lan_route(fields, net)),
            static_direct: direct
                && row["protocol"] == "static"
                && row.as_object().is_some_and(|fields| {
                    fields.keys().all(|key| {
                        matches!(
                            key.as_str(),
                            "dst"
                                | "dev"
                                | "protocol"
                                | "scope"
                                | "metric"
                                | "flags"
                                | "type"
                                | "pref"
                        )
                    })
                })
                && row.get("type").is_none_or(|value| value == "unicast")
                && row.get("scope").is_none_or(|value| {
                    value == "link" || family == RouteFamily::Ipv6 && value == "global"
                })
                && row.get("pref").is_none_or(|value| value == "medium")
                && row
                    .get("flags")
                    .is_none_or(|value| value.as_array().is_some_and(Vec::is_empty)),
            metric: row["metric"]
                .as_u64()
                .and_then(|value| value.try_into().ok()),
        });
    }
    Ok(routes)
}

fn ordinary_destinations(
    allowed: &[IpNet],
    excluded: &[IpNet],
    routes: &[MainRoute],
    interface: &str,
    local_interfaces: &HashMap<String, u32>,
) -> Result<Vec<IpNet>, ServiceError> {
    let mut holes = excluded.to_vec();
    let mut tunnel_connected = Vec::new();
    let full4 = allowed
        .iter()
        .any(|n| n.addr().is_ipv4() && n.prefix_len() == 0);
    let full6 = allowed
        .iter()
        .any(|n| n.addr().is_ipv6() && n.prefix_len() == 0);
    for row in routes {
        if row.device.as_deref() == Some(interface) {
            tunnel_connected.push(row.net);
        } else if (row.net.prefix_len() == 1
            && if row.net.addr().is_ipv4() {
                full4
            } else {
                full6
            })
            || (row.connected
                && row
                    .device
                    .as_ref()
                    .is_some_and(|name| local_interfaces.contains_key(name)))
        {
            holes.push(row.net);
        }
    }
    // Interface address assignment itself can create a connected tunnel
    // route. An overlap with a physical exclusion cannot be fixed by omitting
    // a data route; abort and let teardown remove the new tunnel link.
    if tunnel_connected.iter().any(|n| {
        holes
            .iter()
            .any(|hole| hole.contains(n) || n.contains(hole))
    }) {
        return Err(route_conflict());
    }
    holes.extend(tunnel_connected);
    let existing: Vec<_> = routes.iter().map(|r| r.net).collect();
    let planned = tunnel_destinations_preserving(allowed, &holes, &existing)
        .map_err(|e| ServiceError::Backend(e.to_string()))?;
    let present: HashSet<_> = existing.into_iter().collect();
    if planned.iter().any(|n| present.contains(n)) {
        return Err(route_conflict());
    }
    Ok(planned)
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use netlink_packet_core::{
        NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST,
    };
    use netlink_packet_route::{
        link::{InfoKind, LinkAttribute, LinkFlags, LinkInfo, LinkMessage},
        route::{
            RouteAddress, RouteAttribute, RouteMessage, RouteMetric, RouteProtocol, RouteScope,
            RouteType,
        },
        AddressFamily, RouteNetlinkMessage,
    };
    use netlink_sys::{constants::NETLINK_ROUTE, Socket, SocketAddr};
    use std::os::fd::AsRawFd;

    const ROUTE_EVENT_BUDGET: usize = 256;

    enum DrainState {
        Empty,
        Pending,
    }

    /// Keep ownership from exclusive creation through retirement, including
    /// rollback and retries. Linux has no atomic route-instance delete.
    pub(super) struct RouteChanges {
        socket: Socket,
        priority: u32,
        candidates: HashSet<IpNet>,
        creation: Option<(IpNet, u32, u32)>,
        #[cfg(test)]
        after_add: Option<Box<dyn FnOnce() + Send>>,
    }

    impl RouteChanges {
        pub(super) fn new(priority: u32) -> Result<Self, ServiceError> {
            let mut socket = Socket::new(NETLINK_ROUTE).map_err(|_| invalid_table())?;
            socket.bind_auto().map_err(|_| invalid_table())?;
            socket
                .add_membership(libc::RTNLGRP_IPV4_ROUTE)
                .map_err(|_| invalid_table())?;
            socket
                .add_membership(libc::RTNLGRP_IPV6_ROUTE)
                .map_err(|_| invalid_table())?;
            socket.set_non_blocking(true).map_err(|_| invalid_table())?;
            Ok(Self {
                socket,
                priority,
                candidates: HashSet::new(),
                creation: None,
                #[cfg(test)]
                after_add: None,
            })
        }

        pub(super) fn poll(&mut self) {
            // Route notices accumulate even while no split update is requested.
            // A receive failure invalidates receipts without stopping the link.
            let _ = self.drain(|_, _| {});
        }

        pub(super) fn begin_add(
            &mut self,
            writer: &mut RoutingSocket,
            device: OrdinaryRouteDevice<'_>,
            destination: IpNet,
        ) -> Result<(), ServiceError> {
            // A caller can record the acknowledged write before waiting for
            // its creation notice. Until confirmation, the writer stays open.
            self.require_empty()?;
            writer.change_route(device, destination, true)?;
            self.creation = Some((destination, writer.port, writer.sequence));
            #[cfg(test)]
            if let Some(after_add) = self.after_add.take() {
                after_add();
            }
            Ok(())
        }

        pub(super) fn confirm(&mut self, expected: &[IpNet]) -> Result<(), ServiceError> {
            self.require_empty()?;
            self.check_candidates(expected)
        }

        pub(super) fn confirm_after_filter(
            &mut self,
            expected: &[IpNet],
            interface: u32,
            retired: &[IpNet],
        ) -> Result<(), ServiceError> {
            if retired.is_empty() {
                return self.confirm(expected);
            }
            let retired: HashSet<_> = retired.iter().copied().collect();
            let mut recreated = false;
            // The final FIB snapshot cannot see a later add. Prove retirement
            // through the same bounded drain that confirms the retained rows.
            match self.drain(|route, net| {
                recreated |= retired.contains(&net)
                    && route.attributes.contains(&RouteAttribute::Oif(interface));
            })? {
                DrainState::Pending => Err(invalid_table()),
                DrainState::Empty if recreated => Err(route_conflict()),
                DrainState::Empty => self.check_candidates(expected),
            }
        }

        fn check_candidates(&self, expected: &[IpNet]) -> Result<(), ServiceError> {
            if expected.iter().all(|net| self.candidates.contains(net)) {
                Ok(())
            } else {
                Err(route_conflict())
            }
        }

        pub(super) fn before_delete(&mut self, destination: IpNet) -> Result<(), ServiceError> {
            self.require_empty()?;
            if self.candidates.remove(&destination) {
                Ok(())
            } else {
                Err(route_conflict())
            }
        }

        fn require_empty(&mut self) -> Result<(), ServiceError> {
            match self.drain(|_, _| {})? {
                DrainState::Empty => Ok(()),
                DrainState::Pending => Err(invalid_table()),
            }
        }

        fn drain(
            &mut self,
            on_add: impl FnMut(&RouteMessage, IpNet),
        ) -> Result<DrainState, ServiceError> {
            let result = self.read_events(on_add);
            if result.is_err() {
                // A notification gap permanently invalidates the receipts.
                self.creation = None;
                self.candidates.clear();
            }
            result
        }

        fn read_events(
            &mut self,
            mut on_add: impl FnMut(&RouteMessage, IpNet),
        ) -> Result<DrainState, ServiceError> {
            let mut buffer = [0u8; 8192];
            let mut remaining = ROUTE_EVENT_BUDGET;
            loop {
                // Distinguish an empty queue at the budget boundary from
                // work that can be drained on a later pass.
                let peek = remaining == 0;
                let flags = if peek {
                    libc::MSG_TRUNC | libc::MSG_PEEK
                } else {
                    libc::MSG_TRUNC
                };
                let (length, sender) = match self.socket.recv_from(&mut &mut buffer[..], flags) {
                    Ok(_) if peek => return Ok(DrainState::Pending),
                    Ok(packet) => packet,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        return if self.creation.is_none() {
                            Ok(DrainState::Empty)
                        } else {
                            Err(invalid_table())
                        };
                    }
                    // ENOBUFS and other socket errors invalidate the snapshot.
                    Err(_) => return Err(invalid_table()),
                };
                remaining -= 1;
                if length == 0 || length > buffer.len() || sender.port_number() != 0 {
                    return Err(invalid_table());
                }
                let mut packet = &buffer[..length];
                while !packet.is_empty() {
                    let event = NetlinkMessage::<RouteNetlinkMessage>::deserialize(packet)
                        .map_err(|_| invalid_table())?;
                    packet = packet
                        .get((event.header.length as usize).next_multiple_of(4)..)
                        .ok_or_else(invalid_table)?;
                    let (route, added) = match event.payload {
                        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => {
                            (route, true)
                        }
                        NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelRoute(route)) => {
                            (route, false)
                        }
                        _ => return Err(invalid_table()),
                    };
                    if !route
                        .attributes
                        .contains(&RouteAttribute::Priority(self.priority))
                    {
                        continue;
                    }
                    if let Some(net) = main_route_destination(&route)? {
                        if added {
                            on_add(&route, net);
                        }
                        if added
                            && self.creation
                                == Some((
                                    net,
                                    event.header.port_number,
                                    event.header.sequence_number,
                                ))
                        {
                            self.creation = None;
                            self.candidates.insert(net);
                        } else {
                            self.candidates.remove(&net);
                        }
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn enlarge_test_route_queue(changes: &RouteChanges) {
        let size: libc::c_int = 1_048_576;
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    changes.socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUFFORCE,
                    (&size as *const libc::c_int).cast(),
                    std::mem::size_of_val(&size) as _,
                )
            },
            0,
            "{}",
            std::io::Error::last_os_error()
        );
    }

    fn main_route_destination(route: &RouteMessage) -> Result<Option<IpNet>, ServiceError> {
        let table = route
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                RouteAttribute::Table(table) => Some(*table),
                _ => None,
            })
            .unwrap_or(u32::from(route.header.table));
        if table != 254 || route.header.destination_prefix_length == 0 {
            return Ok(None);
        }
        let address = route
            .attributes
            .iter()
            .find_map(|attribute| match (route.header.address_family, attribute) {
                (AddressFamily::Inet, RouteAttribute::Destination(RouteAddress::Inet(address))) => {
                    Some(IpAddr::V4(*address))
                }
                (
                    AddressFamily::Inet6,
                    RouteAttribute::Destination(RouteAddress::Inet6(address)),
                ) => Some(IpAddr::V6(*address)),
                _ => None,
            })
            .ok_or_else(invalid_table)?;
        let destination = IpNet::new(address, route.header.destination_prefix_length)
            .map_err(|_| invalid_table())?;
        if destination.trunc() != destination {
            return Err(invalid_table());
        }
        Ok(Some(destination))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn ip(arguments: &[&str]) -> String {
            query_ip(&ip_command().unwrap(), arguments).unwrap()
        }

        fn test_device() -> OrdinaryRouteDevice<'static> {
            assert_eq!(
                unsafe { libc::unshare(libc::CLONE_NEWNET) },
                0,
                "{}",
                std::io::Error::last_os_error()
            );
            ip(&["link", "add", "route-proof", "type", "dummy"]);
            ip(&["link", "set", "route-proof", "up"]);
            OrdinaryRouteDevice {
                index: unsafe { libc::if_nametoindex(c"route-proof".as_ptr()) },
                name: "route-proof",
                priority: 40_001,
            }
        }

        fn receive_buffer(changes: &RouteChanges, option: libc::c_int, size: libc::c_int) {
            assert_eq!(
                unsafe {
                    libc::setsockopt(
                        changes.socket.as_raw_fd(),
                        libc::SOL_SOCKET,
                        option,
                        (&size as *const libc::c_int).cast(),
                        std::mem::size_of_val(&size) as _,
                    )
                },
                0,
                "{}",
                std::io::Error::last_os_error()
            );
        }

        fn unrelated_route_changes(
            writer: &mut RoutingSocket,
            device: OrdinaryRouteDevice<'_>,
            pairs: usize,
        ) {
            let other = OrdinaryRouteDevice {
                priority: device.priority + 1,
                ..device
            };
            let net = "198.18.6.11/32".parse().unwrap();
            for _ in 0..pairs {
                writer.change_route(other, net, true).unwrap();
                writer.change_route(other, net, false).unwrap();
            }
        }

        fn create_owned_route(
            changes: &mut RouteChanges,
            writer: &mut RoutingSocket,
            device: OrdinaryRouteDevice<'_>,
            net: IpNet,
        ) {
            changes.begin_add(writer, device, net).unwrap();
            changes.confirm(&[net]).unwrap();
        }

        const LIVE_TEST_ROUTE: &str = "10.207.0.2/32";
        const FOREIGN_TEST_ROUTE: &str = "198.18.6.10/32";

        fn live_route_fixture() -> (tempfile::TempDir, OrdinaryRouteDevice<'static>, [Peer; 1]) {
            let device = test_device();
            ip(&["link", "add", "route-lan", "type", "dummy"]);
            ip(&["link", "set", "route-lan", "up"]);
            ip(&["addr", "add", "198.18.5.1/24", "dev", "route-lan"]);
            ip(&["route", "add", FOREIGN_TEST_ROUTE, "dev", "route-lan"]);
            let peers = [Peer {
                endpoint: Some("198.18.5.2:49218".parse().unwrap()),
                allowed_ips: vec![LIVE_TEST_ROUTE.parse().unwrap()],
                ..Peer::default()
            }];
            (tempfile::tempdir().unwrap(), device, peers)
        }

        fn exclude_live_test_route() -> DesktopTunnelOptions {
            DesktopTunnelOptions {
                policy_hash: Some("route-watch-test-exclusion".into()),
                excluded_ipv4_cidrs: vec![LIVE_TEST_ROUTE.into()],
                ..Default::default()
            }
        }

        #[test]
        #[ignore = "requires Linux with ip, CAP_SYS_ADMIN and CAP_NET_ADMIN for a fresh network namespace"]
        fn failed_initial_narrow_retains_restore_across_route_backlog() {
            let (root, device, peers) = live_route_fixture();
            let mut routes = LinuxOrdinaryRoutes::new(root.path()).unwrap();
            let normal = DesktopTunnelOptions::default();
            routes.apply(device, &peers, &normal, || Ok(())).unwrap();
            routes.enlarge_test_route_queue();
            let mut attempted = false;
            assert!(routes
                .refresh(
                    device,
                    &peers,
                    &exclude_live_test_route(),
                    || Ok(()),
                    |stage| {
                        if matches!(stage, OrdinaryRouteFilter::ConfirmPeers) {
                            return Ok(());
                        }
                        assert!(matches!(stage, OrdinaryRouteFilter::Narrow(_)));
                        if !attempted {
                            attempted = true;
                            unrelated_route_changes(&mut RoutingSocket::new()?, device, 384);
                            return Err(ServiceError::Backend("lost_narrow_readback".into()));
                        }
                        Ok(())
                    }
                )
                .is_err());
            let route = || ip(&["route", "show", "exact", LIVE_TEST_ROUTE]);
            let original = route();
            assert!(original.contains(device.name));
            assert!(
                routes.rollback_pending(),
                "Arm must be fenced until filter restoration"
            );
            for _ in 0..4 {
                routes.poll_changes();
            }
            let mut restored = false;
            routes
                .refresh(
                    device,
                    &peers,
                    &normal,
                    || Ok(()),
                    |stage| {
                        if matches!(stage, OrdinaryRouteFilter::Restore) {
                            restored = true;
                        }
                        if matches!(stage, OrdinaryRouteFilter::Apply(_)) {
                            assert!(restored, "restore must precede applying this request");
                        }
                        Ok(())
                    },
                )
                .unwrap();
            assert_eq!(route(), original);
            assert!(!routes.rollback_pending());
        }

        #[test]
        #[ignore = "requires Linux with ip and CAP_SYS_ADMIN for a fresh network namespace"]
        fn live_split_refuses_ack_if_retired_route_is_recreated_at_filter_apply() {
            let (root, device, peers) = live_route_fixture();
            let mut routes = LinuxOrdinaryRoutes::new(root.path()).unwrap();
            routes
                .apply(device, &peers, &DesktopTunnelOptions::default(), || Ok(()))
                .unwrap();
            let read = || ip(&["route", "show", "exact", LIVE_TEST_ROUTE]);
            let original = read();
            assert!(original.contains(device.name));
            let mut recreated = false;
            let result = routes.refresh(
                device,
                &peers,
                &exclude_live_test_route(),
                || Ok(()),
                |stage| {
                    if matches!(stage, OrdinaryRouteFilter::Apply(_)) {
                        assert!(read().is_empty());
                        RoutingSocket::new()?.change_route(
                            device,
                            LIVE_TEST_ROUTE.parse().unwrap(),
                            true,
                        )?;
                        recreated = true;
                    }
                    Ok(())
                },
            );
            assert!(recreated);
            assert!(result.is_err(), "foreign route cannot acknowledge removal");
            assert_eq!(read(), original);
            assert!(routes
                .refresh(
                    device,
                    &peers,
                    &DesktopTunnelOptions::default(),
                    || Ok(()),
                    |_| Ok(())
                )
                .is_err());
            assert_eq!(
                read(),
                original,
                "a retry cannot adopt the matching foreign route"
            );
        }

        #[test]
        #[ignore = "requires Linux with ip and CAP_SYS_ADMIN for a fresh network namespace"]
        fn live_split_final_drain_refuses_a_recreated_retired_route() {
            use std::cell::Cell;

            let (root, device, peers) = live_route_fixture();
            let mut routes = LinuxOrdinaryRoutes::new(root.path()).unwrap();
            let normal = DesktopTunnelOptions::default();
            routes.apply(device, &peers, &normal, || Ok(())).unwrap();
            let read = || ip(&["route", "show", "exact", LIVE_TEST_ROUTE]);
            let original = read();
            assert!(original.contains(device.name));
            let applied = Cell::new(false);
            let mut recreated = false;
            let result = routes.refresh(
                device,
                &peers,
                &exclude_live_test_route(),
                || {
                    // This proof runs after the final FIB snapshot. The add
                    // ACK precedes the last witness drain on a separate socket.
                    if applied.replace(false) {
                        assert!(read().is_empty());
                        RoutingSocket::new()?.change_route(
                            device,
                            LIVE_TEST_ROUTE.parse().unwrap(),
                            true,
                        )?;
                        recreated = true;
                    }
                    Ok(())
                },
                |stage| {
                    if matches!(stage, OrdinaryRouteFilter::Apply(_)) {
                        applied.set(true);
                    }
                    Ok(())
                },
            );
            assert!(recreated);
            assert!(
                result.is_err(),
                "late foreign recreation cannot acknowledge removal"
            );
            assert_eq!(read(), original);
            assert!(routes
                .refresh(device, &peers, &normal, || Ok(()), |_| Ok(()))
                .is_err());
            assert_eq!(read(), original);
        }

        #[test]
        #[ignore = "requires Linux with ip and CAP_SYS_ADMIN for a fresh network namespace"]
        fn live_split_restore_retains_receipt_if_removed_target_is_recreated() {
            use std::cell::Cell;

            let (root, device, peers) = live_route_fixture();
            let mut routes = LinuxOrdinaryRoutes::new(root.path()).unwrap();
            let excluded = exclude_live_test_route();
            let normal = DesktopTunnelOptions::default();
            routes.apply(device, &peers, &excluded, || Ok(())).unwrap();
            let read = || ip(&["route", "show", "exact", LIVE_TEST_ROUTE]);
            let restore_applied = Cell::new(false);
            let recreated = Cell::new(false);
            let narrow_after_add = Cell::new(false);
            let result = routes.refresh(
                device,
                &peers,
                &normal,
                || {
                    // This proof runs after the final FIB snapshot. The add
                    // ACK precedes the final witness drain on a separate socket.
                    if restore_applied.replace(false) {
                        assert!(read().is_empty());
                        RoutingSocket::new()?.change_route(
                            device,
                            LIVE_TEST_ROUTE.parse().unwrap(),
                            true,
                        )?;
                        recreated.set(true);
                    }
                    Ok(())
                },
                |stage| match stage {
                    OrdinaryRouteFilter::Apply(_) => {
                        assert!(read().contains(device.name));
                        Err(ServiceError::Backend("lost_apply_receipt".into()))
                    }
                    OrdinaryRouteFilter::Restore => {
                        assert!(read().is_empty());
                        restore_applied.set(true);
                        Ok(())
                    }
                    OrdinaryRouteFilter::Narrow(_) => {
                        if recreated.get() {
                            narrow_after_add.set(true);
                        }
                        Ok(())
                    }
                    OrdinaryRouteFilter::ConfirmPeers => Ok(()),
                },
            );
            assert!(result.is_err());
            assert!(routes.rollback_pending());
            assert!(recreated.get());
            assert!(narrow_after_add.get());
            let foreign = read();
            assert!(foreign.contains(device.name));
            let mut peers = peers;
            peers[0].allowed_ips.clear();
            assert!(routes
                .refresh(device, &peers, &excluded, || Ok(()), |_| Ok(()))
                .is_err());
            assert!(routes.rollback_pending());
            assert_eq!(read(), foreign);
        }

        #[test]
        #[ignore = "requires Linux with ip, CAP_SYS_ADMIN and CAP_NET_ADMIN for a fresh network namespace"]
        fn live_split_recovers_after_route_write_backlog() {
            let (root, device, peers) = live_route_fixture();
            let mut routes = LinuxOrdinaryRoutes::new(root.path()).unwrap();
            let excluded = exclude_live_test_route();
            let normal = DesktopTunnelOptions::default();
            routes.apply(device, &peers, &excluded, || Ok(())).unwrap();
            let watch = &mut routes.live.as_mut().unwrap().changes;
            receive_buffer(watch, libc::SO_RCVBUFFORCE, 1_048_576);
            watch.after_add = Some(Box::new(move || {
                unrelated_route_changes(&mut RoutingSocket::new().unwrap(), device, 512);
            }));
            assert!(routes
                .refresh(device, &peers, &normal, || Ok(()), |_| Ok(()))
                .is_err());
            let tunnel_route = || ip(&["route", "show", "exact", LIVE_TEST_ROUTE]);
            assert!(tunnel_route().contains(device.name));
            assert!(routes
                .refresh(device, &peers, &excluded, || Ok(()), |_| Ok(()))
                .is_err());
            assert!(tunnel_route().contains(device.name));
            for _ in 0..4 {
                routes.poll_changes();
            }
            routes
                .refresh(device, &peers, &excluded, || Ok(()), |_| Ok(()))
                .unwrap();
            assert!(tunnel_route().is_empty());

            routes
                .refresh(device, &peers, &normal, || Ok(()), |_| Ok(()))
                .unwrap();
            let original_route = tunnel_route();
            assert!(routes
                .refresh(
                    device,
                    &peers,
                    &excluded,
                    || Ok(()),
                    |stage| {
                        if matches!(stage, OrdinaryRouteFilter::Apply(_)) {
                            unrelated_route_changes(&mut RoutingSocket::new()?, device, 384);
                        }
                        Ok(())
                    }
                )
                .is_err());
            assert!(tunnel_route().is_empty());
            ip(&["addr", "add", "10.207.0.1/24", "dev", "route-lan"]);
            let endpoint_egress = || ip(&["route", "get", "10.207.0.2"]);
            let expected_egress = endpoint_egress();
            assert!(expected_egress.contains("dev route-lan"));
            for _ in 0..4 {
                routes.poll_changes();
            }
            let mut roaming = peers.clone();
            roaming[0].endpoint = Some("10.207.0.2:49218".parse().unwrap());
            assert!(routes
                .refresh(device, &roaming, &normal, || Ok(()), |_| Ok(()))
                .is_err());
            assert!(tunnel_route().is_empty());
            assert_eq!(endpoint_egress(), expected_egress);
            routes
                .refresh(device, &peers, &normal, || Ok(()), |_| Ok(()))
                .unwrap();
            assert_eq!(tunnel_route(), original_route);
            LinuxOrdinaryRoutes::delete_link(device.index).unwrap();
            routes.cleanup().unwrap();
            assert!(ip(&["route", "show", "exact", FOREIGN_TEST_ROUTE]).contains("route-lan"));
        }

        fn post_add_backlog_keeps_unproven_route(replace: bool) {
            let (root, device, peers) = live_route_fixture();
            let mut routes = LinuxOrdinaryRoutes::new(root.path()).unwrap();
            let excluded = exclude_live_test_route();
            routes.apply(device, &peers, &excluded, || Ok(())).unwrap();
            let watch = &mut routes.live.as_mut().unwrap().changes;
            if replace {
                receive_buffer(watch, libc::SO_RCVBUFFORCE, 1_048_576);
            } else {
                receive_buffer(watch, libc::SO_RCVBUF, 4096);
            }
            watch.after_add = Some(Box::new(move || {
                let mut other_writer = RoutingSocket::new().unwrap();
                unrelated_route_changes(&mut other_writer, device, 384);
                if replace {
                    let net = LIVE_TEST_ROUTE.parse().unwrap();
                    other_writer.change_route(device, net, false).unwrap();
                    other_writer.change_route(device, net, true).unwrap();
                }
            }));
            let tunnel_route = || ip(&["route", "show", "exact", LIVE_TEST_ROUTE]);
            fn check_filter(stage: OrdinaryRouteFilter<'_>) -> Result<(), ServiceError> {
                assert!(!matches!(stage, OrdinaryRouteFilter::Restore));
                Ok(())
            }
            assert!(routes
                .refresh(
                    device,
                    &peers,
                    &DesktopTunnelOptions::default(),
                    || Ok(()),
                    check_filter
                )
                .is_err());
            let unproven = tunnel_route();
            assert!(unproven.contains(device.name));
            for _ in 0..4 {
                routes.poll_changes();
            }
            assert!(routes
                .refresh(device, &peers, &excluded, || Ok(()), check_filter)
                .is_err());
            assert_eq!(tunnel_route(), unproven);
        }

        #[test]
        #[ignore = "requires Linux with ip, CAP_SYS_ADMIN and CAP_NET_ADMIN for a fresh network namespace"]
        fn live_split_keeps_foreign_replacement_after_route_write_backlog() {
            post_add_backlog_keeps_unproven_route(true);
        }

        #[test]
        #[ignore = "requires Linux with ip and CAP_SYS_ADMIN for a fresh network namespace"]
        fn live_split_keeps_unproven_route_after_post_write_notice_loss() {
            post_add_backlog_keeps_unproven_route(false);
        }

        #[test]
        #[ignore = "requires Linux with ip, CAP_SYS_ADMIN and CAP_NET_ADMIN for a fresh network namespace"]
        fn drain_budget_preserves_witnesses_but_defers_deletion_until_queue_is_empty() {
            let device = test_device();
            let net = "198.18.6.10/32".parse().unwrap();
            let mut writer = RoutingSocket::new().unwrap();
            let mut changes = RouteChanges::new(device.priority).unwrap();
            receive_buffer(&changes, libc::SO_RCVBUFFORCE, 1_048_576);
            create_owned_route(&mut changes, &mut writer, device, net);

            unrelated_route_changes(&mut writer, device, 128);
            changes.confirm(&[net]).unwrap();
            unrelated_route_changes(&mut writer, device, 129);
            assert!(changes.before_delete(net).is_err());
            changes.confirm(&[net]).unwrap();

            unrelated_route_changes(&mut writer, device, 128);
            writer.change_route(device, net, false).unwrap();
            writer.change_route(device, net, true).unwrap();
            assert!(changes.before_delete(net).is_err());
            assert!(changes.before_delete(net).is_err());
            assert!(ip(&["route", "show", "exact", "198.18.6.10/32"]).contains(device.name));
        }

        #[test]
        #[ignore = "requires Linux with ip and CAP_SYS_ADMIN for a fresh network namespace"]
        fn receive_overflow_invalidates_existing_route_witnesses() {
            let device = test_device();
            let net = "198.18.6.10/32".parse().unwrap();
            let mut writer = RoutingSocket::new().unwrap();
            let mut changes = RouteChanges::new(device.priority).unwrap();
            create_owned_route(&mut changes, &mut writer, device, net);
            receive_buffer(&changes, libc::SO_RCVBUF, 4096);

            unrelated_route_changes(&mut writer, device, 128);
            assert!(changes.confirm(&[]).is_err());
            assert!(changes.before_delete(net).is_err());
            assert!(ip(&["route", "show", "exact", "198.18.6.10/32"]).contains(device.name));
        }

        #[test]
        #[ignore = "requires Linux with ip and CAP_SYS_ADMIN for a fresh network namespace"]
        fn ipv6_route_changes_ignore_retired_destinations_and_fence_replacements() {
            let device = test_device();
            let destinations = [
                "2001:db8:4::1/128",
                "2001:db8:4::2/128",
                "2001:db8:4::3/128",
            ];
            let routes = destinations.map(|destination| destination.parse().unwrap());
            let mut socket = RoutingSocket::new().unwrap();
            let mut changed = RouteChanges::new(device.priority).unwrap();
            for destination in routes {
                create_owned_route(&mut changed, &mut socket, device, destination);
            }
            for &destination in &routes[..2] {
                changed.before_delete(destination).unwrap();
                socket.change_route(device, destination, false).unwrap();
            }
            ip(&[
                "-6",
                "route",
                "replace",
                destinations[2],
                "dev",
                "route-proof",
                "proto",
                "static",
                "metric",
                "40001",
                "mtu",
                "1300",
            ]);
            assert!(changed.before_delete(routes[2]).is_err());
            assert!(ip(&["-6", "route", "show", "exact", destinations[2]]).contains("mtu 1300"));
        }

        #[test]
        #[ignore = "requires Linux with ip and CAP_SYS_ADMIN for a fresh network namespace"]
        fn ipv4_route_delete_checks_the_mtu_in_the_kernel() {
            let device = test_device();
            let destination = "198.18.6.10/32";
            let net = destination.parse().unwrap();
            let mut socket = RoutingSocket::new().unwrap();
            socket.change_route(device, net, true).unwrap();
            socket.change_route(device, net, false).unwrap();
            ip(&[
                "-4",
                "route",
                "add",
                destination,
                "dev",
                "route-proof",
                "proto",
                "static",
                "metric",
                "40001",
                "mtu",
                "1200",
            ]);
            assert!(socket.change_route(device, net, false).is_err());
            assert!(ip(&["-4", "route", "show", "exact", destination]).contains("mtu 1200"));
        }
    }

    pub(super) struct RoutingSocket {
        socket: Socket,
        port: u32,
        sequence: u32,
    }
    impl RoutingSocket {
        pub(super) fn new() -> Result<Self, ServiceError> {
            let mut socket = Socket::new(NETLINK_ROUTE).map_err(|_| invalid_table())?;
            let port = socket
                .bind_auto()
                .map_err(|_| invalid_table())?
                .port_number();
            socket
                .connect(&SocketAddr::new(0, 0))
                .map_err(|_| invalid_table())?;
            let timeout = libc::timeval {
                tv_sec: 3,
                tv_usec: 0,
            };
            if unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&timeout as *const libc::timeval).cast(),
                    std::mem::size_of_val(&timeout) as _,
                )
            } != 0
            {
                return Err(invalid_table());
            }
            Ok(Self {
                socket,
                port,
                sequence: 0,
            })
        }
        pub(super) fn change_route(
            &mut self,
            device: OrdinaryRouteDevice<'_>,
            net: IpNet,
            add: bool,
        ) -> Result<(), ServiceError> {
            if device.index == 0 || device.priority == 0 || net.prefix_len() == 0 {
                return Err(invalid_table());
            }
            let mut route = RouteMessage::default();
            route.header.address_family = if net.addr().is_ipv4() {
                AddressFamily::Inet
            } else {
                AddressFamily::Inet6
            };
            route.header.destination_prefix_length = net.prefix_len();
            route.header.table = 254;
            route.header.scope = RouteScope::Link;
            route.header.kind = RouteType::Unicast;
            route.header.protocol = RouteProtocol::Static;
            let dst = match net.network() {
                IpAddr::V4(ip) => RouteAddress::Inet(ip),
                IpAddr::V6(ip) => RouteAddress::Inet6(ip),
            };
            route.attributes = vec![
                RouteAttribute::Oif(device.index),
                RouteAttribute::Destination(dst),
                RouteAttribute::Priority(device.priority),
            ];
            if add {
                self.request(
                    RouteNetlinkMessage::NewRoute(route),
                    NLM_F_CREATE | NLM_F_EXCL,
                )
            } else {
                if net.addr().is_ipv4() {
                    // IPv4 checks supplied metrics in the kernel. IPv6
                    // ignores them on delete. Our routes have no MTU override.
                    route
                        .attributes
                        .push(RouteAttribute::Metrics(vec![RouteMetric::Mtu(0)]));
                }
                self.request(RouteNetlinkMessage::DelRoute(route), 0)
            }
        }
        pub(super) fn create_wireguard_link(
            &mut self,
            name: &str,
            group: u32,
        ) -> Result<(), ServiceError> {
            let mut link = LinkMessage::default();
            link.header.flags = LinkFlags::Up;
            link.header.change_mask = LinkFlags::Up;
            link.attributes = vec![
                LinkAttribute::IfName(name.into()),
                LinkAttribute::Group(group),
                LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Wireguard)]),
            ];
            self.request(
                RouteNetlinkMessage::NewLink(link),
                NLM_F_CREATE | NLM_F_EXCL,
            )
        }
        pub(super) fn set_link_group(
            &mut self,
            index: u32,
            group: u32,
        ) -> Result<(), ServiceError> {
            if index == 0 {
                return Err(invalid_table());
            }
            let mut link = LinkMessage::default();
            link.header.index = index;
            link.attributes = vec![LinkAttribute::Group(group)];
            self.request(RouteNetlinkMessage::NewLink(link), 0)
        }
        pub(super) fn delete_link(&mut self, index: u32) -> Result<(), ServiceError> {
            if index == 0 {
                return Err(invalid_table());
            }
            let mut link = LinkMessage::default();
            link.header.index = index;
            self.request(RouteNetlinkMessage::DelLink(link), 0)
        }
        fn request(&mut self, msg: RouteNetlinkMessage, flags: u16) -> Result<(), ServiceError> {
            self.sequence += 1;
            let mut req = NetlinkMessage::from(msg);
            req.header.sequence_number = self.sequence;
            req.header.flags = flags | NLM_F_REQUEST | NLM_F_ACK;
            req.finalize();
            let mut bytes = vec![0; req.buffer_len()];
            req.serialize(&mut bytes);
            if self.socket.send(&bytes, 0).map_err(|_| invalid_table())? != bytes.len() {
                return Err(invalid_table());
            }
            let mut buf = [0u8; 8192];
            let (n, sender) = self
                .socket
                .recv_from(&mut &mut buf[..], 0)
                .map_err(|_| invalid_table())?;
            if n >= buf.len() || sender.port_number() != 0 || sender.multicast_groups() != 0 {
                return Err(invalid_table());
            }
            let ack = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&buf[..n])
                .map_err(|_| invalid_table())?;
            if ack.header.sequence_number != self.sequence {
                return Err(invalid_table());
            }
            match ack.payload {
                NetlinkPayload::Error(e) if e.code.is_none() => Ok(()),
                _ => Err(ServiceError::Backend(
                    "ordinary_route_change_rejected".into(),
                )),
            }
        }
    }
}

fn query_ip(ip: &Path, arguments: &[&str]) -> Result<String, ServiceError> {
    let output = output_with_timeout(
        Command::new(ip)
            .args(arguments)
            .env("LANG", "C")
            .env("LC_ALL", "C"),
        COMMAND_TIMEOUT,
    )
    .map_err(|_| ServiceError::Backend("route_command_failed".to_string()))?;
    if !output.status.success() {
        // A FIB table is created lazily. Before the first AWG start (or after
        // cleanup), iproute2 reports its absence with exit 2, not empty success.
        // Only accept this exact read-only query/result; fail closed otherwise.
        let missing_table_message = match arguments {
            ["-4", "route", "show", "table", "42761"] => {
                "Error: ipv4: FIB table does not exist.\nDump terminated"
            }
            ["-6", "route", "show", "table", "42761"] => {
                "Error: ipv6: FIB table does not exist.\nDump terminated"
            }
            _ => "",
        };
        if output.status.code() != Some(2)
            || !output.stdout.is_empty()
            || missing_table_message.is_empty()
            || String::from_utf8_lossy(&output.stderr).trim() != missing_table_message
        {
            return Err(ServiceError::Backend("route_command_failed".to_string()));
        }
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn userspace_rule_is_owned(output: &str, priority: u32) -> bool {
    let expected_priority = priority.to_string();
    let expected_table = AWG_FWMARK_TABLE.to_string();
    output.lines().any(|line| {
        let normalized = line.split_whitespace().collect::<Vec<_>>();
        if normalized
            .first()
            .is_none_or(|value| value.trim_end_matches(':') != expected_priority)
        {
            return false;
        }
        match priority {
            AWG_MAIN_RULE_PRIORITY => {
                (value_after(&normalized, "lookup") == Some("main")
                    || value_after(&normalized, "table") == Some("main"))
                    && value_after(&normalized, "suppress_prefixlength") == Some("0")
            }
            AWG_TUNNEL_RULE_PRIORITY => {
                normalized.contains(&"not")
                    && value_after(&normalized, "fwmark").and_then(parse_fwmark)
                        == Some(AWG_FWMARK_TABLE)
                    && (value_after(&normalized, "lookup") == Some(expected_table.as_str())
                        || value_after(&normalized, "table") == Some(expected_table.as_str()))
            }
            _ => false,
        }
    })
}

fn parse_fwmark(value: &str) -> Option<u32> {
    let value = value.split('/').next()?;
    value
        .strip_prefix("0x")
        .map(|value| u32::from_str_radix(value, 16).ok())
        .unwrap_or_else(|| value.parse().ok())
}

fn load_userspace_route_state(path: &Path) -> Result<Option<UserspaceRouteState>, ServiceError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ServiceError::Backend("route_state_read_failed".to_string())),
    };
    if !metadata.file_type().is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > AWG_ROUTE_STATE_MAX_SIZE
    {
        return Err(ServiceError::Backend("route_state_invalid".to_string()));
    }
    let bytes =
        fs::read(path).map_err(|_| ServiceError::Backend("route_state_read_failed".to_string()))?;
    let state: UserspaceRouteState = serde_json::from_slice(&bytes)
        .map_err(|_| ServiceError::Backend("route_state_invalid".to_string()))?;
    validate_userspace_route_state(&state)?;
    Ok(Some(state))
}

fn validate_userspace_route_state(state: &UserspaceRouteState) -> Result<(), ServiceError> {
    if state.format_version != AWG_ROUTE_STATE_FORMAT
        || state.interface_name.is_empty()
        || state.interface_name.chars().any(char::is_whitespace)
        || state.default_families.len() > 2
        || state.routes.len() > 1024
    {
        return Err(ServiceError::Backend("route_state_invalid".to_string()));
    }
    let mut families = HashSet::new();
    if state
        .default_families
        .iter()
        .any(|family| !families.insert(*family))
    {
        return Err(ServiceError::Backend("route_state_invalid".to_string()));
    }
    for route in &state.routes {
        let network = route
            .destination
            .parse::<IpNet>()
            .map_err(|_| ServiceError::Backend("route_state_invalid".to_string()))?;
        if network.to_string() != route.destination
            || network.addr().is_ipv4() != (route.family == RouteFamily::Ipv4)
        {
            return Err(ServiceError::Backend("route_state_invalid".to_string()));
        }
    }
    Ok(())
}

fn remove_userspace_route_state(path: &Path) -> Result<(), ServiceError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(ServiceError::Backend(
            "route_state_remove_failed".to_string(),
        )),
    }
}

impl RouteBackend for SystemRouteBackend {
    type Egress = LinuxEgress;

    fn discover_egress(&self) -> Result<Self::Egress, ServiceError> {
        parse_default_route(&run(&self.ip, &["-4", "route", "show", "default"])?.stdout)
            .ok_or_else(|| ServiceError::Backend("physical_egress_unavailable".to_string()))
    }

    fn local_networks(&self, egress: &Self::Egress) -> Result<Vec<Ipv4Net>, ServiceError> {
        Ok(parse_local_networks(
            &run(
                &self.ip,
                &[
                    "-o",
                    "-4",
                    "addr",
                    "show",
                    "dev",
                    &egress.interface,
                    "scope",
                    "global",
                ],
            )?
            .stdout,
        ))
    }

    fn fingerprint_material(&self, egress: &Self::Egress, local_networks: &[Ipv4Net]) -> String {
        let networks = local_networks
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "linux\0{}\0{}\0{}\0{}",
            egress.interface,
            egress.gateway.as_deref().unwrap_or_default(),
            egress.source.as_deref().unwrap_or_default(),
            networks
        )
    }

    fn route_presence(
        &self,
        routes: &[OwnedRoute],
    ) -> Result<Vec<Option<RouteScope>>, ServiceError> {
        let output = run(&self.ip, &["-4", "route", "show", "table", "main"])?;
        let output = String::from_utf8_lossy(&output.stdout);
        let table = output
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .collect::<Vec<_>>();
        routes
            .iter()
            .map(|route| {
                validate_owned_route(route)?;
                Ok(table
                    .iter()
                    .any(|tokens| route_matches_tokens(tokens, route))
                    .then_some(RouteScope::Unscoped))
            })
            .collect()
    }
}

fn validate_owned_route(route: &OwnedRoute) -> Result<(), ServiceError> {
    route
        .destination
        .parse::<Ipv4Net>()
        .ok()
        .filter(|network| network.to_string() == route.destination)
        .ok_or_else(|| ServiceError::Backend("route_state_invalid".to_string()))?;
    if route
        .gateway
        .as_deref()
        .is_some_and(|gateway| gateway.parse::<std::net::Ipv4Addr>().is_err())
    {
        return Err(ServiceError::Backend("route_state_invalid".to_string()));
    }
    route
        .metric
        .ok_or_else(|| ServiceError::Backend("route_state_invalid".to_string()))?;
    Ok(())
}

fn route_matches_tokens(tokens: &[&str], route: &OwnedRoute) -> bool {
    let Some(expected_metric) = route.metric else {
        return false;
    };
    let Ok(expected_destination) = route.destination.parse::<Ipv4Net>() else {
        return false;
    };
    // iproute2 omits /32 when rendering a host route. Compare the network,
    // retaining every ownership check before cleanup may remove the route.
    let destination = tokens.first().and_then(|value| {
        value.parse::<Ipv4Net>().ok().or_else(|| {
            value
                .parse::<std::net::Ipv4Addr>()
                .ok()
                .and_then(|address| Ipv4Net::new(address, 32).ok())
        })
    });
    destination == Some(expected_destination)
        && value_after(tokens, "via") == route.gateway.as_deref()
        && value_after(tokens, "dev") == Some(route.interface_identifier.as_str())
        && value_after(tokens, "metric").and_then(|value| value.parse::<u32>().ok())
            == Some(expected_metric)
        && value_after(tokens, "proto") == Some("static")
}

fn run(path: &Path, arguments: &[&str]) -> Result<Output, ServiceError> {
    let output = output_with_timeout(
        Command::new(path)
            .args(arguments)
            .env("LANG", "C")
            .env("LC_ALL", "C"),
        COMMAND_TIMEOUT,
    )
    .map_err(|_| ServiceError::Backend("route_command_failed".to_string()))?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(ServiceError::Backend("route_command_failed".to_string()))
    }
}

fn parse_default_route(output: &[u8]) -> Option<LinuxEgress> {
    String::from_utf8_lossy(output)
        .lines()
        .filter_map(|line| {
            let tokens = line.split_whitespace().collect::<Vec<_>>();
            if tokens.first() != Some(&"default") {
                return None;
            }
            let interface = value_after(&tokens, "dev")?;
            if virtual_interface(interface) {
                return None;
            }
            let metric = value_after(&tokens, "metric")
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or_default();
            let source = value_after(&tokens, "src").map(str::to_string);
            Some((
                metric,
                LinuxEgress {
                    interface: interface.to_string(),
                    gateway: value_after(&tokens, "via").map(str::to_string),
                    source,
                },
            ))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, egress)| egress)
}

fn parse_local_networks(output: &[u8]) -> Vec<Ipv4Net> {
    String::from_utf8_lossy(output)
        .lines()
        .filter_map(|line| {
            let tokens = line.split_whitespace().collect::<Vec<_>>();
            let network = value_after(&tokens, "inet")?.parse::<Ipv4Net>().ok()?;
            Ipv4Net::new(network.network(), network.prefix_len()).ok()
        })
        .collect()
}

fn value_after<'a>(tokens: &'a [&str], key: &str) -> Option<&'a str> {
    tokens
        .iter()
        .position(|token| *token == key)
        .and_then(|index| tokens.get(index + 1).copied())
}

fn virtual_interface(value: &str) -> bool {
    [
        "nlm-wg",
        "wg",
        "tun",
        "tap",
        "veth",
        "docker",
        "br-",
        "tailscale",
    ]
    .iter()
    .any(|prefix| value.starts_with(prefix))
        || value == "lo"
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn ordinary_dual_stack_routes_keep_existing_static_and_connected_paths() {
        let mut main=parse_main_routes(r#"[{"dst":"default","dev":"eth0"},{"dst":"10.42.0.0/16","dev":"eth0","scope":"link","protocol":"kernel"},{"dst":"203.0.113.0/24","dev":"eth0","gateway":"192.0.2.2","protocol":"static"}]"#,RouteFamily::Ipv4).unwrap();
        main.extend(
            parse_main_routes(
                r#"[{"dst":"2001:db8::/48","dev":"eth0","gateway":"fd00::1","protocol":"static"}]"#,
                RouteFamily::Ipv6,
            )
            .unwrap(),
        );
        let allowed = ["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        let holes = [
            "203.0.113.7/32".parse().unwrap(),
            "198.51.100.10/32".parse().unwrap(),
            "2001:db8::a/128".parse().unwrap(),
        ];
        let data = ordinary_destinations(
            &allowed,
            &holes,
            &main,
            "nlm-wg0",
            &HashMap::from([("eth0".into(), 5)]),
        )
        .unwrap();
        let tunneled = |s: &str| {
            data.iter()
                .any(|n| n.contains(&s.parse::<IpAddr>().unwrap()))
        };
        for bypass in ["10.42.1.1", "203.0.113.6", "198.51.100.10", "2001:db8::b"] {
            assert!(!tunneled(bypass), "{bypass}");
        }
        assert!(tunneled("198.51.100.11"));
        assert!(tunneled("2001:db8:1::b"));
    }

    #[test]
    fn ordinary_specific_route_refuses_a_foreign_equal_prefix_at_any_metric() {
        let main = parse_main_routes(
            r#"[{"dst":"203.0.113.0/24","dev":"eth0","gateway":"192.0.2.1","metric":900}]"#,
            RouteFamily::Ipv4,
        )
        .unwrap();
        assert!(ordinary_destinations(
            &["203.0.113.0/24".parse().unwrap()],
            &[],
            &main,
            "nlm-awg0",
            &HashMap::new()
        )
        .is_err());
    }

    #[test]
    fn ordinary_exclusion_inside_tunnel_connected_prefix_is_unavailable() {
        let main = parse_main_routes(
            r#"[{"dst":"10.2.0.0/24","dev":"nlm-wg0","protocol":"kernel"}]"#,
            RouteFamily::Ipv4,
        )
        .unwrap();
        assert!(ordinary_destinations(
            &["0.0.0.0/0".parse().unwrap()],
            &["10.2.0.19/32".parse().unwrap()],
            &main,
            "nlm-wg0",
            &HashMap::new()
        )
        .is_err());
    }

    #[test]
    fn ordinary_does_not_treat_another_vpn_as_a_physical_lan() {
        let main = parse_main_routes(
            r#"[{"dst":"10.0.0.0/8","dev":"wg-other","scope":"link","protocol":"kernel"}]"#,
            RouteFamily::Ipv4,
        )
        .unwrap();
        let allowed = ["10.20.0.0/16".parse().unwrap()];
        assert_eq!(
            ordinary_destinations(
                &allowed,
                &[],
                &main,
                "nlm-wg0",
                &HashMap::from([("eth0".into(), 5)])
            )
            .unwrap(),
            allowed
        );
    }

    #[test]
    fn ordinary_lan_scope_excludes_foreign_static_on_link_routes() {
        let main = parse_main_routes(
            r#"[{"dst":"192.168.1.0/24","dev":"eth0","protocol":"kernel","scope":"link"},{"dst":"198.18.0.0/15","dev":"eth0","protocol":"static","scope":"link"}]"#,
            RouteFamily::Ipv4,
        )
        .unwrap();
        assert!(main[0].connected);
        assert!(!main[1].connected);
    }

    #[test]
    fn legacy_exact_replacement_never_grants_route_delete_authority() {
        let dir = tempfile::tempdir().unwrap();
        let ip = dir.path().join("ip");
        let calls = dir.path().join("calls");
        fs::write(&ip, format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in *show*) echo '192.0.2.0/24 dev nlm-awg0 proto static';; esac\n", calls.display())).unwrap();
        fs::set_permissions(&ip, fs::Permissions::from_mode(0o700)).unwrap();
        let state = UserspaceRouteState {
            format_version: 1,
            interface_name: "nlm-awg0".into(),
            default_families: vec![],
            routes: vec![UserspaceRoute {
                family: RouteFamily::Ipv4,
                destination: "192.0.2.0/24".into(),
            }],
        };
        let mut manager = LinuxOrdinaryRoutes {
            ip,
            state_path: dir.path().join("state"),
            state: Some(state),
            #[cfg(target_os = "linux")]
            live: None,
        };
        assert!(manager.cleanup().is_err());
        assert!(!fs::read_to_string(calls).unwrap().contains("route del"));
    }
    #[test]
    fn host_route_without_printed_prefix_is_recognized_for_cleanup() {
        let route = OwnedRoute {
            destination: "91.221.164.24/32".into(),
            interface_identifier: "wlan0".into(),
            gateway: Some("10.60.26.17".into()),
            metric: Some(42760),
        };
        for destination in ["91.221.164.24", "91.221.164.24/32"] {
            let line = format!("{destination} via 10.60.26.17 dev wlan0 proto static metric 42760");
            assert!(route_matches_tokens(
                &line.split_whitespace().collect::<Vec<_>>(),
                &route
            ));
        }
        for line in [
            "91.221.164.25 via 10.60.26.17 dev wlan0 proto static metric 42760",
            "91.221.164.0/24 via 10.60.26.17 dev wlan0 proto static metric 42760",
            "91.221.164.24 via 10.60.26.18 dev wlan0 proto static metric 42760",
            "91.221.164.24 via 10.60.26.17 dev wlan1 proto static metric 42760",
            "91.221.164.24 via 10.60.26.17 dev wlan0 proto dhcp metric 42760",
            "91.221.164.24 via 10.60.26.17 dev wlan0 proto static metric 600",
        ] {
            assert!(!route_matches_tokens(
                &line.split_whitespace().collect::<Vec<_>>(),
                &route
            ));
        }
    }

    #[test]
    fn parses_lowest_metric_physical_default_route() {
        let output = b"default via 10.0.0.1 dev wg0 metric 1\n\
default via 192.168.1.1 dev enp3s0 proto dhcp src 192.168.1.20 metric 100\n";
        let route = parse_default_route(output).unwrap();
        assert_eq!(route.interface, "enp3s0");
        assert_eq!(route.gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(route.source.as_deref(), Some("192.168.1.20"));
    }

    #[test]
    fn parses_direct_default_route_without_gateway() {
        let route = parse_default_route(b"default dev ppp0 proto static metric 50\n").unwrap();

        assert_eq!(route.interface, "ppp0");
        assert_eq!(route.gateway, None);
        assert_eq!(route.source, None);
    }

    #[test]
    fn parses_canonical_local_networks() {
        let routes = parse_local_networks(
            b"2: enp3s0    inet 192.168.1.20/24 brd 192.168.1.255 scope global enp3s0\n",
        );
        assert_eq!(routes, vec!["192.168.1.0/24".parse().unwrap()]);
    }

    #[test]
    fn userspace_state_rejects_mismatched_route_family() {
        let state = UserspaceRouteState {
            format_version: AWG_ROUTE_STATE_FORMAT,
            interface_name: "nlm-awg0".to_string(),
            default_families: Vec::new(),
            routes: vec![UserspaceRoute {
                family: RouteFamily::Ipv6,
                destination: "10.8.0.0/16".to_string(),
            }],
        };

        assert!(validate_userspace_route_state(&state).is_err());
    }

    #[test]
    fn userspace_cleanup_recognizes_only_its_policy_rules() {
        assert!(userspace_rule_is_owned(
            "31120: from all lookup main suppress_prefixlength 0\n",
            AWG_MAIN_RULE_PRIORITY,
        ));
        assert!(userspace_rule_is_owned(
            "31121: from all not fwmark 0xa709 lookup 42761\n",
            AWG_TUNNEL_RULE_PRIORITY,
        ));
        assert!(!userspace_rule_is_owned(
            "31121: from all not fwmark 0xa708 lookup 42761\n",
            AWG_TUNNEL_RULE_PRIORITY,
        ));
    }
}
